//! What the kernel knows of a compiled module that the engine does not keep: the names of its
//! functions, where each starts, and the debugging information of the file it was compiled
//! from (`docs/arch.md` §13.9).
//!
//! The engine says of a frame which module it is in, which function, and the source location
//! the body recorded for the instruction (`wasmos_wasm_engine::Frame`). For a Wasm module
//! that location is the instruction's offset in the binary; for a translated ELF executable
//! it is the address the instruction was linked at. This module turns the three into a name,
//! an offset into the function and the lines of the source.
//!
//! A [`ModuleSymbols`] is kept with its module ([`ModuleSymbols::attach`]), so whoever has the
//! module has it. The file is untrusted: everything here is bounded by the file's length and
//! a part that cannot be read is a part that is missing.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use wasmos_wasm_engine::{ExternType, Module};

/// A function the source of an instruction is in, innermost first: one for the function
/// itself and one for each function that was inlined there.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SourceSymbol {
    pub(crate) name: Option<String>,
    pub(crate) file: Option<String>,
    pub(crate) line: Option<u32>,
    pub(crate) column: Option<u32>,
}

enum Kind {
    Wasm {
        imported_funcs: u32,
        /// Where the body of each function the module defines starts, in the binary.
        bodies: Vec<u32>,
        /// Where the contents of the code section start: what the addresses of the
        /// debugging information count from.
        code_start: u32,
        /// The contents of the `name` section, read when a name is first asked for.
        name_section: Vec<u8>,
        names: OnceLock<BTreeMap<u32, String>>,
    },
    Elf {
        names: Vec<String>,
        starts: Vec<Option<u64>>,
        /// The module has code made of the file's own instructions (`docs/arch.md` §8.17).
        own_code: bool,
        /// Where that code has each register of the thread, as the translator wrote it
        /// (`wasmos_aarch64_aot::native::meta`): a fault in the code is read back with it.
        /// Empty for a module without such code.
        register_map: Vec<u8>,
    },
}

/// The symbols of one compiled module.
pub(crate) struct ModuleSymbols {
    kind: Kind,
    /// The `.debug_*` sections of the file, by name.
    debug: Vec<(String, Vec<u8>)>,
}

/// A cursor over bytes of a file, which stops instead of reading past them.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn uleb(&mut self) -> Option<u64> {
        let mut value = 0_u64;
        for shift in (0..64).step_by(7) {
            let byte = *self.bytes.get(self.at)?;
            self.at = self.at.checked_add(1)?;
            value |= u64::from(byte & 0x7f).checked_shl(shift)?;
            if byte & 0x80 == 0 {
                return Some(value);
            }
        }
        None
    }

    fn take(&mut self, len: u64) -> Option<&'a [u8]> {
        let end = self.at.checked_add(usize::try_from(len).ok()?)?;
        let taken = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(taken)
    }

    fn text(&mut self) -> Option<&'a str> {
        let len = self.uleb()?;
        std::str::from_utf8(self.take(len)?).ok()
    }
}

/// The names of the function subsection of a `name` section.
fn function_names(section: &[u8]) -> BTreeMap<u32, String> {
    let mut names = BTreeMap::new();
    let mut reader = Reader { bytes: section, at: 0 };
    while let Some(&id) = reader.bytes.get(reader.at) {
        reader.at = reader.at.saturating_add(1);
        let Some(contents) = reader.uleb().and_then(|len| reader.take(len)) else { break };
        if id != 1 {
            continue;
        }
        let mut entries = Reader { bytes: contents, at: 0 };
        let count = entries.uleb().unwrap_or(0);
        for _ in 0..count {
            let (Some(index), Some(name)) = (entries.uleb(), entries.text()) else { break };
            if let Ok(index) = u32::try_from(index) {
                names.insert(index, name.to_string());
            }
        }
    }
    names
}

impl ModuleSymbols {
    /// The symbols of the Wasm binary `module` was compiled from.
    #[must_use]
    pub(crate) fn of_wasm(wasm: &[u8], module: &Module) -> Self {
        let imports = module.imports();
        let imported = imports.iter().filter(|import| matches!(import.ty, ExternType::Func(_))).count();
        let (mut bodies, mut code_start, mut name_section, mut debug) = (Vec::new(), 0, Vec::new(), Vec::new());
        // After the magic and the version: a section is its number, its length, its contents.
        let mut reader = Reader { bytes: wasm, at: 8 };
        while let Some(&id) = reader.bytes.get(reader.at) {
            reader.at = reader.at.saturating_add(1);
            let Some(len) = reader.uleb() else { break };
            let start = reader.at;
            let Some(contents) = reader.take(len) else { break };
            let mut section = Reader { bytes: contents, at: 0 };
            match id {
                0 => match section.text() {
                    Some("name") => name_section = contents.get(section.at..).unwrap_or(&[]).to_vec(),
                    Some(name) if name.starts_with(".debug_") => {
                        debug.push((name.to_string(), contents.get(section.at..).unwrap_or(&[]).to_vec()));
                    }
                    _ => {}
                },
                10 => {
                    code_start = u32::try_from(start).unwrap_or(u32::MAX);
                    let count = section.uleb().unwrap_or(0);
                    for _ in 0..count {
                        let Some(size) = section.uleb() else { break };
                        bodies.push(u32::try_from(start.saturating_add(section.at)).unwrap_or(u32::MAX));
                        if section.take(size).is_none() {
                            break;
                        }
                    }
                }
                _ => {}
            }
        }
        let imported_funcs = u32::try_from(imported).unwrap_or(u32::MAX);
        let kind = Kind::Wasm { imported_funcs, bodies, code_start, name_section, names: OnceLock::new() };
        Self { kind, debug }
    }

    /// The symbols of a translated ELF file: the name of each function of the module by its
    /// index, the address each of the file's own was linked at, whether the module has code
    /// made of the file's own instructions, and the file's debugging sections.
    #[must_use]
    pub(crate) fn of_elf(
        names: Vec<String>,
        starts: Vec<Option<u64>>,
        own_code: bool,
        register_map: Vec<u8>,
        debug: Vec<(String, Vec<u8>)>,
    ) -> Self {
        Self { kind: Kind::Elf { names, starts, own_code, register_map }, debug }
    }

    /// Where the module's code of its file's own instructions has the registers, as the
    /// translator wrote it. Empty for a module without such code.
    #[must_use]
    pub(crate) fn register_map(&self) -> &[u8] {
        match &self.kind {
            Kind::Elf { register_map, .. } => register_map,
            Kind::Wasm { .. } => &[],
        }
    }

    /// Whether the module has code made of its file's own instructions.
    #[must_use]
    pub(crate) const fn own_code(&self) -> bool {
        matches!(self.kind, Kind::Elf { own_code: true, .. })
    }

    /// Keeps the symbols with `module`.
    pub(crate) fn attach(self, module: &Module) {
        let _ = module.attach(Arc::new(self));
    }

    /// The symbols kept with `module`.
    #[must_use]
    pub(crate) fn of(module: &Module) -> Option<&Self> {
        module.attached()?.downcast_ref()
    }

    /// The name of function `func` of the module, as the file has it.
    #[must_use]
    pub(crate) fn func_name(&self, func: u32) -> Option<&str> {
        match &self.kind {
            Kind::Wasm { name_section, names, .. } => {
                names.get_or_init(|| function_names(name_section)).get(&func).map(String::as_str)
            }
            Kind::Elf { names, .. } => {
                names.get(usize::try_from(func).ok()?).map(String::as_str).filter(|name| !name.is_empty())
            }
        }
    }

    /// The source location function `func` starts at, if it is one of the file's.
    #[must_use]
    pub(crate) fn func_start(&self, func: u32) -> Option<u64> {
        match &self.kind {
            Kind::Wasm { imported_funcs, bodies, .. } => {
                let defined = usize::try_from(func.checked_sub(*imported_funcs)?).ok()?;
                bodies.get(defined).map(|&start| u64::from(start))
            }
            Kind::Elf { starts, .. } => *starts.get(usize::try_from(func).ok()?)?,
        }
    }

    /// The lowest source location of the file's own functions' starts in index order: the
    /// first function of a translated file, which says where the file was translated for.
    #[must_use]
    pub(crate) fn first_start(&self) -> Option<u64> {
        match &self.kind {
            Kind::Wasm { bodies, .. } => bodies.first().map(|&start| u64::from(start)),
            Kind::Elf { starts, .. } => starts.iter().flatten().next().copied(),
        }
    }

    /// How far `location` is into function `func`. A function of a translated module's own
    /// has no instructions of the file: a frame is at its start.
    #[must_use]
    pub(crate) fn func_offset(&self, func: u32, location: Option<u32>) -> Option<u64> {
        let start = self.func_start(func);
        match (&self.kind, location, start) {
            (_, Some(location), Some(start)) => u64::from(location).checked_sub(start),
            (Kind::Elf { .. }, ..) => Some(0),
            (Kind::Wasm { .. }, ..) => None,
        }
    }

    /// Every function of the file's own: its index, its name and the location it starts at.
    pub(crate) fn funcs(&self) -> impl Iterator<Item = (u32, &str, u64)> {
        let count = match &self.kind {
            Kind::Wasm { imported_funcs, bodies, .. } => bodies.len().saturating_add(*imported_funcs as usize),
            Kind::Elf { names, .. } => names.len(),
        };
        (0..u32::try_from(count).unwrap_or(u32::MAX))
            .filter_map(|func| Some((func, self.func_name(func)?, self.func_start(func)?)))
    }

    /// Whether the file has debugging information to read lines from.
    #[must_use]
    pub(crate) fn has_lines(&self) -> bool {
        self.debug.iter().any(|(name, _)| name == ".debug_info")
    }

    /// What reads the lines of the source from the debugging information: made once for a
    /// backtrace, not kept.
    #[must_use]
    pub(crate) fn lines(&self) -> Option<Lines<'_>> {
        if !self.has_lines() {
            return None;
        }
        let section = |id: gimli::SectionId| -> Result<gimli::EndianSlice<'_, gimli::LittleEndian>, gimli::Error> {
            let found = self.debug.iter().find(|(name, _)| name == id.name());
            Ok(gimli::EndianSlice::new(found.map_or(&[], |(_, data)| data.as_slice()), gimli::LittleEndian))
        };
        let dwarf = gimli::Dwarf::load(section).ok()?;
        let context = addr2line::Context::from_dwarf(dwarf).ok()?;
        // The debugging information of a Wasm binary counts from its code section; a
        // translated file's is in the addresses its instructions were linked at.
        let base = match &self.kind {
            Kind::Wasm { code_start, .. } => u64::from(*code_start),
            Kind::Elf { .. } => 0,
        };
        Some(Lines { context, base })
    }

    /// The symbols as bytes, for the disk cache: only those of a translated file, which
    /// cannot be read from the file again without translating it.
    #[must_use]
    pub(crate) fn encode(&self) -> Option<Vec<u8>> {
        let Kind::Elf { names, starts, own_code, register_map } = &self.kind else { return None };
        let mut out = SIDECAR_MAGIC.to_vec();
        out.push(u8::from(*own_code));
        let word = |out: &mut Vec<u8>, value: u64| out.extend_from_slice(&value.to_le_bytes());
        word(&mut out, register_map.len() as u64);
        out.extend_from_slice(register_map);
        word(&mut out, names.len() as u64);
        for (index, name) in names.iter().enumerate() {
            // A start is below `u64::MAX`: an address the file was linked at.
            word(&mut out, starts.get(index).copied().flatten().unwrap_or(u64::MAX));
            word(&mut out, name.len() as u64);
            out.extend_from_slice(name.as_bytes());
        }
        word(&mut out, self.debug.len() as u64);
        for (name, data) in &self.debug {
            word(&mut out, name.len() as u64);
            out.extend_from_slice(name.as_bytes());
            word(&mut out, data.len() as u64);
            out.extend_from_slice(data);
        }
        Some(out)
    }

    /// What [`Self::encode`] wrote; `None` if `bytes` is not that.
    #[must_use]
    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        let mut reader = Reader { bytes: bytes.strip_prefix(SIDECAR_MAGIC)?, at: 0 };
        let own_code = *reader.take(1)?.first()? != 0;
        let word = |reader: &mut Reader<'_>| -> Option<u64> {
            Some(u64::from_le_bytes(reader.take(8)?.try_into().ok()?))
        };
        let text = |reader: &mut Reader<'_>| -> Option<String> {
            let len = word(reader)?;
            Some(std::str::from_utf8(reader.take(len)?).ok()?.to_string())
        };
        let len = word(&mut reader)?;
        let register_map = reader.take(len)?.to_vec();
        let (mut names, mut starts, mut debug) = (Vec::new(), Vec::new(), Vec::new());
        for _ in 0..word(&mut reader)? {
            let start = word(&mut reader)?;
            starts.push((start != u64::MAX).then_some(start));
            names.push(text(&mut reader)?);
        }
        for _ in 0..word(&mut reader)? {
            let name = text(&mut reader)?;
            let len = word(&mut reader)?;
            debug.push((name, reader.take(len)?.to_vec()));
        }
        (reader.at == reader.bytes.len()).then(|| Self::of_elf(names, starts, own_code, register_map, debug))
    }
}

const SIDECAR_MAGIC: &[u8] = b"wasmos-symbols-v2\0";

/// The lines of one module's source ([`ModuleSymbols::lines`]).
pub(crate) struct Lines<'a> {
    context: addr2line::Context<gimli::EndianSlice<'a, gimli::LittleEndian>>,
    base: u64,
}

impl Lines<'_> {
    /// The functions the instruction at `location` is in, innermost first; empty if the
    /// debugging information does not say.
    #[must_use]
    pub(crate) fn at(&self, location: u32) -> Vec<SourceSymbol> {
        let mut out = Vec::new();
        let Some(address) = u64::from(location).checked_sub(self.base) else { return out };
        let Ok(mut frames) = self.context.find_frames(address).skip_all_loads() else { return out };
        while let Ok(Some(frame)) = frames.next() {
            let name = frame.function.as_ref().and_then(|f| f.raw_name().ok()).map(|name| name.to_string());
            let place = frame.location.as_ref();
            out.push(SourceSymbol {
                name,
                file: place.and_then(|l| l.file).map(str::to_string),
                line: place.and_then(|l| l.line),
                column: place.and_then(|l| l.column),
            });
        }
        out
    }
}

#[cfg(test)]
#[path = "symbols_tests.rs"]
mod tests;
