//! Loads a `linux/aarch64` ELF file into the form the translator works on: an executable, or
//! an object that a program's dynamic linker maps (a shared library, the linker itself).
//!
//! The file comes from a guest filesystem and is not trusted. Everything derived from it is
//! bounded by its size: code is only what the file holds bytes for, and every address is
//! checked against [`MAX_IMAGE_END`] before anything is sized from it.

mod hints;
mod layout;

pub use layout::{object_layout, Load, ObjectLayout};

use object::elf;
use object::read::elf::{ElfFile64, FileHeader, ProgramHeader};
use object::{Endianness, Object, ObjectSection, ObjectSegment, ObjectSymbol, SectionFlags, SymbolKind};

use crate::Error;

/// Load address given to a position-independent executable (`ET_DYN`). An `ET_EXEC` image keeps
/// the addresses it was linked at. An object is translated as if it were loaded here too, and
/// its code adds the difference to where it really is at run time (`lower::Layout::BIAS`).
pub const PIE_LOAD_BIAS: u64 = 0x1_0000;
/// Longest `PT_INTERP` path taken from a file: Linux's `PATH_MAX`.
const MAX_INTERP_PATH: usize = 4096;

/// What a file is translated as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A program: loaded where it was linked, and entered at its entry point.
    Executable,
    /// Something a dynamic linker maps, at an address chosen then: a shared library, or the
    /// linker itself.
    Object,
}
/// Nothing may be loaded below this: page 0 of a process is never mapped (`docs/abi.md` §3).
pub const MIN_IMAGE_START: u64 = 0x1_0000;
/// No loaded byte may sit at or above this. Far beyond any real executable; it keeps every
/// later computation on addresses clear of overflow.
pub const MAX_IMAGE_END: u64 = 1 << 40;
#[derive(Debug)]
pub struct Segment {
    pub vaddr: u64,
    /// The bytes the file provides; whatever the segment occupies beyond them is zero.
    pub data: Vec<u8>,
    pub exec: bool,
}

#[derive(Clone, Debug)]
pub struct Symbol {
    pub addr: u64,
    pub name: String,
    /// `STT_FUNC` (as opposed to an untyped label).
    pub func: bool,
    pub global: bool,
}

/// Where the program headers sit in the loaded image, for the auxiliary vector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgramHeaders {
    pub addr: u64,
    pub entry_size: u64,
    pub count: u64,
}

#[derive(Debug)]
pub struct Image {
    pub kind: Kind,
    /// The entry point. Zero for an object that has none.
    pub entry: u64,
    /// Added to every address in the file. Zero for `ET_EXEC`.
    pub bias: u64,
    /// The dynamic linker an executable names in `PT_INTERP`: it is the one that runs first.
    pub interp: Option<String>,
    /// The executable is itself a dynamic linker, run as a command: it will map other files'
    /// code as one that was named would.
    pub linker: bool,
    /// Addresses of code that the file's relocations store in its data, and function starts
    /// its unwind index and dynamic section name (`hints`).
    pub code_pointers: Vec<u64>,
    pub starts: Vec<u64>,
    pub segments: Vec<Segment>,
    /// Address ranges that hold code, sorted and disjoint. Every byte in them is in the file.
    pub exec_ranges: Vec<(u64, u64)>,
    /// Symbols inside `exec_ranges`, sorted by address.
    pub symbols: Vec<Symbol>,
    /// `.debug_*` sections, by name.
    pub debug_sections: Vec<(String, Vec<u8>)>,
    pub phdr: Option<ProgramHeaders>,
    /// End of the highest loaded byte.
    pub mem_end: u64,
}

fn malformed<E: std::fmt::Display>(error: E) -> Error {
    Error::Malformed(error.to_string())
}

/// `start + len` for a range of the loaded image, refused outside what an image may occupy.
fn image_end(start: u64, len: u64) -> Result<u64, Error> {
    start
        .checked_add(len)
        .filter(|&end| start >= MIN_IMAGE_START && end <= MAX_IMAGE_END)
        .ok_or(Error::Unsupported("a segment lies outside the address range an image may occupy"))
}

impl Image {
    pub fn parse(bytes: &[u8], kind: Kind) -> Result<Self, Error> {
        Self::parse_at(bytes, kind, None)
    }

    /// [`Image::parse`], with a position-independent file taken as loaded with its address 0
    /// at `at` rather than at [`PIE_LOAD_BIAS`]: what an object whose code is built for the
    /// address it is mapped at is translated as (`Options::native`).
    pub fn parse_at(bytes: &[u8], kind: Kind, at: Option<u64>) -> Result<Self, Error> {
        if wasmos_abi::image::ImageFormat::sniff(bytes) != Some(wasmos_abi::image::ImageFormat::Aarch64Elf) {
            return Err(Error::NotAarch64);
        }
        let file = ElfFile64::<Endianness>::parse(bytes).map_err(malformed)?;
        let endian = file.endian();
        let header = file.elf_header();
        let bias = match (header.e_type(endian), kind) {
            (elf::ET_EXEC, Kind::Executable) => 0,
            (elf::ET_DYN, _) => match at {
                Some(at) if at % 4096 != 0 => return Err(Error::Unsupported("a load address that is not a page's")),
                Some(at) => at,
                None => PIE_LOAD_BIAS,
            },
            (elf::ET_EXEC, Kind::Object) => {
                return Err(Error::Unsupported("an object that is not position-independent (ET_EXEC)"))
            }
            _ => return Err(Error::Unsupported("not an executable (ET_EXEC or ET_DYN)")),
        };
        // An object may name an interpreter too (`libc.so.6` does); whoever maps it is one.
        let interp = match kind {
            Kind::Executable => interp_path(&file, bytes)?,
            Kind::Object => None,
        };

        let mut segments = Vec::new();
        let mut mem_end = 0;
        for seg in file.segments() {
            let exec = matches!(seg.flags(), object::SegmentFlags::Elf { p_flags, .. } if p_flags.0 & elf::PF_X.0 != 0);
            let vaddr = seg.address().wrapping_add(bias);
            let data = seg.data().map_err(malformed)?.to_vec();
            if data.len() as u64 > seg.size() {
                return Err(Error::Malformed("a segment's file size exceeds its memory size".into()));
            }
            mem_end = mem_end.max(image_end(vaddr, seg.size())?);
            segments.push(Segment { vaddr, data, exec });
        }
        if segments.is_empty() {
            return Err(Error::Malformed("no PT_LOAD segments".into()));
        }

        let backed: Vec<(u64, u64)> = segments
            .iter()
            .filter(|s| s.exec)
            .map(|s| (s.vaddr, s.vaddr.saturating_add(s.data.len() as u64)))
            .collect();
        let exec_ranges = exec_ranges(&file, &backed, bias)?;
        // Segments may name the same bytes of the file at different addresses. Everything the
        // translator builds is sized by the code, so the code is held to the file's size.
        let code = exec_ranges.iter().map(|&(start, end)| end.saturating_sub(start)).fold(0, u64::saturating_add);
        if code > bytes.len() as u64 {
            return Err(Error::Unsupported("more code than the file has bytes"));
        }
        let in_exec = |addr: u64| exec_ranges.iter().any(|&(s, e)| addr >= s && addr < e);

        let mut symbols = Vec::new();
        // A stripped library still has the symbols it exports.
        for sym in file.symbols().chain(file.dynamic_symbols()) {
            let func = match sym.kind() {
                SymbolKind::Text => true,
                SymbolKind::Unknown | SymbolKind::Label => false,
                _ => continue,
            };
            let Ok(name) = sym.name() else { continue };
            // Mapping symbols (`$x`, `$d`) and assembler-local labels mark no function.
            if name.is_empty() || name.starts_with('$') || name.starts_with(".L") {
                continue;
            }
            let addr = sym.address().wrapping_add(bias);
            if in_exec(addr) {
                symbols.push(Symbol { addr, name: name.to_string(), func, global: sym.is_global() });
            }
        }
        symbols.sort_by_key(|s| (s.addr, !s.func, !s.global));

        let debug_sections = file
            .sections()
            .filter_map(|s| {
                let name = s.name().ok()?;
                if !name.starts_with(".debug_") {
                    return None;
                }
                Some((name.to_string(), s.uncompressed_data().ok()?.into_owned()))
            })
            .collect();

        let phoff = header.e_phoff(endian);
        let phdr = file.elf_program_headers().iter().find_map(|ph| {
            if ph.p_type(endian) != elf::PT_LOAD {
                return None;
            }
            let within = phoff.checked_sub(ph.p_offset(endian)).filter(|&at| at < ph.p_filesz(endian))?;
            Some(ProgramHeaders {
                addr: ph.p_vaddr(endian).wrapping_add(bias).wrapping_add(within),
                entry_size: u64::from(header.e_phentsize(endian)),
                count: u64::from(header.e_phnum(endian)),
            })
        });

        let entry = header.e_entry(endian).wrapping_add(bias);
        let entry = match kind {
            Kind::Executable if !in_exec(entry) => {
                return Err(Error::Malformed("the entry point is not in executable code".into()));
            }
            // A library has none; the dynamic linker has one, and it is where a process starts.
            Kind::Object if !in_exec(entry) => 0,
            _ => entry,
        };
        let hints = hints::read(&file, &segments, bias);
        let linker = is_linker(&file, bytes, kind);
        if kind == Kind::Object && hints.text_relocations {
            // The linker would rewrite code that has been translated already.
            return Err(Error::Unsupported("an object with relocations in its code (DT_TEXTREL)"));
        }
        let keep = |addrs: Vec<u64>| addrs.into_iter().filter(|&addr| addr & 3 == 0 && in_exec(addr)).collect();
        let (code_pointers, starts) = (keep(hints.code_pointers), keep(hints.starts));
        Ok(Self { kind, entry, bias, interp, linker, code_pointers, starts, segments, exec_ranges, symbols, debug_sections, phdr, mem_end })
    }

    /// The loaded bytes at `addr` up to the end of their segment's file data.
    pub fn bytes_at(&self, addr: u64) -> Option<&[u8]> {
        self.segments.iter().find_map(|s| {
            let off = usize::try_from(addr.checked_sub(s.vaddr)?).ok()?;
            s.data.get(off..).filter(|rest| !rest.is_empty())
        })
    }

    pub fn in_exec(&self, addr: u64) -> bool {
        self.exec_ranges.iter().any(|&(s, e)| addr >= s && addr < e)
    }

    /// Lowest and highest code address.
    pub fn text_span(&self) -> (u64, u64) {
        let start = self.exec_ranges.first().map_or(0, |r| r.0);
        let end = self.exec_ranges.last().map_or(0, |r| r.1);
        (start, end)
    }
}

/// Whether `file`, taken as `kind`, is a dynamic linker run as a command: an executable that
/// can be loaded anywhere, names no linker of its own, and is a shared object by name. A
/// static position-independent executable has no such name.
fn is_linker(file: &ElfFile64<'_, Endianness>, bytes: &[u8], kind: Kind) -> bool {
    let endian = file.endian();
    let named = file.elf_program_headers().iter().any(|ph| ph.p_type(endian) == elf::PT_INTERP);
    kind == Kind::Executable
        && file.elf_header().e_type(endian) == elf::ET_DYN
        && !named
        && hints::has_soname(file, bytes)
}

/// The path in `PT_INTERP`, if the file has one.
fn interp_path(file: &ElfFile64<'_, Endianness>, bytes: &[u8]) -> Result<Option<String>, Error> {
    let endian = file.endian();
    let Some(ph) = file.elf_program_headers().iter().find(|ph| ph.p_type(endian) == elf::PT_INTERP) else {
        return Ok(None);
    };
    let bad = || Error::Malformed("PT_INTERP is not a path in the file".into());
    let path = ph.data(endian, bytes).map_err(|()| bad())?;
    let path = path.split(|&byte| byte == 0).next().unwrap_or_default();
    if path.is_empty() || path.len() > MAX_INTERP_PATH {
        return Err(bad());
    }
    std::str::from_utf8(path).map(|path| Some(path.to_string())).map_err(|_| bad())
}

/// The address ranges that hold code: sorted, disjoint, and backed by file bytes throughout.
/// `backed` is what the file provides bytes for in executable segments: code can be nowhere
/// else.
fn exec_ranges(
    file: &ElfFile64<'_, Endianness>,
    backed: &[(u64, u64)],
    bias: u64,
) -> Result<Vec<(u64, u64)>, Error> {
    // Prefer section headers: a linker may put headers and read-only data in the executable
    // segment. A stripped file has none, and then the whole segment is taken as code.
    let mut ranges: Vec<(u64, u64)> = file
        .sections()
        .filter(|s| {
            matches!(s.flags(), SectionFlags::Elf { sh_flags, .. }
                if sh_flags.0 & elf::SHF_EXECINSTR.0 != 0 && sh_flags.0 & elf::SHF_ALLOC.0 != 0)
        })
        .map(|s| {
            let start = s.address().wrapping_add(bias);
            (start, start.saturating_add(s.size()))
        })
        .collect();
    if ranges.is_empty() {
        ranges = backed.to_vec();
    }
    // Keep only what a segment backs with file bytes.
    let mut clipped: Vec<(u64, u64)> = ranges
        .iter()
        .flat_map(|&(start, end)| {
            backed.iter().map(move |&(seg_start, seg_end)| (start.max(seg_start), end.min(seg_end)))
        })
        .filter(|&(start, end)| start < end)
        .collect();
    // An instruction is four bytes at a multiple of four.
    for range in &mut clipped {
        *range = (range.0.next_multiple_of(4), range.1 & !3);
    }
    clipped.retain(|&(start, end)| start < end);
    clipped.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (start, end) in clipped {
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    if merged.is_empty() {
        return Err(Error::Malformed("no executable code".into()));
    }
    Ok(merged)
}
