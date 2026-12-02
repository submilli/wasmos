//! Loads a static `linux/riscv64` ELF executable into the form the translator works on.
//!
//! The file comes from a guest filesystem and is not trusted. Everything derived from it is
//! bounded by its size: code is only what the file holds bytes for, and every address is
//! checked against [`MAX_IMAGE_END`] before anything is sized from it.

use object::elf;
use object::read::elf::{ElfFile64, FileHeader, ProgramHeader};
use object::{Endianness, Object, ObjectSection, ObjectSegment, ObjectSymbol, SectionFlags, SymbolKind};

use crate::Error;

/// Load address given to a position-independent executable (`ET_DYN`). An `ET_EXEC` image keeps
/// the addresses it was linked at.
pub const PIE_LOAD_BIAS: u64 = 0x1_0000;
/// Nothing may be loaded below this: page 0 of a process is never mapped (`docs/abi.md` §3).
pub const MIN_IMAGE_START: u64 = 0x1_0000;
/// No loaded byte may sit at or above this. Far beyond any real executable; it keeps every
/// later computation on addresses clear of overflow.
pub const MAX_IMAGE_END: u64 = 1 << 40;
/// Largest distance from the first to the last code byte: just under 32 MiB. The module's
/// function table has one slot per two bytes of it and one more for the address a signal
/// handler returns to, and the kernel allows a table fewer than `DYN_BASE` slots
/// (`docs/abi.md` §12).
pub const MAX_TEXT_SPAN: u64 = wasmos_abi::DYN_BASE.saturating_sub(3).saturating_mul(2);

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
    pub entry: u64,
    /// Added to every address in the file. Zero for `ET_EXEC`.
    pub bias: u64,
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
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if wasmos_abi::image::ImageFormat::sniff(bytes) != Some(wasmos_abi::image::ImageFormat::Riscv64Elf) {
            return Err(Error::NotRiscv64);
        }
        let file = ElfFile64::<Endianness>::parse(bytes).map_err(malformed)?;
        let endian = file.endian();
        let header = file.elf_header();
        let bias = match header.e_type(endian) {
            elf::ET_EXEC => 0,
            elf::ET_DYN => PIE_LOAD_BIAS,
            _ => return Err(Error::Unsupported("not an executable (ET_EXEC or ET_DYN)")),
        };
        if file.elf_program_headers().iter().any(|ph| ph.p_type(endian) == elf::PT_INTERP) {
            return Err(Error::Unsupported("dynamically linked executables (PT_INTERP)"));
        }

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

        let exec_ranges = exec_ranges(&file, &segments, bias)?;
        let in_exec = |addr: u64| exec_ranges.iter().any(|&(s, e)| addr >= s && addr < e);

        let mut symbols = Vec::new();
        for sym in file.symbols() {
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
        if !in_exec(entry) {
            return Err(Error::Malformed("the entry point is not in executable code".into()));
        }
        Ok(Self { entry, bias, segments, exec_ranges, symbols, debug_sections, phdr, mem_end })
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

/// The address ranges that hold code: sorted, disjoint, and backed by file bytes throughout.
fn exec_ranges(
    file: &ElfFile64<'_, Endianness>,
    segments: &[Segment],
    bias: u64,
) -> Result<Vec<(u64, u64)>, Error> {
    // Bytes the file provides for executable segments. Code can be nowhere else.
    let backed: Vec<(u64, u64)> = segments
        .iter()
        .filter(|s| s.exec)
        .map(|s| (s.vaddr, s.vaddr.saturating_add(s.data.len() as u64)))
        .collect();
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
        ranges.clone_from(&backed);
    }
    // Keep only what a segment backs with file bytes.
    let mut clipped: Vec<(u64, u64)> = ranges
        .iter()
        .flat_map(|&(start, end)| {
            backed.iter().map(move |&(seg_start, seg_end)| (start.max(seg_start), end.min(seg_end)))
        })
        .filter(|&(start, end)| start < end)
        .collect();
    clipped.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (start, end) in clipped {
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    let (Some(first), Some(last)) = (merged.first(), merged.last()) else {
        return Err(Error::Malformed("no executable code".into()));
    };
    if last.1.saturating_sub(first.0) > MAX_TEXT_SPAN {
        return Err(Error::Unsupported("code spans 32 MiB or more"));
    }
    Ok(merged)
}
