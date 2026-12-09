//! What whoever loads a file needs to know about it, read without translating it: where its
//! segments go, where its code is, and which dynamic linker an executable asks for.

use object::elf;
use object::read::elf::{ElfFile64, FileHeader, ProgramHeader};
use object::Endianness;

use super::{exec_ranges, image_end, interp_path, is_linker, malformed, Kind, PIE_LOAD_BIAS};
use crate::tables::Tables;
use crate::Error;

/// One `PT_LOAD` segment, with the addresses the file states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Load {
    pub vaddr: u64,
    pub offset: u64,
    pub file_size: u64,
    pub mem_size: u64,
    pub write: bool,
    pub exec: bool,
}

/// The layout of an executable or an object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectLayout {
    /// The address the translation gave the file's address 0. An executable is loaded there;
    /// an object is loaded anywhere, and its module is told the difference
    /// ([`ObjectLayout::bias`]).
    pub base: u64,
    /// The segments, in the file's order.
    pub loads: Vec<Load>,
    /// The entry point, as the file states it; zero if it is not in code.
    pub entry: u64,
    /// The address ranges the translated module has functions for, as translated: add
    /// [`ObjectLayout::bias`] for where they are in a process.
    pub code: Vec<(u64, u64)>,
    /// An executable's `PT_INTERP`.
    pub interp: Option<String>,
    /// An executable that is a dynamic linker itself, run as a command. Like one with a
    /// `PT_INTERP`, its process is made of the code of several files.
    pub linker: bool,
}

impl ObjectLayout {
    /// What the translated module's `rv64.bias` global holds when the file's address 0 is
    /// loaded at `load_base`.
    #[must_use]
    pub const fn bias(&self, load_base: u64) -> u64 {
        load_base.wrapping_sub(self.base)
    }

    /// The lowest address of a segment and the end of the highest, as the file states them.
    #[must_use]
    pub fn span(&self) -> (u64, u64) {
        let start = self.loads.iter().map(|load| load.vaddr).min().unwrap_or(0);
        let end = self.loads.iter().map(|load| load.vaddr.saturating_add(load.mem_size)).max().unwrap_or(0);
        (start, end)
    }

    /// Where the file's address 0 is when the bytes at `offset` of the file are mapped at
    /// `addr` as code, if a segment of code has those bytes. A linker maps a segment from the
    /// start of the page its first byte is in, so `offset` may be up to a page before the
    /// segment.
    #[must_use]
    pub fn load_base(&self, addr: u64, offset: u64) -> Option<u64> {
        const PAGE: u64 = 4096;
        let load = self.loads.iter().filter(|load| load.exec).find(|load| {
            offset >= load.offset & !(PAGE - 1) && offset < load.offset.saturating_add(load.file_size)
        })?;
        // The byte at `offset` has the address `vaddr - load.offset + offset`.
        Some(addr.wrapping_sub(load.vaddr.wrapping_sub(load.offset).wrapping_add(offset)))
    }
}

/// Reads the layout of `elf`, taken as `kind`. Refuses what [`crate::translate`] and
/// [`crate::translate_object`] refuse for the file's shape; it does not look at the code.
pub fn object_layout(elf: &[u8], kind: Kind) -> Result<ObjectLayout, Error> {
    if wasmos_abi::image::ImageFormat::sniff(elf) != Some(wasmos_abi::image::ImageFormat::Riscv64Elf) {
        return Err(Error::NotRiscv64);
    }
    let file = ElfFile64::<Endianness>::parse(elf).map_err(malformed)?;
    let endian = file.endian();
    let header = file.elf_header();
    let base = match (header.e_type(endian), kind) {
        (elf::ET_EXEC, Kind::Executable) => 0,
        (elf::ET_DYN, _) => PIE_LOAD_BIAS,
        _ => return Err(Error::Unsupported("not a position-independent object or an executable")),
    };
    let mut loads = Vec::new();
    let mut backed = Vec::new();
    for ph in file.elf_program_headers().iter().filter(|ph| ph.p_type(endian) == elf::PT_LOAD) {
        let load = Load {
            vaddr: ph.p_vaddr(endian),
            offset: ph.p_offset(endian),
            file_size: ph.p_filesz(endian),
            mem_size: ph.p_memsz(endian),
            write: ph.p_flags(endian).0 & elf::PF_W.0 != 0,
            exec: ph.p_flags(endian).0 & elf::PF_X.0 != 0,
        };
        if load.file_size > load.mem_size || ph.data(endian, elf).is_err() {
            return Err(Error::Malformed("a segment is not in the file, or larger there than in memory".into()));
        }
        let start = load.vaddr.wrapping_add(base);
        image_end(start, load.mem_size)?;
        if load.exec {
            backed.push((start, start.saturating_add(load.file_size)));
        }
        loads.push(load);
    }
    if loads.is_empty() {
        return Err(Error::Malformed("no PT_LOAD segments".into()));
    }
    let ranges = exec_ranges(&file, &backed, base)?;
    let code = Tables::plan(&ranges)?.spans.iter().map(|span| (span.base, span.end())).collect();
    let entry = header.e_entry(endian);
    let in_code = ranges.iter().any(|&(start, end)| (start..end).contains(&entry.wrapping_add(base)));
    let interp = match kind {
        Kind::Executable => interp_path(&file, elf)?,
        Kind::Object => None,
    };
    let linker = is_linker(&file, elf, kind);
    Ok(ObjectLayout { base, loads, entry: if in_code { entry } else { 0 }, code, interp, linker })
}
