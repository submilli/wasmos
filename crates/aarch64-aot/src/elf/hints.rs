//! Where a file's own metadata says code is, beyond its symbol tables.
//!
//! A shared library from a distribution is stripped: it has the symbols it exports and
//! nothing for the functions it keeps to itself. Two things every such file still carries
//! tell where those are, because the program needs them at run time:
//!
//! - the **dynamic section**: the relative relocations (`DT_RELA`, `DT_RELR`) are the absolute
//!   addresses the file's data holds once loaded, and the ones that point into code are
//!   function pointers: tables of virtual functions, callbacks, initialisers. With `RELA`
//!   the address is in the relocation and the data may hold zero, so reading the data alone
//!   (`Program::scan_code_pointers`) finds nothing in a position-independent file;
//! - the **unwind index** (`.eh_frame_hdr`, found through `PT_GNU_EH_FRAME`): a sorted table
//!   with one entry per function that has unwind information, which in C and C++ code built
//!   for a distribution is every function.
//!
//! Everything here is a hint. A wrong address only adds a function start or an entry point
//! that is never used; a missing one leaves a function to be found by the calls to it.

use std::collections::BTreeMap;

use object::elf;
use object::read::elf::{ElfFile64, ProgramHeader};
use object::Endianness;

use super::Segment;

#[derive(Debug, Default)]
pub struct Hints {
    /// Addresses the relative relocations store in the file's data.
    pub code_pointers: Vec<u64>,
    /// Addresses where a function starts.
    pub starts: Vec<u64>,
    /// The file asks for relocations to be applied to its code.
    pub text_relocations: bool,
}

/// Dynamic section tags (`Elf64_Dyn::d_tag`) and the one flag of `DT_FLAGS` read here.
const DT_NULL: u64 = 0;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_INIT: u64 = 12;
const DT_FINI: u64 = 13;
const DT_TEXTREL: u64 = 22;
const DT_SONAME: u64 = 14;
const DT_FLAGS: u64 = 30;
const DT_RELRSZ: u64 = 35;
const DT_RELR: u64 = 36;
const DF_TEXTREL: u64 = 4;
/// Relocation types whose addend is an address in the object.
const R_AARCH64_RELATIVE: u64 = 1027;
const R_AARCH64_IRELATIVE: u64 = 1032;

/// `DW_EH_PE_udata4` and `DW_EH_PE_sdata4`: the four-byte value formats.
const PE_UDATA4: u8 = 0x03;
const PE_SDATA4: u8 = 0x0b;
/// `DW_EH_PE_datarel | DW_EH_PE_sdata4`: relative to the start of `.eh_frame_hdr`, which is the
/// one table format linkers write.
const PE_DATAREL_SDATA4: u8 = 0x3b;

/// Whether the file's dynamic section gives it a name to be linked by (`DT_SONAME`): it is a
/// shared object, whatever else it is.
pub fn has_soname(file: &ElfFile64<'_, Endianness>, bytes: &[u8]) -> bool {
    let endian = file.endian();
    let dynamic = file.elf_program_headers().iter().find(|ph| ph.p_type(endian) == elf::PT_DYNAMIC);
    let table = dynamic.and_then(|ph| ph.data(endian, bytes).ok()).unwrap_or_default();
    let tags = table.as_chunks::<16>().0.iter().map(|entry| halves(entry).0);
    tags.take_while(|&tag| tag != DT_NULL).any(|tag| tag == DT_SONAME)
}

/// The loaded image, read by address.
struct Loaded<'a> {
    segments: &'a [Segment],
    bias: u64,
    /// Most addresses taken from the file: no more than it has room to relocate.
    limit: usize,
}

impl Loaded<'_> {
    /// The file's bytes from `addr` to the end of their segment, at most `len` of them.
    fn bytes(&self, addr: u64, len: u64) -> &[u8] {
        let rest = self.segments.iter().find_map(|s| {
            let off = usize::try_from(addr.checked_sub(s.vaddr)?).ok()?;
            s.data.get(off..)
        });
        let rest = rest.unwrap_or_default();
        let len = usize::try_from(len).unwrap_or(usize::MAX).min(rest.len());
        rest.get(..len).unwrap_or_default()
    }

    fn word(&self, addr: u64) -> Option<u64> {
        self.bytes(addr, 8).first_chunk::<8>().map(|word| u64::from_le_bytes(*word))
    }

    fn push(&self, out: &mut Vec<u64>, value: u64) {
        if out.len() < self.limit {
            out.push(value.wrapping_add(self.bias));
        }
    }
}

fn halves(entry: &[u8; 16]) -> (u64, u64) {
    let (low, high) = entry.split_at(8);
    let word = |half: &[u8]| half.first_chunk::<8>().map_or(0, |word| u64::from_le_bytes(*word));
    (word(low), word(high))
}

pub fn read(file: &ElfFile64<'_, Endianness>, segments: &[Segment], bias: u64) -> Hints {
    let endian = file.endian();
    let limit = segments.iter().map(|s| s.data.len()).fold(0, usize::saturating_add) / 8;
    let loaded = Loaded { segments, bias, limit };
    let mut hints = Hints::default();
    for ph in file.elf_program_headers() {
        let (addr, len) = (ph.p_vaddr(endian).wrapping_add(bias), ph.p_filesz(endian));
        match ph.p_type(endian) {
            elf::PT_DYNAMIC => dynamic(&loaded, loaded.bytes(addr, len), &mut hints),
            elf::PT_GNU_EH_FRAME => unwind_index(&loaded, addr, loaded.bytes(addr, len), &mut hints),
            _ => {}
        }
    }
    hints
}

/// Reads the dynamic section `table`: the first value of each tag.
fn dynamic(loaded: &Loaded<'_>, table: &[u8], hints: &mut Hints) {
    let mut tags: BTreeMap<u64, u64> = BTreeMap::new();
    for entry in table.as_chunks::<16>().0 {
        let (tag, value) = halves(entry);
        if tag == DT_NULL {
            break;
        }
        tags.entry(tag).or_insert(value);
    }
    let tag = |tag: u64| tags.get(&tag).copied();
    hints.text_relocations =
        tag(DT_TEXTREL).is_some() || tag(DT_FLAGS).is_some_and(|flags| flags & DF_TEXTREL != 0);
    for start in [tag(DT_INIT), tag(DT_FINI)].into_iter().flatten() {
        loaded.push(&mut hints.starts, start);
    }
    if let (Some(addr), Some(size)) = (tag(DT_RELA), tag(DT_RELASZ)) {
        // `Elf64_Rela`: offset, info (the type in its low half), addend.
        for entry in loaded.bytes(addr.wrapping_add(loaded.bias), size).as_chunks::<24>().0 {
            let (_, rest) = entry.split_at(8);
            let Some(&(info, addend)) = rest.first_chunk::<16>().map(halves).as_ref() else { continue };
            let kind = info & 0xffff_ffff;
            if kind == R_AARCH64_RELATIVE || kind == R_AARCH64_IRELATIVE {
                loaded.push(&mut hints.code_pointers, addend);
            }
        }
    }
    if let (Some(addr), Some(size)) = (tag(DT_RELR), tag(DT_RELRSZ)) {
        relr(loaded, loaded.bytes(addr.wrapping_add(loaded.bias), size), &mut hints.code_pointers);
    }
}

/// Packed relative relocations: an even entry is the address of a word to relocate, and an odd
/// one a bitmap of which of the 63 words after the last address are relocated too. The value
/// is the one the file holds in that word.
fn relr(loaded: &Loaded<'_>, table: &[u8], out: &mut Vec<u64>) {
    let mut take = |at: u64| {
        if let Some(value) = loaded.word(at) {
            loaded.push(out, value);
        }
    };
    let mut next = 0_u64;
    for entry in table.as_chunks::<8>().0 {
        let entry = u64::from_le_bytes(*entry);
        if entry & 1 == 0 {
            let at = entry.wrapping_add(loaded.bias);
            take(at);
            next = at.wrapping_add(8);
        } else {
            let mut bits = entry >> 1;
            let mut at = next;
            while bits != 0 {
                if bits & 1 != 0 {
                    take(at);
                }
                bits >>= 1;
                at = at.wrapping_add(8);
            }
            next = next.wrapping_add(63 * 8);
        }
    }
}

/// `.eh_frame_hdr` at `addr`: a version, three encodings, the address of `.eh_frame`, a count,
/// and that many pairs of a function's start and its unwind entry.
fn unwind_index(loaded: &Loaded<'_>, addr: u64, header: &[u8], hints: &mut Hints) {
    let Some((&[version, frame_enc, count_enc, table_enc], rest)) = header.split_first_chunk::<4>() else { return };
    let four_bytes = matches!(frame_enc & 0x0f, PE_UDATA4 | PE_SDATA4);
    if version != 1 || !four_bytes || count_enc != PE_UDATA4 || table_enc != PE_DATAREL_SDATA4 {
        return;
    }
    let Some((count, table)) = rest.get(4..).and_then(|rest| rest.split_first_chunk::<4>()) else { return };
    let count = usize::try_from(u32::from_le_bytes(*count)).unwrap_or(usize::MAX);
    for pair in table.as_chunks::<8>().0.iter().take(count) {
        let Some(start) = pair.first_chunk::<4>() else { continue };
        let start = addr.wrapping_add_signed(i64::from(i32::from_le_bytes(*start)));
        // `push` adds the bias, which `addr` already has.
        loaded.push(&mut hints.starts, start.wrapping_sub(loaded.bias));
    }
}
