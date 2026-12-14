//! Recognising an executable image by its first bytes.
//!
//! The kernel runs two kinds of executable file: a WebAssembly module built for this ABI, and
//! a `linux/riscv64` or `linux/aarch64` ELF executable, which the VM layer translates ahead of
//! time into a module of the same shape (`docs/abi.md` §16 and §18).

/// The kind of an executable file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageFormat {
    /// A WebAssembly binary (`\0asm`).
    Wasm,
    /// A 64-bit little-endian RISC-V ELF executable (`ET_EXEC` or `ET_DYN`).
    Riscv64Elf,
    /// A 64-bit little-endian AArch64 ELF executable (`ET_EXEC` or `ET_DYN`).
    Aarch64Elf,
}

const ELF_MAGIC: &[u8] = b"\x7fELF";
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const EM_RISCV: u16 = 243;
const EM_AARCH64: u16 = 183;

impl ImageFormat {
    /// The format `bytes` starts like, or `None` for anything else (a script, another
    /// architecture's ELF, data).
    ///
    /// Only the identifying header fields are read. Whether the file is one the kernel can
    /// actually run is decided when it is loaded.
    #[must_use]
    pub fn sniff(bytes: &[u8]) -> Option<Self> {
        if bytes.starts_with(b"\0asm") {
            return Some(Self::Wasm);
        }
        let half = |at: usize| Some(u16::from_le_bytes([*bytes.get(at)?, *bytes.get(at.checked_add(1)?)?]));
        let executable = bytes.starts_with(ELF_MAGIC)
            && bytes.get(4) == Some(&ELFCLASS64)
            && bytes.get(5) == Some(&ELFDATA2LSB)
            && matches!(half(16), Some(ET_EXEC | ET_DYN));
        match half(18).filter(|_| executable)? {
            EM_RISCV => Some(Self::Riscv64Elf),
            EM_AARCH64 => Some(Self::Aarch64Elf),
            _ => None,
        }
    }

    /// Whether the file is an ELF executable, which is translated before it runs.
    #[must_use]
    pub const fn is_elf(self) -> bool {
        matches!(self, Self::Riscv64Elf | Self::Aarch64Elf)
    }
}

const PT_INTERP: u32 = 3;
/// Most program headers looked at, and the longest path taken, from a file that may be anything.
const MAX_PROGRAM_HEADERS: u16 = 256;
const MAX_INTERP_PATH: usize = 4096;

/// The dynamic linker an ELF executable asks for (`PT_INTERP`), or `None` for a
/// statically linked one, a file that is no such executable, or a path that is not text.
#[must_use]
pub fn elf_interp(bytes: &[u8]) -> Option<&str> {
    if !ImageFormat::sniff(bytes)?.is_elf() {
        return None;
    }
    let half = |at: usize| Some(u16::from_le_bytes(*bytes.get(at..)?.first_chunk()?));
    let word = |at: usize| Some(u32::from_le_bytes(*bytes.get(at..)?.first_chunk()?));
    let long = |at: usize| usize::try_from(u64::from_le_bytes(*bytes.get(at..)?.first_chunk()?)).ok();
    let (table, entry_size, count) = (long(32)?, usize::from(half(54)?), half(56)?);
    (0..usize::from(count.min(MAX_PROGRAM_HEADERS))).find_map(|index| {
        let header = table.checked_add(index.checked_mul(entry_size)?)?;
        if word(header)? != PT_INTERP {
            return None;
        }
        let (offset, size) = (long(header.checked_add(8)?)?, long(header.checked_add(32)?)?);
        let path = bytes.get(offset..offset.checked_add(size.min(MAX_INTERP_PATH))?)?;
        let path = path.split(|&byte| byte == 0).next()?;
        core::str::from_utf8(path).ok().filter(|path| !path.is_empty())
    })
}

#[cfg(test)]
mod tests {
    use super::{ImageFormat, elf_interp};

    fn elf(class: u8, data: u8, e_type: u16, machine: u16) -> Vec<u8> {
        let mut bytes = b"\x7fELF".to_vec();
        bytes.extend([class, data, 1, 0]);
        bytes.extend([0; 8]);
        bytes.extend(e_type.to_le_bytes());
        bytes.extend(machine.to_le_bytes());
        bytes.extend([0; 44]);
        bytes
    }

    #[test]
    fn recognises_wasm_riscv64_and_aarch64_executables_only() {
        assert_eq!(ImageFormat::sniff(b"\0asm\x01\0\0\0"), Some(ImageFormat::Wasm));
        assert_eq!(ImageFormat::sniff(&elf(2, 1, 2, 243)), Some(ImageFormat::Riscv64Elf));
        assert_eq!(ImageFormat::sniff(&elf(2, 1, 3, 243)), Some(ImageFormat::Riscv64Elf));
        assert_eq!(ImageFormat::sniff(&elf(2, 1, 2, 183)), Some(ImageFormat::Aarch64Elf));
        assert_eq!(ImageFormat::sniff(&elf(2, 1, 3, 183)), Some(ImageFormat::Aarch64Elf));
        // An x86-64 executable, 32-bit ones, a big-endian one, a relocatable object and a
        // core file are not executables this kernel runs.
        for other in [elf(2, 1, 2, 62), elf(1, 1, 2, 183), elf(2, 2, 2, 183), elf(1, 1, 2, 243), elf(2, 2, 2, 243), elf(2, 1, 1, 243), elf(2, 1, 4, 243)] {
            assert_eq!(ImageFormat::sniff(&other), None);
        }
        assert_eq!(ImageFormat::sniff(b"#!/bin/sh\n"), None);
        assert_eq!(ImageFormat::sniff(b""), None);
        // A header cut off before the machine field identifies nothing.
        assert_eq!(ImageFormat::sniff(elf(2, 1, 2, 243).get(..19).unwrap_or(&[])), None);
    }

    /// A RISC-V executable with one program header of type `p_type` that names `path`.
    fn with_program_header(p_type: u32, path: &[u8]) -> Vec<u8> {
        let mut bytes = elf(2, 1, 3, 243);
        bytes.get_mut(32..40).unwrap_or(&mut []).copy_from_slice(&64_u64.to_le_bytes());
        bytes.get_mut(54..56).unwrap_or(&mut []).copy_from_slice(&56_u16.to_le_bytes());
        bytes.get_mut(56..58).unwrap_or(&mut []).copy_from_slice(&1_u16.to_le_bytes());
        let mut header = [0_u8; 56];
        header.get_mut(..4).unwrap_or(&mut []).copy_from_slice(&p_type.to_le_bytes());
        header.get_mut(8..16).unwrap_or(&mut []).copy_from_slice(&120_u64.to_le_bytes());
        header.get_mut(32..40).unwrap_or(&mut []).copy_from_slice(&(path.len() as u64).to_le_bytes());
        bytes.extend(header);
        bytes.extend(path);
        bytes
    }

    #[test]
    fn reads_the_dynamic_linker_an_executable_names() {
        let path = b"/lib/ld-musl-riscv64.so.1\0";
        assert_eq!(elf_interp(&with_program_header(3, path)), Some("/lib/ld-musl-riscv64.so.1"));
        // A loadable segment is not a request for a linker, and neither is an empty path, a
        // path that is not text, or one the file does not hold.
        assert_eq!(elf_interp(&with_program_header(1, path)), None);
        assert_eq!(elf_interp(&with_program_header(3, b"\0")), None);
        assert_eq!(elf_interp(&with_program_header(3, b"\xff\xfe\0")), None);
        let mut cut = with_program_header(3, path);
        cut.truncate(121);
        assert_eq!(elf_interp(&cut), None);
        assert_eq!(elf_interp(&elf(2, 1, 3, 243)), None);
        let mut arm = with_program_header(3, b"/lib/ld-musl-aarch64.so.1\0");
        arm.get_mut(18..20).unwrap_or(&mut []).copy_from_slice(&183_u16.to_le_bytes());
        assert_eq!(elf_interp(&arm), Some("/lib/ld-musl-aarch64.so.1"));
        assert_eq!(elf_interp(b"\0asm\x01\0\0\0"), None);
    }
}
