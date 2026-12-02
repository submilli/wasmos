//! Recognising an executable image by its first bytes.
//!
//! The kernel runs two kinds of executable file: a WebAssembly module built for this ABI, and
//! a statically linked `linux/riscv64` ELF executable, which the VM layer translates ahead of
//! time into a module of the same shape (`docs/abi.md` §16).

/// The kind of an executable file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageFormat {
    /// A WebAssembly binary (`\0asm`).
    Wasm,
    /// A 64-bit little-endian RISC-V ELF executable (`ET_EXEC` or `ET_DYN`).
    Riscv64Elf,
}

const ELF_MAGIC: &[u8] = b"\x7fELF";
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const EM_RISCV: u16 = 243;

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
        let riscv64 = bytes.starts_with(ELF_MAGIC)
            && bytes.get(4) == Some(&ELFCLASS64)
            && bytes.get(5) == Some(&ELFDATA2LSB)
            && matches!(half(16), Some(ET_EXEC | ET_DYN))
            && half(18) == Some(EM_RISCV);
        riscv64.then_some(Self::Riscv64Elf)
    }
}

#[cfg(test)]
mod tests {
    use super::ImageFormat;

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
    fn recognises_wasm_and_riscv64_executables_only() {
        assert_eq!(ImageFormat::sniff(b"\0asm\x01\0\0\0"), Some(ImageFormat::Wasm));
        assert_eq!(ImageFormat::sniff(&elf(2, 1, 2, 243)), Some(ImageFormat::Riscv64Elf));
        assert_eq!(ImageFormat::sniff(&elf(2, 1, 3, 243)), Some(ImageFormat::Riscv64Elf));
        // x86-64 and arm64 executables, a 32-bit RISC-V one, a big-endian one, a relocatable
        // object and a core file are not executables this kernel runs.
        for other in [elf(2, 1, 2, 62), elf(2, 1, 2, 183), elf(1, 1, 2, 243), elf(2, 2, 2, 243), elf(2, 1, 1, 243), elf(2, 1, 4, 243)] {
            assert_eq!(ImageFormat::sniff(&other), None);
        }
        assert_eq!(ImageFormat::sniff(b"#!/bin/sh\n"), None);
        assert_eq!(ImageFormat::sniff(b""), None);
        // A header cut off before the machine field identifies nothing.
        assert_eq!(ImageFormat::sniff(elf(2, 1, 2, 243).get(..19).unwrap_or(&[])), None);
    }
}
