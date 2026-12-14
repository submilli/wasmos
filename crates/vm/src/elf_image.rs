//! The ELF executables the VM runs: which translator a file goes to, and what the rest of
//! the VM needs to know of it without knowing which (`docs/arch.md` §8.12, §8.15).
//!
//! A `linux/riscv64` file is translated by `wasmos-rv64-aot` and a `linux/aarch64` one by
//! `wasmos-aarch64-aot`. The two produce modules of the same shape: an ABI v2 module whose
//! globals are the program's registers, bound to the other modules of its process by names
//! (`elf_link`). What differs is here: the translator, the names and the registers.

#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};
use wasmos_abi::image::ImageFormat;
use wasmos_abi::TargetHeader;
use wasmtime::{Engine, Module, Val};

use crate::fault::VmResult;
use crate::{aarch64, rv64};

/// The slots of the code directory are the same size whichever translator made the modules.
pub(crate) const DIRECTORY_SHIFT: u32 = wasmos_rv64_aot::DIRECTORY_SHIFT;
const _: () = assert!(wasmos_aarch64_aot::DIRECTORY_SHIFT == DIRECTORY_SHIFT);

/// The instruction set of a translated executable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ElfArch {
    Riscv64,
    Aarch64,
}

/// What a register of a translated program is kept in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RegisterKind {
    I64,
    F64,
    V128,
}

impl RegisterKind {
    /// A register's value as the engine holds it.
    pub(crate) fn val(self, bits: u128) -> Val {
        match self {
            Self::I64 => Val::I64(bits as i64),
            Self::F64 => Val::F64(bits as u64),
            Self::V128 => Val::V128(bits.into()),
        }
    }

    pub(crate) fn bits(value: &Val) -> u128 {
        match value {
            Val::I64(value) => u128::from(value.cast_unsigned()),
            Val::F64(bits) => u128::from(*bits),
            Val::V128(value) => value.as_u128(),
            _ => 0,
        }
    }
}

/// The names the modules of a dynamically linked process are bound to each other by, and
/// the globals of its register file (`docs/abi.md` §16.10, §18.10).
pub(crate) struct LinkAbi {
    /// The import module of an object, and with a `.` the prefix of the export names.
    pub(crate) module: &'static str,
    pub(crate) directory: &'static str,
    pub(crate) arrive: &'static str,
    pub(crate) bias: &'static str,
    /// The executable's function that delivers a signal, where what runs the code a process
    /// generates needs one (`elf_dyn`).
    pub(crate) signal: Option<&'static str>,
    /// The globals of the register file, by index. Global 0 is the kernel block pointer.
    pub(crate) registers: core::ops::Range<u32>,
    pub(crate) register_name: fn(u32) -> String,
    pub(crate) register_kind: fn(u32) -> RegisterKind,
    pub(crate) sp: u32,
    pub(crate) pc: u32,
    /// The page a thread keeps register state in that is not in globals, or zero.
    pub(crate) vstate: u32,
    pub(crate) reserved_addr: u32,
}

static RISCV64: LinkAbi = {
    use wasmos_rv64_aot::link;
    LinkAbi {
        module: link::MODULE,
        directory: link::DIRECTORY,
        arrive: link::ARRIVE,
        bias: link::BIAS,
        signal: None,
        registers: link::REGISTERS,
        register_name: link::register_name,
        register_kind: |global| if link::is_float(global) { RegisterKind::F64 } else { RegisterKind::I64 },
        sp: link::SP,
        pc: link::PC,
        vstate: link::VSTATE,
        reserved_addr: link::RESERVED_ADDR,
    }
};

static AARCH64: LinkAbi = {
    use wasmos_aarch64_aot::link;
    LinkAbi {
        module: link::MODULE,
        directory: link::DIRECTORY,
        arrive: link::ARRIVE,
        bias: link::BIAS,
        signal: Some(link::SIGNAL),
        registers: link::REGISTERS,
        register_name: link::register_name,
        register_kind: |global| if link::is_vector(global) { RegisterKind::V128 } else { RegisterKind::I64 },
        sp: link::SP,
        pc: link::PC,
        vstate: link::VSTATE,
        reserved_addr: link::RESERVED_ADDR,
    }
};

/// One `PT_LOAD` segment, with the addresses the file states.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ElfLoad {
    pub(crate) vaddr: u64,
    pub(crate) offset: u64,
    pub(crate) file_size: u64,
    pub(crate) mem_size: u64,
    pub(crate) write: bool,
    pub(crate) exec: bool,
}

/// The layout of an executable or an object, as its translator reads it (`ObjectLayout` of
/// either).
#[derive(Clone, Debug)]
pub(crate) struct ElfLayout {
    /// The address the translation gave the file's address 0.
    pub(crate) base: u64,
    pub(crate) loads: Vec<ElfLoad>,
    pub(crate) entry: u64,
    /// The address ranges the translated module has functions for, as translated.
    pub(crate) code: Vec<(u64, u64)>,
    /// An executable's `PT_INTERP`.
    pub(crate) interp: Option<String>,
    /// An executable that is a dynamic linker itself, run as a command.
    pub(crate) linker: bool,
}

macro_rules! layout_of {
    ($translator:ident, $bytes:expr, $object:expr) => {{
        let kind = if $object { $translator::Kind::Object } else { $translator::Kind::Executable };
        $translator::object_layout($bytes, kind).map_err(|e| e.to_string()).map(|layout| ElfLayout {
            base: layout.base,
            loads: layout
                .loads
                .iter()
                .map(|load| ElfLoad {
                    vaddr: load.vaddr,
                    offset: load.offset,
                    file_size: load.file_size,
                    mem_size: load.mem_size,
                    write: load.write,
                    exec: load.exec,
                })
                .collect(),
            entry: layout.entry,
            code: layout.code,
            interp: layout.interp,
            linker: layout.linker,
        })
    }};
}

impl ElfLayout {
    /// What the translated module's `bias` global holds when the file's address 0 is loaded
    /// at `load_base`.
    pub(crate) const fn bias(&self, load_base: u64) -> u64 {
        load_base.wrapping_sub(self.base)
    }

    /// The lowest address of a segment and the end of the highest, as the file states them.
    pub(crate) fn span(&self) -> (u64, u64) {
        let start = self.loads.iter().map(|load| load.vaddr).min().unwrap_or(0);
        let end = self.loads.iter().map(|load| load.vaddr.saturating_add(load.mem_size)).max().unwrap_or(0);
        (start, end)
    }

    /// Where the file's address 0 is when the bytes at `offset` of the file are mapped at
    /// `addr` as code, if a segment of code has those bytes. A linker maps a segment from the
    /// start of the page its first byte is in, so `offset` may be up to a page before the
    /// segment.
    pub(crate) fn load_base(&self, addr: u64, offset: u64) -> Option<u64> {
        const PAGE_MASK: u64 = 4095;
        let load = self.loads.iter().filter(|load| load.exec).find(|load| {
            offset >= load.offset & !PAGE_MASK && offset < load.offset.saturating_add(load.file_size)
        })?;
        // The byte at `offset` has the address `vaddr - load.offset + offset`.
        Some(addr.wrapping_sub(load.vaddr.wrapping_sub(load.offset).wrapping_add(offset)))
    }
}

impl ElfArch {
    /// The instruction set of `bytes`, if it is an executable the VM translates.
    pub(crate) fn of(bytes: &[u8]) -> Option<Self> {
        match ImageFormat::sniff(bytes)? {
            ImageFormat::Riscv64Elf => Some(Self::Riscv64),
            ImageFormat::Aarch64Elf => Some(Self::Aarch64),
            ImageFormat::Wasm => None,
        }
    }

    /// The target header of every module its translator makes.
    pub(crate) const fn target_header(self) -> TargetHeader {
        match self {
            Self::Riscv64 => rv64::TARGET_HEADER,
            Self::Aarch64 => aarch64::TARGET_HEADER,
        }
    }

    /// Translates and compiles `elf`: as an executable, or with `object` as what a dynamic
    /// linker maps.
    pub(crate) fn compile(self, engine: &Engine, elf: &[u8], object: bool) -> VmResult<Module> {
        match (self, object) {
            (Self::Riscv64, true) => rv64::compile_object(engine, elf),
            (Self::Riscv64, false) => rv64::compile(engine, elf),
            (Self::Aarch64, _) => aarch64::compile(engine, elf, object),
        }
    }

    /// The layout of `elf`, taken as an executable or with `object` as what a linker maps.
    /// The error says why its translator refuses the file.
    pub(crate) fn layout(self, elf: &[u8], object: bool) -> Result<ElfLayout, String> {
        match self {
            Self::Riscv64 => layout_of!(wasmos_rv64_aot, elf, object),
            Self::Aarch64 => layout_of!(wasmos_aarch64_aot, elf, object),
        }
    }

    pub(crate) fn link(self) -> &'static LinkAbi {
        match self {
            Self::Riscv64 => &RISCV64,
            Self::Aarch64 => &AARCH64,
        }
    }
}

/// Adds to a cache key for `bytes` what decides the compiled code besides the bytes: the
/// translator that turns them into it. A changed translator therefore misses every cache, in
/// memory and on disk, with no version to bump. Adds nothing for a WebAssembly module, whose
/// key is unchanged.
pub(crate) fn mix_cache_key(hasher: &mut Sha256, bytes: &[u8]) {
    match ElfArch::of(bytes) {
        Some(ElfArch::Riscv64) => rv64::mix_cache_key(hasher, bytes),
        Some(ElfArch::Aarch64) => {
            let (tag, fingerprint) = aarch64::CACHE_KEY;
            hasher.update(tag);
            hasher.update(fingerprint.as_bytes());
        }
        None => {}
    }
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::{ElfArch, mix_cache_key};

    fn elf(machine: u16) -> Vec<u8> {
        let mut elf = b"\x7fELF\x02\x01\x01".to_vec();
        elf.resize(16, 0);
        elf.extend(2_u16.to_le_bytes());
        elf.extend(machine.to_le_bytes());
        elf.resize(64, 0);
        elf
    }

    fn key(bytes: &[u8]) -> Vec<u8> {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        mix_cache_key(&mut hasher, bytes);
        hasher.finalize().to_vec()
    }

    #[test]
    fn each_translator_is_in_the_cache_key_of_its_executables_only() {
        let (riscv, arm) = (elf(243), elf(183));
        assert_eq!(ElfArch::of(&riscv), Some(ElfArch::Riscv64));
        assert_eq!(ElfArch::of(&arm), Some(ElfArch::Aarch64));
        assert_ne!(key(&arm), Sha256::digest(&arm).to_vec());
        assert_ne!(key(&riscv), Sha256::digest(&riscv).to_vec());

        // A WebAssembly module keeps the key it always had, so existing caches stay valid.
        let wasm = b"\0asm\x01\0\0\0";
        assert_eq!(ElfArch::of(wasm), None);
        assert_eq!(key(wasm), Sha256::digest(wasm).to_vec());
    }
}
