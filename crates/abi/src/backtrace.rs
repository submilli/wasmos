//! Guest-callable backtrace and DWARF symbolication ABI (`linux.SYS_backtrace` and
//! `linux.SYS_backtrace_symbolize`, `docs/abi.md` §5.3 & §15).
//!
//! Because WebAssembly call frames live outside guest linear memory, guest runtimes
//! (`musl` `backtrace()`/`backtrace_symbols()`, `libunwind`, Rust `RUST_BACKTRACE=1`,
//! Python `faulthandler`) capture opaque 64-bit frame PC tokens via `SYS_backtrace` and
//! symbolize them via `SYS_backtrace_symbolize` into a caller-provided stack buffer with
//! zero guest allocations (async-signal-safe).

#![forbid(unsafe_code)]

use crate::Errno;

/// Maximum frames captured in a single `SYS_backtrace` call.
pub const MAX_BACKTRACE_FRAMES: usize = 256;

/// Bit 63 marks a packed WebAssembly frame PC token (linear-memory RV64 PCs have bit 63 clear).
pub const WASM_PC_TAG_BIT: u64 = 1_u64 << 63;

/// Bit 62 marks that the low 32-bit `offset` field holds a fallback Wasm function index rather
/// than a `.wasm` file byte offset (used when a module was compiled without an address map).
pub const WASM_PC_FUNC_INDEX_BIT: u64 = 1_u64 << 62;

/// `BacktraceSym::flags` bit 0: frame metadata came from DWARF debug information.
pub const BACKTRACE_SYM_FLAG_HAS_DWARF: u32 = 1 << 0;
/// `BacktraceSym::flags` bit 1: frame is a DWARF-inlined subroutine frame.
pub const BACKTRACE_SYM_FLAG_INLINED: u32 = 1 << 1;
/// `BacktraceSym::flags` bit 2: one or more strings were truncated or omitted to fit `out_cap`.
pub const BACKTRACE_SYM_FLAG_TRUNCATED: u32 = 1 << 2;

/// Packed 64-bit WebAssembly frame PC token returned by `linux.SYS_backtrace`.
///
/// Layout (little-endian `u64`):
/// - bit `63`: `1` (`WASM_PC_TAG_BIT`)
/// - bit `62`: `1` if `offset` is a `func_index` fallback (`WASM_PC_FUNC_INDEX_BIT`)
/// - bits `61..56`: reserved (`0`)
/// - bits `55..48`: `inline_idx` (`0` = innermost/non-inlined frame, `1..=255` = outer frames)
/// - bits `47..32`: `module_id` (`0` = main executable, `1..` = loaded DSO)
/// - bits `31..0`: `offset` (byte offset inside the `.wasm` module, or `func_index`)
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WasmFramePc {
    pub module_id: u16,
    pub inline_idx: u8,
    pub offset: u32,
    pub is_func_index: bool,
}

impl WasmFramePc {
    #[must_use]
    pub const fn encode(self) -> u64 {
        let mut raw = WASM_PC_TAG_BIT;
        if self.is_func_index {
            raw |= WASM_PC_FUNC_INDEX_BIT;
        }
        raw |= (self.inline_idx as u64) << 48;
        raw |= (self.module_id as u64) << 32;
        raw |= self.offset as u64;
        raw
    }

    #[must_use]
    pub const fn decode(raw: u64) -> Option<Self> {
        if (raw & WASM_PC_TAG_BIT) == 0 {
            return None;
        }
        let reserved_mask: u64 = 0x3f_u64 << 56;
        if (raw & reserved_mask) != 0 {
            return None;
        }
        Some(Self {
            module_id: ((raw >> 32) & 0xffff) as u16,
            inline_idx: ((raw >> 48) & 0xff) as u8,
            offset: (raw & 0xffff_ffff) as u32,
            is_func_index: (raw & WASM_PC_FUNC_INDEX_BIT) != 0,
        })
    }

    #[must_use]
    pub const fn is_wasm_pc(raw: u64) -> bool {
        (raw & WASM_PC_TAG_BIT) != 0
    }
}

/// Fixed 48-byte header written at the start of `out_buf` by `linux.SYS_backtrace_symbolize`,
/// followed by NUL-terminated UTF-8 strings referenced by `module_off`, `symbol_off`, `file_off`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BacktraceSym {
    /// Structure size in bytes (`BacktraceSym::BYTES == 48`).
    pub size: u32,
    /// Combination of `BACKTRACE_SYM_FLAG_*`.
    pub flags: u32,
    /// Byte offset inside the `.wasm` module (`0` if unavailable).
    pub module_offset: u64,
    /// Byte offset from the start of the enclosing Wasm function (`0` if unavailable).
    pub func_offset: u64,
    /// WebAssembly function index in the module's function index space.
    pub func_index: u32,
    /// 1-based DWARF source line number (`0` if unknown).
    pub line: u32,
    /// 1-based DWARF source column number (`0` if unknown).
    pub column: u32,
    /// Byte offset from start of `out_buf` to NUL-terminated module path (`0` if absent).
    pub module_off: u32,
    /// Byte offset from start of `out_buf` to NUL-terminated demangled symbol (`0` if absent).
    pub symbol_off: u32,
    /// Byte offset from start of `out_buf` to NUL-terminated source file path (`0` if absent).
    pub file_off: u32,
}

impl BacktraceSym {
    pub const BYTES: usize = 48;

    #[must_use]
    pub fn encode(self) -> [u8; Self::BYTES] {
        let mut out = [0_u8; Self::BYTES];
        put_u32(&mut out, 0, self.size);
        put_u32(&mut out, 4, self.flags);
        put_u64(&mut out, 8, self.module_offset);
        put_u64(&mut out, 16, self.func_offset);
        put_u32(&mut out, 24, self.func_index);
        put_u32(&mut out, 28, self.line);
        put_u32(&mut out, 32, self.column);
        put_u32(&mut out, 36, self.module_off);
        put_u32(&mut out, 40, self.symbol_off);
        put_u32(&mut out, 44, self.file_off);
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, Errno> {
        if raw.len() < Self::BYTES {
            return Err(Errno::Efault);
        }
        Ok(Self {
            size: get_u32(raw, 0)?,
            flags: get_u32(raw, 4)?,
            module_offset: get_u64(raw, 8)?,
            func_offset: get_u64(raw, 16)?,
            func_index: get_u32(raw, 24)?,
            line: get_u32(raw, 28)?,
            column: get_u32(raw, 32)?,
            module_off: get_u32(raw, 36)?,
            symbol_off: get_u32(raw, 40)?,
            file_off: get_u32(raw, 44)?,
        })
    }
}

fn put_u32(dst: &mut [u8], off: usize, v: u32) {
    if let Some(slot) = dst.get_mut(off..off.saturating_add(4)) {
        slot.copy_from_slice(&v.to_le_bytes());
    }
}

fn put_u64(dst: &mut [u8], off: usize, v: u64) {
    if let Some(slot) = dst.get_mut(off..off.saturating_add(8)) {
        slot.copy_from_slice(&v.to_le_bytes());
    }
}

fn get_u32(src: &[u8], off: usize) -> Result<u32, Errno> {
    let arr: [u8; 4] = src
        .get(off..off.saturating_add(4))
        .and_then(|s| s.try_into().ok())
        .ok_or(Errno::Efault)?;
    Ok(u32::from_le_bytes(arr))
}

fn get_u64(src: &[u8], off: usize) -> Result<u64, Errno> {
    let arr: [u8; 8] = src
        .get(off..off.saturating_add(8))
        .and_then(|s| s.try_into().ok())
        .ok_or(Errno::Efault)?;
    Ok(u64::from_le_bytes(arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_frame_pc_roundtrips_and_rejects_linear_addresses() {
        assert!(!WasmFramePc::is_wasm_pc(0));
        assert!(!WasmFramePc::is_wasm_pc(0x0100_0000));
        assert!(WasmFramePc::decode(0x0100_0000).is_none());

        let pc = WasmFramePc {
            module_id: 7,
            inline_idx: 3,
            offset: 0x0012_3456,
            is_func_index: false,
        };
        let raw = pc.encode();
        assert!(WasmFramePc::is_wasm_pc(raw));
        assert_eq!(WasmFramePc::decode(raw), Some(pc));

        let fallback = WasmFramePc {
            module_id: 0,
            inline_idx: 0,
            offset: 42,
            is_func_index: true,
        };
        assert_eq!(WasmFramePc::decode(fallback.encode()), Some(fallback));
    }

    #[test]
    fn backtrace_sym_wire_roundtrip() {
        let sym = BacktraceSym {
            size: 48,
            flags: BACKTRACE_SYM_FLAG_HAS_DWARF | BACKTRACE_SYM_FLAG_INLINED,
            module_offset: 0x4321,
            func_offset: 0x18,
            func_index: 9,
            line: 123,
            column: 7,
            module_off: 48,
            symbol_off: 60,
            file_off: 80,
        };
        let encoded = sym.encode();
        assert_eq!(BacktraceSym::decode(&encoded), Ok(sym));
        assert_eq!(BacktraceSym::decode(&encoded[..47]), Err(Errno::Efault));
    }
}
