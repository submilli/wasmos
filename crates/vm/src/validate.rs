//! ABI v2 `submilli.target` custom-section decoding and module import/table validation
//! (`docs/abi.md` §2.3–§2.5).

#![forbid(unsafe_code)]

use wasmos_abi::syscalls::{LINUX_MODULE, WasmScalar, lookup_by_import_name};
use wasmos_abi::{
    DYN_BASE, Errno, SUBMILLI_DYNCALL_PREFIX, SUBMILLI_KERNEL_BLOCK_IMPORT,
    SUBMILLI_MEMORY_IMPORT, SUBMILLI_MODULE, TARGET_SECTION_NAME, TargetHeader,
};
use wasmtime::{ExternType, Module, Mutability, ValType};

use crate::error::GuestFault;

#[must_use]
pub(crate) fn is_dyncall_import(module: &str, name: &str) -> bool {
    module == SUBMILLI_MODULE && name.starts_with(SUBMILLI_DYNCALL_PREFIX)
}

/// Parses and validates the `submilli.target` v2 custom section and rejects modules defining memory.
pub fn extract_target_header(wasm: &[u8]) -> Result<TargetHeader, GuestFault> {
    let enoexec = |msg: &'static str| GuestFault::invalid_binary(Errno::Enoexec, msg);
    if wasm.get(..8).ok_or_else(|| enoexec("truncated Wasm header"))? != b"\0asm\x01\0\0\0" {
        return Err(enoexec("invalid Wasm magic or version"));
    }
    let mut pos = 8_usize;
    let mut header: Option<TargetHeader> = None;
    while let Some(&sec_id) = wasm.get(pos) {
        pos = pos.saturating_add(1);
        let (sec_len_u64, next_pos) = read_uleb128(wasm, pos)?;
        let sec_len = usize::try_from(sec_len_u64).map_err(|_| enoexec("section length overflow"))?;
        let sec_end = next_pos
            .checked_add(sec_len)
            .ok_or_else(|| enoexec("section end overflow"))?;
        if sec_end > wasm.len() {
            return Err(enoexec("truncated Wasm section"));
        }
        if sec_id == 0 {
            let (name_len_u64, name_start) = read_uleb128(wasm, next_pos)?;
            let name_len = usize::try_from(name_len_u64).map_err(|_| enoexec("custom name overflow"))?;
            let name_end = name_start
                .checked_add(name_len)
                .ok_or_else(|| enoexec("custom name end overflow"))?;
            if name_end <= sec_end {
                let name_bytes = wasm
                    .get(name_start..name_end)
                    .ok_or_else(|| enoexec("custom name out of bounds"))?;
                if name_bytes == TARGET_SECTION_NAME.as_bytes() {
                    let payload = wasm
                        .get(name_end..sec_end)
                        .ok_or_else(|| enoexec("target payload out of bounds"))?;
                    let decoded = TargetHeader::decode(payload)
                        .map_err(|e| GuestFault::invalid_binary(e, "invalid submilli.target header"))?;
                    header = Some(decoded);
                }
            }
        } else if sec_id == 5 {
            let (mem_count, _) = read_uleb128(wasm, next_pos)?;
            if mem_count > 0 {
                return Err(enoexec(
                    "module defines its own memory instead of importing submilli.memory",
                ));
            }
        }
        pos = sec_end;
    }
    header.ok_or_else(|| enoexec("missing submilli.target custom section"))
}

/// Validates ABI v2 module imports (`submilli.*`, `linux.SYS_*`) and function-table bounds.
pub fn validate_v2_module(wasm: &[u8], module: &Module) -> Result<(), GuestFault> {
    let _ = wasm;
    let enoexec = |msg: &'static str| GuestFault::invalid_binary(Errno::Enoexec, msg);
    for imp in module.imports() {
        let (mod_name, sym_name) = (imp.module(), imp.name());
        match imp.ty() {
            ExternType::Memory(mty) => {
                if !mty.is_64()
                    || mty.is_shared()
                    || (mod_name == SUBMILLI_MODULE && sym_name != SUBMILLI_MEMORY_IMPORT)
                {
                    return Err(enoexec("invalid imported memory type or name"));
                }
            }
            ExternType::Table(tty) => {
                if tty.minimum() >= DYN_BASE
                    || mod_name == SUBMILLI_MODULE
                    || mod_name == LINUX_MODULE
                {
                    return Err(enoexec("invalid imported table bounds or namespace"));
                }
            }
            ExternType::Global(gty) => {
                if mod_name == SUBMILLI_MODULE {
                    if sym_name != SUBMILLI_KERNEL_BLOCK_IMPORT
                        || !matches!(gty.content(), ValType::I64)
                        || gty.mutability() != Mutability::Var
                    {
                        return Err(enoexec("invalid submilli.__kernel_block global import"));
                    }
                } else if mod_name == LINUX_MODULE {
                    return Err(enoexec("unexpected global import from linux module"));
                }
            }
            ExternType::Func(fty) => {
                if mod_name == SUBMILLI_MODULE {
                    if !is_dyncall_import(mod_name, sym_name) {
                        return Err(enoexec("unknown submilli.* function import"));
                    }
                } else if mod_name == LINUX_MODULE {
                    let spec = lookup_by_import_name(sym_name)
                        .ok_or_else(|| enoexec("unknown linux.SYS_* import"))?;
                    let params_ok = fty.params().len() == spec.params.len()
                        && fty.params().zip(spec.params.iter()).all(|(actual, expected)| {
                            matches!(
                                (actual, expected),
                                (ValType::I32, WasmScalar::I32) | (ValType::I64, WasmScalar::I64)
                            )
                        });
                    let results_ok = fty.results().len() == 1
                        && matches!(fty.results().next(), Some(ValType::I64));
                    if !params_ok || !results_ok {
                        return Err(enoexec("mismatched linux.SYS_* signature"));
                    }
                }
            }
            ExternType::Tag(_) => {
                if mod_name == SUBMILLI_MODULE || mod_name == LINUX_MODULE {
                    return Err(enoexec("unexpected tag import from reserved namespace"));
                }
            }
        }
    }
    for exp in module.exports() {
        if let ExternType::Table(tty) = exp.ty() {
            if tty.minimum() >= DYN_BASE {
                return Err(enoexec("exported function table minimum >= DYN_BASE"));
            }
        }
    }
    Ok(())
}

fn read_uleb128(bytes: &[u8], mut pos: usize) -> Result<(u64, usize), GuestFault> {
    let mut val = 0_u64;
    let mut shift = 0_u32;
    loop {
        if shift >= 64 {
            return Err(GuestFault::enoexec("ULEB128 overflow"));
        }
        let &byte = bytes
            .get(pos)
            .ok_or_else(|| GuestFault::enoexec("truncated ULEB128"))?;
        pos = pos.saturating_add(1);
        val |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok((val, pos));
        }
        shift = shift.saturating_add(7);
    }
}
