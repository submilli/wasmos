//! ABI v2 `submilli.target` custom-section decoding and module import/table/data validation
//! (`docs/abi.md` §2.1–§2.5).

#![forbid(unsafe_code)]

use wasmos_abi::syscalls::{LINUX_MODULE, WasmScalar, lookup_by_import_name};
use wasmos_abi::{
    DYN_BASE, Errno, SUBMILLI_A64_EXEC_IMPORT, SUBMILLI_A64_GENERATED_IMPORT, SUBMILLI_A64_RESUME_IMPORT,
    SUBMILLI_DYNCALL_PREFIX, SUBMILLI_KERNEL_BLOCK_IMPORT, SUBMILLI_MEMORY_IMPORT, SUBMILLI_MODULE, TARGET_SECTION_NAME,
    TargetHeader,
};
use wasmos_wasm_engine::{AddrType, ExternType, Module, ModuleOptions, ValType};

use crate::error::GuestFault;

#[must_use]
pub(crate) fn is_dyncall_import(module: &str, name: &str) -> bool {
    module == SUBMILLI_MODULE && name.starts_with(SUBMILLI_DYNCALL_PREFIX)
}

/// Parses and validates the `submilli.target` v2 custom section, and rejects a module that
/// defines its own memory or carries an active data segment (`docs/abi.md` §2.1, §2.2).
/// What the kernel asks of the engine in every Wasm module it compiles (`docs/arch.md` §4.3):
///
/// - A thread has its own value of every mutable global the module defines (its stack
///   pointer, its TLS base), of the stack pointer and the kernel block a module of a
///   dynamically linked process imports, and of every address such a module takes from
///   `GOT.mem`, which for a thread-local symbol is the thread's own.
/// - `__submilli_signal_poll` is what a thread runs at a safepoint that was asked to poll.
///   The two functions a thread runs before it has a kernel block are not made to poll.
#[must_use]
pub(crate) fn module_options() -> ModuleOptions {
    let name = |module: &str, name: &str| (module.to_string(), name.to_string());
    ModuleOptions {
        thread_globals: true,
        thread_imports: vec![name("env", "__stack_pointer"), name(SUBMILLI_MODULE, SUBMILLI_KERNEL_BLOCK_IMPORT)],
        thread_import_modules: vec!["GOT.mem".to_string()],
        poll: Some(wasmos_abi::EXPORT_SIGNAL_POLL.to_string()),
        unpolled: vec!["__submilli_thread_start".to_string(), "__wasm_init_tls".to_string()],
    }
}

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
        } else if sec_id == 11 {
            let section = wasm
                .get(..sec_end)
                .ok_or_else(|| enoexec("data section out of bounds"))?;
            reject_active_data_segments(section, next_pos)?;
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
        let (mod_name, sym_name) = (imp.module.as_str(), imp.name.as_str());
        match &imp.ty {
            ExternType::Memory(mty) => {
                if mty.addr != AddrType::I64
                    || (mod_name == SUBMILLI_MODULE && sym_name != SUBMILLI_MEMORY_IMPORT)
                {
                    return Err(enoexec("invalid imported memory type or name"));
                }
            }
            ExternType::Table(tty) => {
                if tty.limits.min >= DYN_BASE
                    || mod_name == SUBMILLI_MODULE
                    || mod_name == LINUX_MODULE
                {
                    return Err(enoexec("invalid imported table bounds or namespace"));
                }
            }
            ExternType::Global(gty) => {
                if mod_name == SUBMILLI_MODULE {
                    if sym_name != SUBMILLI_KERNEL_BLOCK_IMPORT
                        || gty.content != ValType::I64
                        || !gty.mutable
                    {
                        return Err(enoexec("invalid submilli.__kernel_block global import"));
                    }
                } else if mod_name == LINUX_MODULE {
                    return Err(enoexec("unexpected global import from linux module"));
                }
            }
            ExternType::Func(fty) => {
                if mod_name == SUBMILLI_MODULE {
                    let unit = sym_name == SUBMILLI_A64_EXEC_IMPORT
                        || ((sym_name == SUBMILLI_A64_RESUME_IMPORT || sym_name == SUBMILLI_A64_GENERATED_IMPORT)
                            && fty.params() == [ValType::I64]
                            && fty.results() == [ValType::I64]);
                    if !is_dyncall_import(mod_name, sym_name) && !unit {
                        return Err(enoexec("unknown submilli.* function import"));
                    }
                } else if mod_name == LINUX_MODULE {
                    let spec = lookup_by_import_name(sym_name)
                        .ok_or_else(|| enoexec("unknown linux.SYS_* import"))?;
                    let params_ok = fty.params().len() == spec.params.len()
                        && fty.params().iter().zip(spec.params.iter()).all(|(actual, expected)| {
                            matches!(
                                (actual, expected),
                                (ValType::I32, WasmScalar::I32) | (ValType::I64, WasmScalar::I64)
                            )
                        });
                    let results_ok = fty.results() == [ValType::I64];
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
        if let ExternType::Table(tty) = &exp.ty {
            if tty.limits.min >= DYN_BASE {
                return Err(enoexec("exported function table minimum >= DYN_BASE"));
            }
        }
    }
    Ok(())
}

/// Rejects a data section, starting at `pos` and ending with `wasm`, that holds an active
/// segment (`docs/abi.md` §2.2).
///
/// The engine applies an active segment every time the module is instantiated. A v2 module is
/// instantiated into memory that is already in use, once per thread and again in a forked child,
/// so its data has to be passive and copied by the module's own guarded `memory.init`.
///
/// A passive segment is the flag `1` and a byte vector. Anything else is active (flag `0`, or
/// `2` with a memory index) or not a segment at all, and is refused at the first one seen, so
/// no offset expression is ever parsed here.
fn reject_active_data_segments(wasm: &[u8], pos: usize) -> Result<(), GuestFault> {
    let (count, mut pos) = read_uleb128(wasm, pos)?;
    for _ in 0..count {
        let (flag, after_flag) = read_uleb128(wasm, pos)?;
        if flag != 1 {
            return Err(GuestFault::enoexec(
                "module has an active data segment; ABI v2 data segments are passive",
            ));
        }
        let (len, data_start) = read_uleb128(wasm, after_flag)?;
        pos = usize::try_from(len)
            .ok()
            .and_then(|len| data_start.checked_add(len))
            .filter(|&end| end <= wasm.len())
            .ok_or_else(|| GuestFault::enoexec("truncated data segment"))?;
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

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use wasmos_abi::Errno;

    use super::*;

    /// A data section body: the segment count, then each segment as given.
    fn data_section(segments: &[&[u8]]) -> Vec<u8> {
        let mut body = vec![u8::try_from(segments.len()).unwrap_or(0)];
        for seg in segments {
            body.extend_from_slice(seg);
        }
        body
    }

    fn check(segments: &[&[u8]]) -> Result<(), String> {
        reject_active_data_segments(&data_section(segments), 0).map_err(|e| match e {
            GuestFault::InvalidBinary { errno, detail } => {
                assert_eq!(errno, Errno::Enoexec);
                detail
            }
            other => panic!("expected InvalidBinary, got {other:?}"),
        })
    }

    const PASSIVE: &[u8] = &[0x01, 0x03, b'a', b'b', b'c'];
    const PASSIVE_EMPTY: &[u8] = &[0x01, 0x00];
    /// `(data (i64.const 16) "x")`
    const ACTIVE: &[u8] = &[0x00, 0x42, 0x10, 0x0b, 0x01, b'x'];
    /// `(data (memory 0) (i64.const 16) "x")`
    const ACTIVE_EXPLICIT_MEMORY: &[u8] = &[0x02, 0x00, 0x42, 0x10, 0x0b, 0x01, b'x'];

    #[test]
    fn passive_segments_are_accepted() {
        assert_eq!(check(&[]), Ok(()));
        assert_eq!(check(&[PASSIVE]), Ok(()));
        assert_eq!(check(&[PASSIVE_EMPTY, PASSIVE, PASSIVE_EMPTY]), Ok(()));
    }

    #[test]
    fn an_active_segment_is_refused_wherever_it_sits() {
        let active = "module has an active data segment; ABI v2 data segments are passive";
        for segments in [
            &[ACTIVE][..],
            &[ACTIVE_EXPLICIT_MEMORY][..],
            &[ACTIVE, PASSIVE][..],
            &[PASSIVE, ACTIVE][..],
            &[PASSIVE, PASSIVE_EMPTY, ACTIVE_EXPLICIT_MEMORY][..],
            // An unknown flag is not a passive segment either.
            &[&[0x03, 0x00][..]][..],
        ] {
            assert_eq!(check(segments), Err(active.to_string()), "{segments:?}");
        }
    }

    #[test]
    fn a_malformed_section_is_refused_without_reading_past_it() {
        for (bytes, why) in [
            // Two segments announced, one present.
            (&[0x02, 0x01, 0x00][..], "truncated ULEB128"),
            (&[0x01, 0x01][..], "truncated ULEB128"),
            (&[0x01, 0x80][..], "truncated ULEB128"),
            (&[0x01, 0x01, 0x05, b'a'][..], "truncated data segment"),
            // A length that does not fit the section, and one that overflows `usize`.
            (&[0x01, 0x01, 0xff, 0xff, 0xff, 0x7f][..], "truncated data segment"),
            (
                &[0x01, 0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01][..],
                "truncated data segment",
            ),
        ] {
            match reject_active_data_segments(bytes, 0) {
                Err(GuestFault::InvalidBinary { errno: Errno::Enoexec, detail }) => {
                    assert_eq!(detail, why, "{bytes:?}");
                }
                other => panic!("{bytes:?}: expected ENOEXEC, got {other:?}"),
            }
        }
    }

    /// A module holding only a data section: enough to see which check answers first.
    fn module_with_data(segments: &[&[u8]]) -> Vec<u8> {
        let body = data_section(segments);
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        wasm.push(11);
        wasm.push(u8::try_from(body.len()).unwrap_or(0));
        wasm.extend_from_slice(&body);
        wasm
    }

    #[test]
    fn the_module_scan_refuses_active_data_before_anything_else() {
        let detail = |wasm: &[u8]| match extract_target_header(wasm) {
            Err(GuestFault::InvalidBinary { errno: Errno::Enoexec, detail }) => detail,
            other => panic!("expected ENOEXEC, got {other:?}"),
        };
        assert_eq!(
            detail(&module_with_data(&[PASSIVE, ACTIVE])),
            "module has an active data segment; ABI v2 data segments are passive"
        );
        // A passive data section passes, and the scan goes on to miss the target header.
        assert_eq!(
            detail(&module_with_data(&[PASSIVE, PASSIVE_EMPTY])),
            "missing submilli.target custom section"
        );
        // A segment may not run past the end of its section into what follows it.
        let mut wasm = module_with_data(&[&[0x01, 0x04, b'a'][..]]);
        wasm.extend_from_slice(&[0x00, 0x01, 0x00]);
        assert_eq!(detail(&wasm), "truncated data segment");
    }
}
