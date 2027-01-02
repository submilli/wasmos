//! A signal handler is called the way its WebAssembly type says (`docs/abi.md` §10.5).
//!
//! libc's `__submilli_signal_poll` calls a handler with one argument, or with three when the
//! frame's flags hold `SA_SIGINFO`. On a native ABI the difference does not matter: a handler
//! declared with three parameters but installed without `SA_SIGINFO` gets the signal number
//! and ignores the rest, and Node.js installs its SIGINT and SIGTERM handler so. An indirect
//! call of the other type traps instead. So once the kernel has written a frame, its
//! `SA_SIGINFO` bit is made to say what the handler takes: set for `(i32, i64, i64)`, clear
//! for `(i32)`. A handler of any other type, or one that is no function in the table, keeps
//! the flags `sigaction` gave it.

#![forbid(unsafe_code)]

use wasmos_abi::signal::{SA_SIGINFO, SigFrame};
use wasmos_kernel::mem::GuestMem;
use wasmos_kernel::syscall::dispatch::lookup_import_handler;
use wasmos_wasm_engine::{Extern, ValType};
use crate::proc_store::Caller;

use crate::fault::HostTrap;
use crate::guest_mem::ProcMem;
use crate::linker::run_syscall;
use crate::os::Os;

/// The table a statically linked module exports (`docs/abi.md` §2.5).
const TABLE_EXPORT: &str = "__indirect_function_table";

/// `SA_SIGINFO` as the frame's 32-bit `flags` holds it.
const SIGINFO_FLAG: u32 = SA_SIGINFO as u32;

/// `SYS_sigdeliver(sp)` for thread-group `pid`: the kernel's delivery, then the frame's
/// `SA_SIGINFO` matched to the handler's type.
pub(crate) fn sigdeliver(
    caller: &mut Caller<'_, '_>,
    os: &Os,
    pid: i32,
    args: &[u64],
) -> crate::fault::ExecResult<i64> {
    let frame = run_syscall(caller, 0, lookup_import_handler("SYS_sigdeliver", None), args)?;
    // The poll this call is the answer to has been taken: native code's safepoints stop
    // faulting for it (`crate::safepoint`).
    if let Some(slice) = os.process_slice_state(pid) {
        slice.poll_taken(os);
    }
    if let Some(addr) = u64::try_from(frame).ok().filter(|&addr| addr != 0) {
        match_handler_type(caller, os, pid, addr)?;
    }
    Ok(frame)
}

fn match_handler_type(caller: &mut Caller<'_, '_>, os: &Os, pid: i32, frame: u64) -> crate::fault::ExecResult<()> {
    let mem = os
        .process_memory(pid)
        .ok_or_else(|| HostTrap::KernelBug(format!("missing active memory for pid {pid}")))?;
    let flags_at = frame.saturating_add(u64::try_from(SigFrame::FLAGS_OFFSET).unwrap_or(u64::MAX));
    let handler_at = frame.saturating_add(u64::try_from(SigFrame::HANDLER_OFFSET).unwrap_or(u64::MAX));
    let read = {
        let guest = ProcMem::for_caller(caller, mem)?;
        guest.read_u64(handler_at).and_then(|handler| Ok((handler, guest.read_u32(flags_at)?)))
    };
    // The kernel has just written the frame; if it cannot be read back, libc faults on it too.
    let Ok((handler, flags)) = read else { return Ok(()) };
    let wanted = match takes_siginfo(caller, os, pid, handler) {
        Some(true) => flags | SIGINFO_FLAG,
        Some(false) => flags & !SIGINFO_FLAG,
        None => flags,
    };
    if wanted != flags {
        let _ = ProcMem::for_caller(caller, mem)?.write_u32(flags_at, wanted);
    }
    Ok(())
}

/// Whether the function in table slot `handler` takes `siginfo_t *` and a context after the
/// signal number. `None` if the slot holds no function, or one of neither handler type.
fn takes_siginfo(caller: &mut Caller<'_, '_>, os: &Os, pid: i32, handler: u64) -> Option<bool> {
    let table = match caller.get_export(TABLE_EXPORT) {
        Some(Extern::Table(table)) => table,
        _ => os.process_table(pid)?,
    };
    let func = table.get(caller.store(), handler).ok()?.func()?;
    let ty = func.ty(caller.store()).ok()?;
    if !ty.results().is_empty() {
        return None;
    }
    match ty.params() {
        [ValType::I32] => Some(false),
        [ValType::I32, ValType::I64, ValType::I64] => Some(true),
        _ => None,
    }
}
