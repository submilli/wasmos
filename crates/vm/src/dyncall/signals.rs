//! Signal-poll helpers for dynamic code (`docs/abi.md` §10.2, §12.4, `docs/arch.md` §8.6).

#![forbid(unsafe_code)]

use wasmos_abi::{EXPORT_SIGNAL_POLL, kernel_block};
use wasmos_kernel::mem::GuestMem;
use wasmos_wasm_engine::{Extern, Func};
use crate::proc_store::Caller;

use super::{Task, proc_mem};
use crate::os::Os;

/// The poll that runs the handlers of the calling thread. A statically linked module exports
/// it; in a dynamically linked process it is libc's, which every other module imports
/// (`docs/abi.md` §2.5, §10.2). A module without one runs no handler inside dynamic code.
pub(super) fn poll_func(caller: &mut Caller<'_, '_>, os: &Os, pid: i32) -> Option<Func> {
    let poll = match caller.get_export(EXPORT_SIGNAL_POLL) {
        Some(Extern::Func(poll)) => poll,
        _ => os.process_signal_poll(pid)?,
    };
    let ty = poll.ty(caller.store()).ok()?;
    (ty.params().is_empty() && ty.results().is_empty()).then_some(poll)
}

/// Whether the kernel block of the thread says a handler is waiting, as libc reads it after a
/// system call (`docs/abi.md` §5.5).
pub(super) fn signal_pending(caller: &mut Caller<'_, '_>, os: &Os, task: Task) -> crate::fault::ExecResult<bool> {
    let Some(flag) = task.kb.checked_add(kernel_block::SIGNAL_PENDING_OFFSET).filter(|_| task.kb != 0) else {
        return Ok(false);
    };
    Ok(proc_mem(caller, os, task.pid)?.read_u32(flag).is_ok_and(|pending| pending != 0))
}
