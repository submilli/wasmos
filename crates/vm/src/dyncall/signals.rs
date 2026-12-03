//! Signal handlers for RV64 code (`docs/abi.md` §10.2, §12.4, `docs/arch.md` §8.6).
//!
//! RV64 code has no safepoints and no syscall epilogue of its own, so the kernel does what
//! libc's would: when the time slice ends with a handled signal waiting, and when an `ecall`
//! returns with `signal_pending` set in the kernel block, it calls libc's
//! `__submilli_signal_poll` for the code, as a nested call below the code's stack. An `ecall`
//! that a handler with `SA_RESTART` interrupted is then made again.

#![forbid(unsafe_code)]

use wasmos_abi::{EXPORT_SIGNAL_POLL, Errno, RESTART_SYSCALL, kernel_block};
use wasmos_kernel::mem::GuestMem;
use wasmos_kernel::syscall::dispatch::lookup_nr_handler;
use wasmos_rv64::Cpu;
use wasmtime::{Caller, Extern, Func};

use super::bridge::{A0, A7, SP};
use super::callout::call_below;
use super::proc_mem;
use crate::linker::{lock_caller_kernel, run_syscall};
use crate::os::Os;
use crate::state::StoreData;

/// The poll that runs the handlers of the calling thread. A statically linked module exports
/// it; in a dynamically linked process it is libc's, which every other module imports
/// (`docs/abi.md` §2.5, §10.2). A module without one runs no handler inside RV64 code.
fn poll_func(caller: &mut Caller<'_, StoreData>, os: &Os, pid: i32) -> Option<Func> {
    let poll = match caller.get_export(EXPORT_SIGNAL_POLL) {
        Some(Extern::Func(poll)) => poll,
        _ => os.process_signal_poll(pid)?,
    };
    let ty = poll.ty(&*caller);
    (ty.params().len() == 0 && ty.results().len() == 0).then_some(poll)
}

/// Whether the kernel block of the thread says a handler is waiting, as libc reads it after a
/// system call (`docs/abi.md` §5.5).
fn signal_pending(caller: &mut Caller<'_, StoreData>, os: &Os, (pid, tid): (i32, i32)) -> wasmtime::Result<bool> {
    let kb = lock_caller_kernel(os)?.threads.get(&tid).map_or(0, |thread| thread.kb_addr);
    let Some(flag) = kb.checked_add(kernel_block::SIGNAL_PENDING_OFFSET).filter(|_| kb != 0) else {
        return Ok(false);
    };
    Ok(proc_mem(caller, os, pid)?.read_u32(flag).is_ok_and(|pending| pending != 0))
}

/// Runs the handlers of the signals waiting for the thread, with `__stack_pointer` at the
/// code's `sp`: a signal frame goes below everything the code has on the stack, and on the
/// alternate stack only if `sp` is not already on it. Nothing of the hart changes.
///
/// Without a poll this does nothing; the signal stays pending until WebAssembly code polls.
pub(super) fn deliver(caller: &mut Caller<'_, StoreData>, os: &Os, (pid, tid): (i32, i32), cpu: &Cpu) -> wasmtime::Result<()> {
    match poll_func(caller, os, pid) {
        Some(poll) => call_below(caller, os, tid, cpu.x(SP), poll, &[], &mut []),
        None => Ok(()),
    }
}

/// One `ecall`: the number is in `a7`, the arguments in `a0` to `a5`, and the result goes to
/// `a0` (`docs/abi.md` §12.4). It is the call `linux.SYS__syscall` makes, on the same path: it
/// may block, which suspends the fiber, and it may end the thread or the process, which comes
/// back as the error.
///
/// Afterwards it does what libc's wrapper does: it runs the handlers if a signal is waiting,
/// and makes the call again, with the same arguments, if it returned the restart code.
pub(super) fn ecall(caller: &mut Caller<'_, StoreData>, os: &Os, (pid, tid): (i32, i32), cpu: &mut Cpu) -> wasmtime::Result<()> {
    let nr = u32::try_from(cpu.x(A7)).unwrap_or(u32::MAX);
    let args = [0_u8, 1, 2, 3, 4, 5].map(|arg| cpu.x(A0.saturating_add(arg)));
    loop {
        let ret = run_syscall(caller, cpu.x(SP), lookup_nr_handler(nr), &args)?;
        let poll = if ret == RESTART_SYSCALL || signal_pending(caller, os, (pid, tid))? {
            poll_func(caller, os, pid)
        } else {
            None
        };
        if let Some(poll) = poll {
            call_below(caller, os, tid, cpu.x(SP), poll, &[], &mut [])?;
            if ret == RESTART_SYSCALL {
                continue;
            }
        }
        // The code never sees the restart code. With no poll no handler runs inside RV64
        // code, so the call was interrupted.
        let ret = if ret == RESTART_SYSCALL { Errno::Eintr.to_syscall_ret() } else { ret };
        cpu.set_x(A0, ret.cast_unsigned());
        return Ok(());
    }
}
