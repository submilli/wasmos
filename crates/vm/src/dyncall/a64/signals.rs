//! System calls and signal handlers for AArch64 code (`docs/abi.md` §12.9), as
//! `dyncall::signals` has them for RV64 code: the code has no safepoints and no syscall
//! epilogue of its own, so the kernel does what libc's would. When the time slice ends with a
//! handled signal waiting, and when an `svc` returns with `signal_pending` set in the kernel
//! block, it calls libc's `__submilli_signal_poll` for the code, as a nested call below the
//! code's stack. An `svc` that a handler with `SA_RESTART` interrupted is then made again.

#![forbid(unsafe_code)]

use wasmos_aarch64::Cpu;
use wasmos_aarch64::decode::SP;
use wasmos_abi::{Errno, RESTART_SYSCALL};
use wasmos_kernel::syscall::dispatch::lookup_nr_handler;
use wasmtime::Caller;

use super::super::Task;
use super::super::callout::call_below;
use super::super::fork::{self, Exit};
use super::super::record::Pending;
use super::super::signals::{poll_func, signal_pending};
use super::bridge::{X0, X8};
use crate::linker::{run_syscall, try_fast_clock_syscall};
use crate::os::Os;
use crate::state::StoreData;

/// Runs the handlers of the signals waiting for the thread, with `__stack_pointer` at the
/// code's `sp`: a signal frame goes below everything the code has on the stack, and on the
/// alternate stack only if `sp` is not already on it. Nothing of the hart changes.
///
/// Without a poll this does nothing; the signal stays pending until WebAssembly code polls.
pub(super) fn deliver(caller: &mut Caller<'_, StoreData>, os: &Os, task: Task, cpu: &Cpu) -> wasmtime::Result<()> {
    match poll_func(caller, os, task.pid) {
        Some(poll) => call_below(caller, os, task.tid, cpu.x(SP), poll, &[], &mut []),
        None => Ok(()),
    }
}

/// One `svc`: the number is in `x8`, the arguments in `x0` to `x5`, and the result goes to
/// `x0`. It is the call `linux.SYS__syscall` makes, on the same path: it may block, which
/// suspends the fiber, and it may end the thread or the process, which comes back as the
/// error. The numbers and the flags are the kernel's own, which are arm64 Linux's.
///
/// Afterwards it does what libc's wrapper does: it runs the handlers if a signal is waiting,
/// and makes the call again, with the same arguments, if it returned the restart code.
///
/// A call that forks returns with the thread unwinding. The hart is then past the `svc`
/// with nothing written to `x0`, and [`forked`] finishes the call when the thread has rewound.
pub(super) fn svc(caller: &mut Caller<'_, StoreData>, os: &Os, task: Task, cpu: &mut Cpu) -> wasmtime::Result<Exit> {
    let nr = u32::try_from(cpu.x(X8)).unwrap_or(u32::MAX);
    let args = [0_u8, 1, 2, 3, 4, 5].map(|arg| cpu.x(X0.saturating_add(arg)));
    if let Some(res) = try_fast_clock_syscall(caller, nr, &args) {
        cpu.set_x(X0, res?.cast_unsigned());
        return Ok(Exit::Done);
    }
    loop {
        let ret = run_syscall(caller, cpu.x(SP), lookup_nr_handler(nr), &args)?;
        if fork::unwinding(caller, os, task)? {
            return Ok(Exit::Unwinding(Pending::Fork));
        }
        let poll = if ret == RESTART_SYSCALL || signal_pending(caller, os, task)? {
            poll_func(caller, os, task.pid)
        } else {
            None
        };
        if let Some(poll) = poll {
            call_below(caller, os, task.tid, cpu.x(SP), poll, &[], &mut [])?;
            if ret == RESTART_SYSCALL {
                continue;
            }
        }
        // The code never sees the restart code. With no poll no handler runs inside the
        // code, so the call was interrupted.
        let ret = if ret == RESTART_SYSCALL { Errno::Eintr.to_syscall_ret() } else { ret };
        cpu.set_x(X0, ret.cast_unsigned());
        return Ok(Exit::Done);
    }
}

/// The return of an `svc` that forked, in the parent and in the child, for the hart [`svc`]
/// left: the thread runs again and `x0` gets the result of `fork`. Then the handlers run if a
/// signal is waiting, as after any other call.
pub(super) fn forked(caller: &mut Caller<'_, StoreData>, os: &Os, task: Task, cpu: &mut Cpu) -> wasmtime::Result<()> {
    let result = fork::finish(caller, os, task)?;
    cpu.set_x(X0, result.cast_unsigned());
    if signal_pending(caller, os, task)? {
        deliver(caller, os, task, cpu)?;
    }
    Ok(())
}
