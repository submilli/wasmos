//! The `linux.SYS_backtrace` and `linux.SYS_backtrace_symbolize` imports, which need the
//! engine's backtrace of the caller rather than a kernel handler (`docs/abi.md` §15).

#![forbid(unsafe_code)]

use std::sync::Arc;

use wasmos_kernel::signal::SIGILL;
use wasmos_kernel::syscall::seam::begin_syscall;

use crate::backtrace::{ENGINE_BACKTRACE_MAX_FRAMES, exec_sys_backtrace_args, exec_sys_backtrace_symbolize_args};
use crate::fault::HostTrap;
use crate::guest_mem::ProcMem;
use crate::linker::{finish_caller_return, lock_caller_kernel};
use crate::os::Os;
use crate::proc_store::Caller;

/// `task` is the caller's `(os, pid, tid)`, as [`crate::linker::caller_task`] reads it.
pub(crate) fn run_backtrace_import(
    caller: &mut Caller<'_, '_>,
    task: (Arc<Os>, i32, i32),
    symbolize: bool,
    args: &[u64],
) -> crate::fault::ExecResult<i64> {
    let (os, pid, tid) = task;
    if pid <= 0 {
        return Err(HostTrap::FaultSignal(SIGILL).into());
    }
    let exe_path = {
        let mut kernel = lock_caller_kernel(&os)?;
        begin_syscall(&mut kernel, tid);
        kernel
            .processes
            .get(&pid)
            .map(|p| p.exe_path.clone())
            .unwrap_or_default()
    };
    let mem = os
        .process_memory(pid)
        .ok_or_else(|| HostTrap::KernelBug(format!("missing active memory for pid {pid}")))?;

    let ret = if symbolize {
        let mut guest_mem = ProcMem::for_caller(caller, mem)?;
        exec_sys_backtrace_symbolize_args(&os, pid, &mut guest_mem, args)
    } else {
        let frames = caller.frames(ENGINE_BACKTRACE_MAX_FRAMES, 0);
        let mut guest_mem = ProcMem::for_caller(caller, mem)?;
        exec_sys_backtrace_args(&os, pid, &exe_path, &frames, &mut guest_mem, args)
    };
    finish_caller_return(caller, &os, pid, tid, mem, ret)
}
