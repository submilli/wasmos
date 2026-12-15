//! `fork` state helpers for interpreter frames (`docs/abi.md` §8.1, §12.6, `docs/arch.md` §8.7).

#![forbid(unsafe_code)]

use wasmos_abi::{DEFAULT_FORK_FRAME_BUF_BYTES, kernel_block};
use wasmos_kernel::mem::GuestMem;
use wasmos_kernel::signal::SIGILL;
use wasmtime::Caller;

use super::record::Pending;
use super::{Task, proc_mem};
use crate::fault::HostTrap;
use crate::linker::lock_caller_kernel;
use crate::os::Os;
use crate::state::StoreData;

/// How a call out or an `svc` ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Exit {
    /// The code goes on.
    Done,
    /// The thread is unwinding for a `fork`: the hart has to be saved with what it was
    /// waiting for, and the interpreter has to return to its caller.
    Unwinding(Pending),
}

/// `state` in the kernel block of the thread (`docs/abi.md` §6). A block that cannot be read
/// says nothing, and the thread is taken to be running.
fn state(caller: &mut Caller<'_, StoreData>, os: &Os, task: Task) -> wasmtime::Result<u32> {
    let Some(addr) = task.kb.checked_add(kernel_block::STATE_OFFSET).filter(|_| task.kb != 0) else {
        return Ok(kernel_block::STATE_RUNNING);
    };
    Ok(proc_mem(caller, os, task.pid)?.read_u32(addr).unwrap_or(kernel_block::STATE_RUNNING))
}

/// Whether the thread is on its way out for a `fork`: what an instrumented function asks after
/// every call that can reach one.
pub(super) fn unwinding(caller: &mut Caller<'_, StoreData>, os: &Os, task: Task) -> wasmtime::Result<bool> {
    Ok(state(caller, os, task)? == kernel_block::STATE_UNWINDING)
}

/// Whether the thread is on its way back in after a `fork`: what an instrumented function asks
/// when it is entered.
pub(super) fn rewinding(caller: &mut Caller<'_, StoreData>, os: &Os, task: Task) -> wasmtime::Result<bool> {
    Ok(state(caller, os, task)? == kernel_block::STATE_REWINDING)
}

fn out_of_step(what: &str) -> wasmtime::Error {
    HostTrap::A64Fault { sig: SIGILL, addr: None, what: format!("fork under AArch64 code: {what}") }.into()
}

/// The frame buffer of the thread as the kernel allocated it, and the address of
/// `frame_buf_top` in the kernel block.
pub(super) fn frame_buffer(os: &Os, task: Task) -> wasmtime::Result<(u64, u64, u64)> {
    let start = lock_caller_kernel(os)?.threads.get(&task.tid).and_then(|thread| thread.frame_buf_addr);
    let top_addr = task.kb.checked_add(kernel_block::FRAME_BUF_TOP_OFFSET).filter(|_| task.kb != 0);
    match (start, top_addr) {
        (Some(start), Some(top_addr)) => {
            Ok((start, start.saturating_add(DEFAULT_FORK_FRAME_BUF_BYTES), top_addr))
        }
        _ => Err(out_of_step("the thread has no frame buffer")),
    }
}

/// The end of a rewind at an `svc` that forked: the thread runs again, and the call returns
/// `fork_result`, the child's pid in the parent and 0 in the child. This is what the
/// instrumented code around `linux.SYS_fork` does (`docs/abi.md` §8.1).
pub(super) fn finish(caller: &mut Caller<'_, StoreData>, os: &Os, task: Task) -> wasmtime::Result<i64> {
    let lost = || HostTrap::KernelBug(format!("thread {} rewinds without a kernel block", task.tid));
    let state_addr = task.kb.checked_add(kernel_block::STATE_OFFSET).ok_or_else(lost)?;
    let result_addr = task.kb.checked_add(kernel_block::FORK_RESULT_OFFSET).ok_or_else(lost)?;
    let mut mem = proc_mem(caller, os, task.pid)?;
    let result = mem.read_u64(result_addr).map_err(|_| out_of_step("no kernel block"))?;
    mem.write_u32(state_addr, kernel_block::STATE_RUNNING).map_err(|_| out_of_step("no kernel block"))?;
    Ok(result.cast_signed())
}
