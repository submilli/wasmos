//! `fork` under interpreter frames (`docs/abi.md` §8.1, §12.6, `docs/arch.md` §8.7).
//!
//! A thread that forks returns out of every frame it has, and is entered again in two
//! processes. An instrumented WebAssembly function saves its locals to the thread's frame
//! buffer on the way out and takes them back on the way in. A frame of the interpreter does
//! the same with its hart, at the two places where the code can be when its thread unwinds: a
//! call of a table entry that came back unwinding, and an `ecall` that forked. The gate import
//! is then called again while the thread rewinds, finds its [`record`] on top of the frame
//! buffer, and goes on from there: it calls the table entry again, or gives the `ecall` the
//! result of `fork`.
//!
//! The state of the thread is read from its kernel block, which is what the instrumented
//! functions around the interpreter decide by. The bounds of the frame buffer are the
//! kernel's own, so a record is never written anywhere else.

#![forbid(unsafe_code)]

use wasmos_abi::{DEFAULT_FORK_FRAME_BUF_BYTES, kernel_block};
use wasmos_kernel::mem::GuestMem;
use wasmos_kernel::signal::SIGILL;
use wasmos_rv64::Cpu;
use wasmtime::Caller;

use super::record::{self, Pending};
use super::{Task, fault, proc_mem};
use crate::fault::HostTrap;
use crate::linker::lock_caller_kernel;
use crate::os::Os;
use crate::state::StoreData;

/// How a call out or an `ecall` ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Exit {
    /// The code goes on.
    Done,
    /// The thread is unwinding for a `fork`: the hart has to be saved with what it was
    /// waiting for, and the interpreter has to return to its caller.
    Unwinding(Pending),
}

const RECORD_BYTES: u64 = record::BYTES as u64;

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

/// What ends the process when a record cannot be pushed or popped: the signal an instrumented
/// function ends it with when its frame does not fit (`docs/abi.md` §8.1).
fn out_of_step(what: &str) -> wasmtime::Error {
    fault(SIGILL, None, format!("fork under RV64 code: {what}")).into()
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

/// Pushes the record of `cpu`, stopped for `pending`, on the frame buffer of the thread, above
/// the frames of what the code called and below those of what called the code.
pub(super) fn save(
    caller: &mut Caller<'_, StoreData>,
    os: &Os,
    task: Task,
    cpu: &Cpu,
    pending: Pending,
) -> wasmtime::Result<()> {
    let (start, end, top_addr) = frame_buffer(os, task)?;
    let mut mem = proc_mem(caller, os, task.pid)?;
    let top = mem.read_u64(top_addr).map_err(|_| out_of_step("no kernel block"))?;
    let new_top = top.checked_add(RECORD_BYTES).filter(|&new_top| top >= start && new_top <= end);
    let Some(new_top) = new_top else {
        return Err(out_of_step("no room in the frame buffer for an RV64 frame"));
    };
    mem.write_bytes(top, &record::encode(cpu, pending))
        .and_then(|()| mem.write_u64(top_addr, new_top))
        .map_err(|_| out_of_step("the frame buffer cannot be written"))
}

/// Pops the record a rewinding thread finds on top of its frame buffer: the hart of the
/// interpreter frame it is entering again, and what that hart was waiting for.
pub(super) fn restore(
    caller: &mut Caller<'_, StoreData>,
    os: &Os,
    task: Task,
) -> wasmtime::Result<(Cpu, Pending)> {
    let (start, end, top_addr) = frame_buffer(os, task)?;
    let mut mem = proc_mem(caller, os, task.pid)?;
    let top = mem.read_u64(top_addr).map_err(|_| out_of_step("no kernel block"))?;
    let at = top.checked_sub(RECORD_BYTES).filter(|&at| at >= start && top <= end);
    let saved = at
        .and_then(|at| mem.read_bytes(at, RECORD_BYTES).ok())
        .and_then(|bytes| record::decode(&bytes));
    let (Some(at), Some(saved)) = (at, saved) else {
        return Err(out_of_step("a gate was entered rewinding with no RV64 frame on the frame buffer"));
    };
    mem.write_u64(top_addr, at).map_err(|_| out_of_step("no kernel block"))?;
    Ok(saved)
}

/// The end of a rewind at an `ecall` that forked: the thread runs again, and the call returns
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
