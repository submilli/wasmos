//! `fork` under frames of the AArch64 interpreter (`docs/abi.md` §12.9, `docs/arch.md` §8.7):
//! what `dyncall::fork` is for RV64 code, with AArch64's [`record`]. The state of the thread
//! and the bounds of its frame buffer are read the same way.

#![forbid(unsafe_code)]

use wasmos_aarch64::Cpu;
use wasmos_kernel::mem::GuestMem;
use wasmos_kernel::signal::SIGILL;
use wasmtime::Caller;

use super::super::fork::{frame_buffer, rewinding};
use super::super::record::Pending;
use super::super::{Task, proc_mem};
use super::{fault, record};
use crate::os::Os;
use crate::state::StoreData;

const RECORD_BYTES: u64 = record::BYTES as u64;

/// What ends the process when a record cannot be pushed or popped: the signal an instrumented
/// function ends it with when its frame does not fit (`docs/abi.md` §8.1).
fn out_of_step(what: &str) -> wasmtime::Error {
    fault(SIGILL, None, format!("fork under AArch64 code: {what}")).into()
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
        return Err(out_of_step("no room in the frame buffer for an AArch64 frame"));
    };
    mem.write_bytes(top, &record::encode(cpu, pending))
        .and_then(|()| mem.write_u64(top_addr, new_top))
        .map_err(|_| out_of_step("the frame buffer cannot be written"))
}

/// Whether the thread is rewinding into a frame of this interpreter: it is on its way back in
/// after a `fork`, and what is on top of its frame buffer is a record of AArch64 code. A gate
/// asks before it decides whose code it goes on with: the frame is of the instruction set its
/// process generated when it unwound.
pub(in crate::dyncall) fn resumes(caller: &mut Caller<'_, StoreData>, os: &Os, task: Task) -> wasmtime::Result<bool> {
    if !rewinding(caller, os, task)? {
        return Ok(false);
    }
    let Ok((start, end, top_addr)) = frame_buffer(os, task) else { return Ok(false) };
    let mem = proc_mem(caller, os, task.pid)?;
    let tag = mem
        .read_u64(top_addr)
        .ok()
        .filter(|&top| top <= end)
        .and_then(|top| top.checked_sub(RECORD_BYTES))
        .filter(|&at| at >= start)
        .and_then(|at| mem.read_u64(at).ok());
    Ok(tag.is_some_and(record::is_tag))
}

/// Pops the record a rewinding thread finds on top of its frame buffer: the hart of the
/// interpreter frame it is entering again, and what that hart was waiting for.
pub(super) fn restore(caller: &mut Caller<'_, StoreData>, os: &Os, task: Task) -> wasmtime::Result<(Cpu, Pending)> {
    let (start, end, top_addr) = frame_buffer(os, task)?;
    let mut mem = proc_mem(caller, os, task.pid)?;
    let top = mem.read_u64(top_addr).map_err(|_| out_of_step("no kernel block"))?;
    let at = top.checked_sub(RECORD_BYTES).filter(|&at| at >= start && top <= end);
    let saved =
        at.and_then(|at| mem.read_bytes(at, RECORD_BYTES).ok()).and_then(|bytes| record::decode(&bytes));
    let (Some(at), Some(saved)) = (at, saved) else {
        return Err(out_of_step("a gate was entered rewinding with no AArch64 frame on the frame buffer"));
    };
    mem.write_u64(top_addr, at).map_err(|_| out_of_step("no kernel block"))?;
    Ok(saved)
}
