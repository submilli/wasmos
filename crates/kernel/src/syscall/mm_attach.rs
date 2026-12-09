//! Mapping a shared object that already exists into the calling process: `shmat`
//! (`docs/abi.md` §17.2; `docs/arch-plan.md` M6-10).
//!
//! The object is charged once, when it was made; a mapping charges only its VMA. This is the
//! second half of `mm_shared::sys_mmap_shared_anon`, which makes its object first.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;

use super::mm_ops::{ensure_flat_capacity, mm_charge_outcome};
use super::super::seam::{SyscallControl, SyscallCtx, SyscallOutcome};
use super::super::small_pages;
use crate::budget::VMA_METADATA_BYTES;
use crate::mm::{MmapBackingReq, MmapRequest, SharedObjectRef};

/// What to map: `object` from `offset`, `len` bytes, at `addr` as `mmap` would place it.
pub(in crate::syscall) struct Attach {
    pub addr: u64,
    pub len: u64,
    pub prot: i32,
    pub flags: i32,
    pub object: SharedObjectRef,
    pub offset: u64,
    /// Whether `mprotect` may later make the mapping writable.
    pub writable: bool,
}

/// Maps `req.object` into the caller and records a `SharedObject` VMA. Returns the address,
/// `-errno`, or the [`SyscallControl::GrowMemory`] that re-enters the call.
pub(in crate::syscall) fn attach_shared_object(ctx: &mut SyscallCtx<'_>, req: Attach) -> SyscallOutcome {
    let mreq = MmapRequest {
        addr: req.addr,
        len: req.len,
        prot: req.prot,
        flags: req.flags,
        backing: MmapBackingReq::Anonymous,
    };
    let pre_mem_len = ctx.mem.mem_len();
    let (pid, plan) = match ctx.kernel.active_proc() {
        Ok(p) => match p.mm.plan_mmap(&mreq, Some(pre_mem_len)) {
            Ok(plan) => (p.pid, plan),
            Err(e) => return SyscallOutcome::err(e),
        },
        Err(e) => return SyscallOutcome::err(e),
    };
    let needed_end = plan.end();
    if let Err(out) = ensure_flat_capacity(ctx, needed_end) {
        if !matches!(out, SyscallOutcome::Control(SyscallControl::GrowMemory { .. })) {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
        }
        return out;
    }
    let vma_resv = match ctx.kernel.active_proc() {
        Ok(p) => {
            let vma_delta = if plan.replace_existing {
                p.mm.predict_replace_vma_delta(plan.start, needed_end, 1)
            } else {
                1
            };
            let vma_bytes = vma_delta.saturating_mul(VMA_METADATA_BYTES);
            let replaced = if plan.replace_existing {
                p.mm.committed_bytes_in_range(plan.start, needed_end)
                    .saturating_add(p.mm.unmapping_bytes_in_range(plan.start, needed_end))
            } else {
                0
            };
            match p.mm.reserve_delta(vma_delta, vma_bytes.saturating_sub(replaced), vma_bytes) {
                Ok(r) => r,
                Err(err) => return mm_charge_outcome(ctx, "shmat", err, SyscallOutcome::err(Errno::Enomem)),
            }
        }
        Err(e) => return SyscallOutcome::err(e),
    };
    if let Err(e) = ctx
        .mem
        .map_shared_pages(plan.start, plan.aligned_len, &req.object, req.offset, plan.prot.into())
    {
        drop(vma_resv);
        let _ = ctx.mem.discard_pages(plan.start, plan.aligned_len);
        if let Ok(p) = ctx.kernel.active_proc_mut() {
            let _ = p.mm.munmap(plan.start, plan.aligned_len);
            p.mm.reconcile_release();
        }
        return SyscallOutcome::err(e);
    }
    let backing = MmapBackingReq::SharedObject {
        object: req.object,
        offset: req.offset,
        writable: req.writable,
    };
    let base = match ctx.kernel.active_proc_mut() {
        Ok(p) => {
            let base = p.mm.commit_mmap_with_commit(&plan, backing, true);
            p.mm.absorb_and_reconcile(vma_resv);
            base
        }
        Err(e) => return SyscallOutcome::err(e),
    };
    if plan.replace_existing {
        ctx.kernel
            .fs_async
            .trim_munmap_flushes_for_pid(pid, plan.start, needed_end, plan.start, needed_end);
    }
    small_pages::note_shared(ctx, base, plan.aligned_len);
    SyscallOutcome::ok(i64::try_from(base).unwrap_or(0))
}
