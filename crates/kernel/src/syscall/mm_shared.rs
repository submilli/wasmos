//! Shared-object paths for `SYS_mmap` (`MAP_SHARED | MAP_ANONYMOUS`) and `SYS_mremap`
//! (`docs/arch.md` §6.3, §11.1, §11.4; `docs/arch-plan.md` M6-03).

#![forbid(unsafe_code)]

use std::sync::Arc;

use wasmos_abi::linux::{
    F_SEAL_FUTURE_WRITE, F_SEAL_WRITE, O_ACCMODE, O_NOATIME, O_PATH, O_RDWR, O_WRONLY, PROT_WRITE,
};
use wasmos_abi::{Errno, PAGE_SIZE};

use super::mm_ops::{ensure_flat_capacity, mirror, mm_charge_outcome};
use super::super::seam::{SyscallControl, SyscallCtx, SyscallOutcome};
use crate::budget::VMA_METADATA_BYTES;
use crate::mem::PagePerm;
use crate::mm::{
    MmapBackingReq, MmapRequest, MremapPlan, SharedObjectError, SharedObjectRef,
    extract_munmap_bind_flushes, page_align_up,
};
use crate::vfs::Ino;

/// Handles `SYS_mmap` for `MAP_SHARED | MAP_ANONYMOUS` (and `MAP_SHARED_VALIDATE | MAP_ANONYMOUS`):
/// allocates one [`crate::mm::SharedMemObject`] charged once to the OS budget, maps it into
/// `ctx.mem`, and records a [`crate::mm::VmaBacking::SharedObject`] VMA.
pub(super) fn sys_mmap_shared_anon(
    ctx: &mut SyscallCtx<'_>,
    addr: u64,
    len: u64,
    prot: i32,
    flags: i32,
) -> SyscallOutcome {
    let req = MmapRequest {
        addr,
        len,
        prot,
        flags,
        backing: MmapBackingReq::Anonymous,
    };
    let pre_mem_len = ctx.mem.mem_len();
    let (pid, plan) = match ctx.kernel.active_proc() {
        Ok(p) => match p.mm.plan_mmap(&req, Some(pre_mem_len)) {
            Ok(plan) => (p.pid, plan),
            Err(e) => {
                ctx.kernel.clear_fs_async_tid(ctx.tid);
                return SyscallOutcome::err(e);
            }
        },
        Err(e) => {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return SyscallOutcome::err(e);
        }
    };

    let needed_end = plan.end();
    if let Err(out) = ensure_flat_capacity(ctx, needed_end) {
        if !matches!(out, SyscallOutcome::Control(SyscallControl::GrowMemory { .. })) {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
        }
        return out;
    }

    let (has_budget, vma_resv, request_total) = match ctx.kernel.active_proc() {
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
            let request_total = plan.aligned_len.saturating_add(vma_bytes);
            let vma_byte_delta = vma_bytes.saturating_sub(replaced);
            match p.mm.reserve_delta(vma_delta, vma_byte_delta, request_total) {
                Ok(r) => (p.mm.has_budget(), r, request_total),
                Err(err) => {
                    ctx.kernel.clear_fs_async_tid(ctx.tid);
                    return mm_charge_outcome(ctx, "mmap", err, SyscallOutcome::err(Errno::Enomem));
                }
            }
        }
        Err(e) => {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return SyscallOutcome::err(e);
        }
    };

    let budget = has_budget.then(|| Arc::clone(&ctx.kernel.budget));
    let obj = match ctx
        .kernel
        .shm
        .create(plan.aligned_len, budget.as_ref(), request_total)
    {
        Ok(obj) => obj,
        Err(SharedObjectError::Charge(err)) => {
            drop(vma_resv);
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return mm_charge_outcome(ctx, "mmap", err, SyscallOutcome::err(Errno::Enomem));
        }
        Err(SharedObjectError::Host(e)) => {
            drop(vma_resv);
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return SyscallOutcome::err(e);
        }
    };

    if let Err(e) =
        ctx.mem
            .map_shared_pages(plan.start, plan.aligned_len, &obj, 0, plan.prot.into())
    {
        drop(obj);
        drop(vma_resv);
        let _ = ctx.mem.discard_pages(plan.start, plan.aligned_len);
        if let Ok(p) = ctx.kernel.active_proc_mut() {
            let _ = p.mm.munmap(plan.start, plan.aligned_len);
            p.mm.reconcile_release();
        }
        ctx.kernel.clear_fs_async_tid(ctx.tid);
        return SyscallOutcome::err(e);
    }

    let backing = MmapBackingReq::SharedObject {
        object: obj,
        offset: 0,
        writable: true,
    };
    let base_addr = match ctx.kernel.active_proc_mut() {
        Ok(p) => {
            let base = p.mm.commit_mmap_with_commit(&plan, backing, true);
            p.mm.absorb_and_reconcile(vma_resv);
            base
        }
        Err(e) => {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return SyscallOutcome::err(e);
        }
    };

    if plan.replace_existing {
        ctx.kernel.fs_async.trim_munmap_flushes_for_pid(
            pid,
            plan.start,
            needed_end,
            plan.start,
            needed_end,
        );
    }

    ctx.kernel.clear_fs_async_tid(ctx.tid);
    SyscallOutcome::ok(i64::try_from(base_addr).unwrap_or(0))
}

/// Handles `SYS_mmap` for `MAP_SHARED` (and `MAP_SHARED_VALIDATE`) of an overlay tmpfs inode
/// (`docs/arch.md` I7, I10, §11.4, §11.5; `docs/arch-plan.md` M6-05):
/// promotes the inode's content into a [`crate::mm::SharedMemObject`] on its first shared mapping
/// (or grows it monotonically if the mapping extends past the current backing), aliases those
/// exact pages into `ctx.mem`, and records a [`crate::mm::VmaBacking::SharedObject`] VMA.
#[allow(clippy::too_many_arguments)]
pub(super) fn sys_mmap_shared_tmpfs(
    ctx: &mut SyscallCtx<'_>,
    addr: u64,
    len: u64,
    prot: i32,
    flags: i32,
    ino: Ino,
    offset: u64,
    status_flags: i32,
) -> SyscallOutcome {
    if (status_flags & O_PATH) != 0 {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
        return SyscallOutcome::err(Errno::Ebadf);
    }
    let acc = status_flags & O_ACCMODE;
    if acc == O_WRONLY || ((prot & PROT_WRITE) != 0 && acc != O_RDWR) {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
        return SyscallOutcome::err(Errno::Eacces);
    }
    let file_writable = acc == O_RDWR;
    let Some(aligned_len) = page_align_up(len) else {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
        return SyscallOutcome::err(Errno::Enomem);
    };
    let max_off = u64::try_from(i64::MAX).unwrap_or(u64::MAX);
    let Some(needed_end_in_file) = offset.checked_add(aligned_len).filter(|&e| e <= max_off) else {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
        return SyscallOutcome::err(Errno::Eoverflow);
    };

    let info = match ctx.kernel.vfs.shared_mapping_info_inode(ino) {
        Ok(info) => info,
        Err(e) => {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return SyscallOutcome::err(e);
        }
    };
    let write_sealed = (info.seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)) != 0;
    if write_sealed && (prot & PROT_WRITE) != 0 {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
        return SyscallOutcome::err(Errno::Eperm);
    }
    let file_writable = file_writable && !write_sealed;
    let Some(file_pages) = page_align_up(info.logical_len) else {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
        return SyscallOutcome::err(Errno::Enomem);
    };
    let target_obj_size = needed_end_in_file.max(file_pages).max(PAGE_SIZE);
    let backing_delta = if info.already_mapped {
        target_obj_size.saturating_sub(info.existing_backing_size)
    } else {
        target_obj_size.saturating_sub(info.existing_charged_bytes)
    };

    let req = MmapRequest {
        addr,
        len,
        prot,
        flags,
        backing: MmapBackingReq::Anonymous,
    };
    let pre_mem_len = ctx.mem.mem_len();
    let (pid, plan) = match ctx.kernel.active_proc() {
        Ok(p) => match p.mm.plan_mmap(&req, Some(pre_mem_len)) {
            Ok(plan) => (p.pid, plan),
            Err(e) => {
                ctx.kernel.clear_fs_async_tid(ctx.tid);
                return SyscallOutcome::err(e);
            }
        },
        Err(e) => {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return SyscallOutcome::err(e);
        }
    };

    let needed_end = plan.end();
    if let Err(out) = ensure_flat_capacity(ctx, needed_end) {
        if !matches!(out, SyscallOutcome::Control(SyscallControl::GrowMemory { .. })) {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
        }
        return out;
    }

    let (has_budget, vma_resv, request_total) = match ctx.kernel.active_proc() {
        Ok(p) => {
            if p.mm.has_budget() && target_obj_size > ctx.kernel.budget.limit() {
                ctx.kernel.clear_fs_async_tid(ctx.tid);
                return SyscallOutcome::err(Errno::Enomem);
            }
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
            let request_total = backing_delta.saturating_add(vma_bytes);
            let vma_byte_delta = vma_bytes.saturating_sub(replaced);
            match p.mm.reserve_delta(vma_delta, vma_byte_delta, request_total) {
                Ok(r) => (p.mm.has_budget(), r, request_total),
                Err(err) => {
                    ctx.kernel.clear_fs_async_tid(ctx.tid);
                    return mm_charge_outcome(ctx, "mmap", err, SyscallOutcome::err(Errno::Enomem));
                }
            }
        }
        Err(e) => {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return SyscallOutcome::err(e);
        }
    };

    let update_atime = (status_flags & O_NOATIME) == 0;
    let obj = match ctx.kernel.vfs.ensure_inode_shared_object(
        ino,
        target_obj_size,
        &ctx.kernel.shm,
        has_budget,
        request_total,
        update_atime,
    ) {
        Ok(obj) => obj,
        Err(SharedObjectError::Charge(err)) => {
            drop(vma_resv);
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return mm_charge_outcome(ctx, "mmap", err, SyscallOutcome::err(Errno::Enomem));
        }
        Err(SharedObjectError::Host(e)) => {
            drop(vma_resv);
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return SyscallOutcome::err(e);
        }
    };

    if let Err(e) =
        ctx.mem
            .map_shared_pages(plan.start, plan.aligned_len, &obj, offset, plan.prot.into())
    {
        drop(obj);
        drop(vma_resv);
        let _ = ctx.mem.discard_pages(plan.start, plan.aligned_len);
        if let Ok(p) = ctx.kernel.active_proc_mut() {
            let _ = p.mm.munmap(plan.start, plan.aligned_len);
            p.mm.reconcile_release();
        }
        ctx.kernel.clear_fs_async_tid(ctx.tid);
        return SyscallOutcome::err(e);
    }

    let backing = MmapBackingReq::SharedObject {
        object: obj,
        offset,
        writable: file_writable,
    };
    let base_addr = match ctx.kernel.active_proc_mut() {
        Ok(p) => {
            let base = p.mm.commit_mmap_with_commit(&plan, backing, true);
            p.mm.absorb_and_reconcile(vma_resv);
            base
        }
        Err(e) => {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return SyscallOutcome::err(e);
        }
    };

    if plan.replace_existing {
        ctx.kernel.fs_async.trim_munmap_flushes_for_pid(
            pid,
            plan.start,
            needed_end,
            plan.start,
            needed_end,
        );
    }

    ctx.kernel.clear_fs_async_tid(ctx.tid);
    SyscallOutcome::ok(i64::try_from(base_addr).unwrap_or(0))
}

/// Handles `SYS_mremap` when the source VMA is backed by a [`SharedObjectRef`]: grows the shared
/// object monotonically if needed, re-maps the same shared object (preserving aliasing across
/// processes instead of copying into private pages), and unmaps any moved/shrunk source range.
pub(super) fn sys_mremap_shared_object(
    ctx: &mut SyscallCtx<'_>,
    pid: i32,
    plan: MremapPlan,
    charge: (u64, u64, u64),
    object: SharedObjectRef,
    obj_offset: u64,
) -> SyscallOutcome {
    let (old_start, old_end) = (plan.old_start, plan.old_start.saturating_add(plan.old_len));
    let (new_start, new_end) = (plan.new_start, plan.new_start.saturating_add(plan.new_len));
    let Some(needed_obj_size) = obj_offset.checked_add(plan.new_len) else {
        return SyscallOutcome::err(Errno::Enomem);
    };
    let grow_delta = needed_obj_size.saturating_sub(object.size());
    let (vma_delta, byte_delta, vma_req_total) = charge;
    let total_req = grow_delta.saturating_add(vma_req_total);

    let (has_budget, resv) = match ctx.kernel.active_proc() {
        Ok(p) => match p.mm.reserve_delta(vma_delta, byte_delta, total_req) {
            Ok(r) => (p.mm.has_budget(), r),
            Err(err) => {
                return mm_charge_outcome(ctx, "mremap", err, SyscallOutcome::err(Errno::Enomem));
            }
        },
        Err(e) => return SyscallOutcome::err(e),
    };
    if let Err(out) = ensure_flat_capacity(ctx, new_end) {
        return out;
    }

    if grow_delta > 0 {
        let grow_res = if has_budget {
            object.grow(needed_obj_size, Some(&ctx.kernel.budget), total_req)
        } else {
            object
                .grow_stored(needed_obj_size, Some(&ctx.kernel.budget))
                .map_err(SharedObjectError::Host)
        };
        if let Err(err) = grow_res {
            drop(resv);
            return match err {
                SharedObjectError::Charge(ce) => {
                    mm_charge_outcome(ctx, "mremap", ce, SyscallOutcome::err(Errno::Enomem))
                }
                SharedObjectError::Host(e) => SyscallOutcome::err(e),
            };
        }
    }

    let perm = PagePerm::from(plan.new_vma.prot);
    let moves = new_start != old_start;
    if moves {
        if let Err(e) = ctx
            .mem
            .map_shared_pages(new_start, plan.new_len, &object, obj_offset, perm)
        {
            drop(resv);
            let _ = mirror(ctx, new_start, new_end);
            let _ = mirror(ctx, old_start, old_end);
            return SyscallOutcome::err(e);
        }
    } else if plan.new_len > plan.old_len {
        let tail_len = plan.new_len.saturating_sub(plan.old_len);
        let tail_obj_off = obj_offset.saturating_add(plan.old_len);
        if let Err(e) = ctx
            .mem
            .map_shared_pages(old_end, tail_len, &object, tail_obj_off, perm)
        {
            drop(resv);
            let _ = mirror(ctx, old_end, new_end);
            return SyscallOutcome::err(e);
        }
    }

    let replace_target = plan.replace_target;
    let (ret_addr, shrink_flushes) = match ctx.kernel.active_proc_mut() {
        Ok(p) => {
            let res = p.mm.commit_mremap(plan);
            p.mm.absorb_and_reconcile(resv);
            res
        }
        Err(e) => return SyscallOutcome::err(e),
    };
    if replace_target {
        ctx.kernel
            .fs_async
            .trim_munmap_flushes_for_pid(pid, new_start, new_end, new_start, new_end);
    }
    if !shrink_flushes.is_empty() {
        let _ = extract_munmap_bind_flushes(ctx.kernel, ctx.mem, shrink_flushes);
    }
    let old_res = mirror(ctx, old_start, old_end);
    if let Err(e) = old_res.and(mirror(ctx, new_start, new_end)) {
        return SyscallOutcome::err(e);
    }
    SyscallOutcome::ok(i64::try_from(ret_addr).unwrap_or(0))
}

#[cfg(test)]
#[path = "mm_shared_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "mm_file_shared_tests.rs"]
mod file_tests;
