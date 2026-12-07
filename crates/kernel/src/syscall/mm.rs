//! Engine-free virtual memory syscalls (`brk`, `mmap`, `munmap`, `msync`, `mprotect`,
//! `madvise`, `mremap`) routed through [`AddressSpace`] (`docs/arch.md` §6; `docs/abi.md` §3;
//! `docs/arch-plan.md` M3-01).
//!
//! All handlers are synchronous functions over [`SyscallCtx`] returning [`SyscallOutcome`].
//! When running over a non-inline-growable [`GuestMem`] (such as `ProcMem` in `wasmos-vm`),
//! memory growth yields [`SyscallControl::GrowMemory`] so the VM drops the slice, grows Wasm
//! linear memory, sets [`SyscallBlockState::MemoryGrown`] / [`SyscallBlockState::MemoryGrowFailed`],
//! and re-enters the handler without partially mutating [`AddressSpace`].
//!
//! Every handler carries its change into page protection (`docs/arch.md` §6.2; `docs/arch-plan.md`
//! M3-04): a mapping gets pages with its protection, and unmapping gives them back to the host.
//! A page under no mapping holds nothing, which is why a new mapping never needs zeroing.

#![forbid(unsafe_code)]

#[path = "mm_ops.rs"]
mod mm_ops;
#[path = "mm_shared.rs"]
mod mm_shared;

use wasmos_abi::linux::{
    MAP_ANONYMOUS, MAP_FIXED, MAP_FIXED_NOREPLACE, MAP_PRIVATE, MAP_SHARED, MAP_SHARED_VALIDATE,
    MAP_TYPE, O_ACCMODE, O_RDWR, O_WRONLY, PROT_WRITE,
};
use wasmos_abi::{Errno, PAGE_SIZE};

pub use self::mm_ops::{sys_madvise, sys_mprotect, sys_mremap, sys_msync};
pub(crate) use self::mm_ops::{back_new_mapping, ensure_flat_capacity, mm_charge_outcome};
use self::mm_ops::mirror;
use super::fs_async::{
    AsyncFsStep, dispatch_bind_read_at_guarded, lookup_or_pinned_ofd, poll_pending_fs_op,
    run_host_fs_op,
};
use super::seam::{SyscallBlockState, SyscallControl, SyscallCtx, SyscallOutcome};
use crate::budget::VMA_METADATA_BYTES;
use crate::fd::OpenFileKind;
use crate::mem::PagePerm;
pub use crate::mm::{
    BindMmapTeardownPlan, flush_shared_mmaps_range_mem, take_bind_shared_mmap_teardown,
};
use crate::mm::{
    BrkPlan, MmapBackingReq, MmapRequest, VmaProt, extract_munmap_bind_flushes, is_page_aligned,
    page_align_up, pop_munmap_bind_chunk,
};
use crate::vfs::HostFsResult;

/// `SYS_brk` (`nr = 214`).
pub fn sys_brk(ctx: &mut SyscallCtx<'_>, requested: u64) -> SyscallOutcome {
    let (cur_brk, plan) = match ctx.kernel.active_proc() {
        Ok(p) => (p.mm.brk_end(), p.mm.plan_brk(requested)),
        Err(e) => return SyscallOutcome::err(e),
    };
    if ctx.block_state() == SyscallBlockState::MemoryGrowFailed {
        return SyscallOutcome::ok(i64::try_from(cur_brk).unwrap_or(0));
    }
    match plan {
        BrkPlan::NoChange { cur_brk } => SyscallOutcome::ok(i64::try_from(cur_brk).unwrap_or(0)),
        BrkPlan::Shrink {
            unmap_start,
            unmap_end,
            ..
        } => {
            let (new_brk, flushes) = match ctx.kernel.active_proc_mut() {
                Ok(p) => p.mm.commit_brk(plan),
                Err(e) => return SyscallOutcome::err(e),
            };
            if !flushes.is_empty() {
                let _ = extract_munmap_bind_flushes(ctx.kernel, ctx.mem, flushes);
            }
            let _ = mirror(ctx, unmap_start, unmap_end);
            if let Ok(p) = ctx.kernel.active_proc_mut() {
                p.mm.reconcile_release();
            }
            SyscallOutcome::ok(i64::try_from(new_brk).unwrap_or(0))
        }
        BrkPlan::Grow {
            map_start, map_end, ..
        } => {
            let mut resv = None;
            if map_end > map_start {
                let len = map_end.saturating_sub(map_start);
                let charge = len.saturating_add(VMA_METADATA_BYTES);
                let cur_ok = SyscallOutcome::ok(i64::try_from(cur_brk).unwrap_or(0));
                match ctx.kernel.active_proc() {
                    Ok(p) => match p.mm.reserve_delta(1, charge, charge) {
                        Ok(r) => resv = Some(r),
                        Err(err) => return mm_charge_outcome(ctx, "brk", err, cur_ok),
                    },
                    Err(e) => return SyscallOutcome::err(e),
                }
                if let Err(out) = ensure_flat_capacity(ctx, map_end) {
                    return match out {
                        SyscallOutcome::Control(ctrl) => SyscallOutcome::Control(ctrl),
                        _ => cur_ok,
                    };
                }
                if back_new_mapping(ctx.mem, map_start, len, PagePerm::RW, None).is_err() {
                    return cur_ok;
                }
            }
            let new_brk = match ctx.kernel.active_proc_mut() {
                Ok(p) => {
                    let nb = p.mm.commit_brk(plan).0;
                    if let Some(r) = resv {
                        p.mm.absorb_and_reconcile(r);
                    }
                    nb
                }
                Err(e) => return SyscallOutcome::err(e),
            };
            SyscallOutcome::ok(i64::try_from(new_brk).unwrap_or(0))
        }
    }
}

/// Ends a `munmap`: releases the range it held for writeback and gives every page of
/// `[addr, addr + len)` that is not mapped (again) back to the host.
fn finish_munmap(ctx: &mut SyscallCtx<'_>, addr: u64, len: u64) {
    if let Some(claims) = ctx.kernel.fs_async.take_munmap_claims(ctx.tid) {
        if let Ok(p) = ctx.kernel.active_proc_mut() {
            p.mm.finish_unmapping(&claims);
        }
    }
    let end = page_align_up(len).map_or(u64::MAX, |l| addr.saturating_add(l));
    let _ = mirror(ctx, addr, end);
    if let Ok(p) = ctx.kernel.active_proc_mut() {
        p.mm.reconcile_release();
    }
    ctx.set_block_state(SyscallBlockState::Fresh);
    ctx.kernel.clear_fs_async_tid(ctx.tid);
}

/// `SYS_munmap` (`nr = 215`).
///
/// The guest loses the range at once. Its pages go back to the host when the call returns,
/// which for a shared mapping of a bind-mounted file is after its content has been written
/// back; until then the pages are kept, with no access for the guest.
pub fn sys_munmap(ctx: &mut SyscallCtx<'_>, addr: u64, len: u64) -> SyscallOutcome {
    if let Some(step) = poll_pending_fs_op(ctx) {
        match step {
            AsyncFsStep::Blocked => return SyscallOutcome::Block,
            AsyncFsStep::Ready(_) => {}
        }
    }
    let is_initial = !matches!(ctx.block_state(), SyscallBlockState::PartialTransfer { .. });
    if is_initial {
        let resv = match ctx.kernel.active_proc() {
            Ok(p) => match p.mm.validate_munmap(addr, len) {
                Ok((start, end)) => {
                    let vma_delta = p.mm.predict_remove_vma_delta(start, end);
                    let vma_bytes = vma_delta.saturating_mul(VMA_METADATA_BYTES);
                    let removed = p.mm.committed_bytes_in_range(start, end);
                    let byte_delta = vma_bytes.saturating_sub(removed);
                    match p.mm.reserve_delta(vma_delta, byte_delta, vma_bytes) {
                        Ok(r) => r,
                        Err(err) => {
                            ctx.kernel.clear_fs_async_tid(ctx.tid);
                            return mm_charge_outcome(
                                ctx,
                                "munmap",
                                err,
                                SyscallOutcome::err(Errno::Enomem),
                            );
                        }
                    }
                }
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
        let (pid, munmap_res) = match ctx.kernel.active_proc_mut() {
            Ok(p) => match p.mm.munmap(addr, len) {
                Ok(res) => (p.pid, res),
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
        let flushes = match extract_munmap_bind_flushes(ctx.kernel, ctx.mem, munmap_res.shared_flushes)
        {
            Ok(f) => f,
            Err(e) => {
                if let Ok(p) = ctx.kernel.active_proc_mut() {
                    p.mm.absorb_and_reconcile(resv);
                }
                finish_munmap(ctx, addr, len);
                return SyscallOutcome::err(e);
            }
        };
        if flushes.is_empty() {
            if let Ok(p) = ctx.kernel.active_proc_mut() {
                p.mm.absorb_and_reconcile(resv);
            }
            finish_munmap(ctx, addr, len);
            return SyscallOutcome::ok(0);
        }
        let claims = match ctx.kernel.active_proc_mut() {
            Ok(p) => {
                let claims = p.mm.reserve_unmapping(munmap_res.start, munmap_res.end);
                p.mm.absorb_and_reconcile(resv);
                claims
            }
            Err(e) => {
                ctx.kernel.clear_fs_async_tid(ctx.tid);
                return SyscallOutcome::err(e);
            }
        };
        let kept_end = munmap_res.end.min(ctx.mem.mem_len());
        if kept_end > munmap_res.start {
            let kept = kept_end.saturating_sub(munmap_res.start);
            let _ = ctx.mem.protect_pages(munmap_res.start, kept, PagePerm::NONE);
        }
        ctx.kernel
            .fs_async
            .set_munmap_state(ctx.tid, pid, claims, flushes);
        ctx.set_block_state(SyscallBlockState::PartialTransfer { transferred: 1 });
    }
    loop {
        match pop_munmap_bind_chunk(ctx.kernel, ctx.mem, ctx.tid) {
            Ok(Some(chunk)) => {
                if let AsyncFsStep::Blocked = run_host_fs_op(ctx, move || {
                    let _ = chunk.execute();
                    Ok(HostFsResult::Unit)
                }) {
                    return SyscallOutcome::Block;
                }
            }
            Ok(None) => break,
            Err(e) => {
                finish_munmap(ctx, addr, len);
                return SyscallOutcome::err(e);
            }
        }
    }
    finish_munmap(ctx, addr, len);
    SyscallOutcome::ok(0)
}

/// Validates basic `mmap` arguments up front before doing any file I/O.
fn prevalidate_mmap_args(addr: u64, len: u64, prot: i32, flags: i32, offset: u64) -> Result<(), Errno> {
    if len == 0 {
        return Err(Errno::Einval);
    }
    let _ = VmaProt::from_linux_prot(prot)?;
    if !matches!(flags & MAP_TYPE, MAP_PRIVATE | MAP_SHARED | MAP_SHARED_VALIDATE) {
        return Err(Errno::Einval);
    }
    let is_fixed = (flags & (MAP_FIXED | MAP_FIXED_NOREPLACE)) != 0;
    if is_fixed && (!is_page_aligned(addr) || addr < PAGE_SIZE) {
        return Err(Errno::Einval);
    }
    if (flags & MAP_ANONYMOUS) == 0 && !is_page_aligned(offset) {
        return Err(Errno::Einval);
    }
    Ok(())
}

/// `SYS_mmap` (`nr = 222`).
#[allow(clippy::too_many_arguments)]
pub fn sys_mmap(
    ctx: &mut SyscallCtx<'_>,
    addr: u64,
    len: u64,
    prot: i32,
    flags: i32,
    fd: i32,
    offset: u64,
) -> SyscallOutcome {
    if ctx.block_state() == SyscallBlockState::MemoryGrowFailed {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
        return SyscallOutcome::err(Errno::Enomem);
    }
    if let Err(e) = prevalidate_mmap_args(addr, len, prot, flags, offset) {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
        return SyscallOutcome::err(e);
    }
    let is_shared_anon = (flags & MAP_ANONYMOUS) != 0
        && matches!(flags & MAP_TYPE, MAP_SHARED | MAP_SHARED_VALIDATE);
    match ctx.kernel.active_proc() {
        Ok(p) => {
            if p.mm.has_budget()
                && (is_shared_anon
                    || VmaProt::from_linux_prot(prot).is_ok_and(VmaProt::is_committed))
                && page_align_up(len).is_none_or(|l| l > ctx.kernel.budget.limit())
            {
                ctx.kernel.clear_fs_async_tid(ctx.tid);
                return SyscallOutcome::err(Errno::Enomem);
            }
        }
        Err(e) => {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return SyscallOutcome::err(e);
        }
    }
    if is_shared_anon {
        return mm_shared::sys_mmap_shared_anon(ctx, addr, len, prot, flags);
    }

    let file_backing = if (flags & MAP_ANONYMOUS) == 0 {
        let Ok(max_len) = usize::try_from(len) else {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return SyscallOutcome::err(Errno::Enomem);
        };
        let (ofd_id, path, status_flags) = match lookup_or_pinned_ofd(ctx.kernel, ctx.tid, fd) {
            Ok((id, OpenFileKind::VfsFile { path, .. }, sf)) => (id, path, sf),
            Ok(_) => {
                ctx.kernel.clear_fs_async_tid(ctx.tid);
                return SyscallOutcome::err(Errno::Enodev);
            }
            Err(e) => {
                ctx.kernel.clear_fs_async_tid(ctx.tid);
                return SyscallOutcome::err(e);
            }
        };
        let acc = status_flags & O_ACCMODE;
        if acc == O_WRONLY
            || ((flags & MAP_SHARED) != 0 && (prot & PROT_WRITE) != 0 && acc != O_RDWR)
        {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return SyscallOutcome::err(Errno::Eacces);
        }
        let (bytes, guard_opt) = if let Some(HostFsResult::ReadBytes { bytes, _guard, .. }) =
            ctx.kernel.fs_async.take_stashed(ctx.tid)
        {
            (bytes, Some(_guard))
        } else if ctx.kernel.vfs.is_bind_path(&path) {
            match dispatch_bind_read_at_guarded(ctx, ofd_id, path.clone(), offset, max_len) {
                AsyncFsStep::Blocked => return SyscallOutcome::Block,
                AsyncFsStep::Ready(Ok((b, g))) => (b, Some(g)),
                AsyncFsStep::Ready(Err(e)) => {
                    ctx.kernel.clear_fs_async_tid(ctx.tid);
                    return SyscallOutcome::err(if e == Errno::Eisdir { Errno::Eacces } else { e });
                }
            }
        } else {
            let view = ctx.kernel.build_proc_view();
            match ctx.kernel.vfs.read_at(&path, offset, max_len, &view) {
                Ok(b) => (b, None),
                Err(e) => {
                    ctx.kernel.clear_fs_async_tid(ctx.tid);
                    return SyscallOutcome::err(if e == Errno::Eisdir { Errno::Eacces } else { e });
                }
            }
        };
        Some((ofd_id, path, acc == O_RDWR, bytes, guard_opt))
    } else {
        None
    };

    let backing_req = match &file_backing {
        Some((_, path, file_writable, _, _)) => MmapBackingReq::File {
            path: path.clone(),
            offset,
            file_writable: *file_writable,
        },
        None => MmapBackingReq::Anonymous,
    };
    let req = MmapRequest {
        addr,
        len,
        prot,
        flags,
        backing: backing_req.clone(),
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
        if matches!(out, SyscallOutcome::Control(SyscallControl::GrowMemory { .. })) {
            if let Some((ofd_id, _, _, bytes, guard_opt)) = file_backing {
                ctx.kernel.pin_fs_ofd(ctx.tid, ofd_id);
                if let Some(_guard) = guard_opt {
                    let req_len = bytes.len();
                    ctx.kernel.fs_async.stash_result(
                        ctx.tid,
                        HostFsResult::ReadBytes {
                            bytes,
                            requested: req_len,
                            _guard,
                        },
                    );
                }
            }
        } else {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
        }
        return out;
    }

    let content = file_backing.as_ref().map(|(_, _, _, bytes, _)| bytes.as_slice());
    let will_commit = plan.prot.is_committed() || content.is_some_and(|b| !b.is_empty());
    let resv = match ctx.kernel.active_proc() {
        Ok(p) => {
            let new_committed = if will_commit { plan.aligned_len } else { 0 };
            let replaced = if plan.replace_existing {
                p.mm.committed_bytes_in_range(plan.start, needed_end)
                    .saturating_add(p.mm.unmapping_bytes_in_range(plan.start, needed_end))
            } else {
                0
            };
            let vma_delta = if plan.replace_existing {
                p.mm.predict_replace_vma_delta(plan.start, needed_end, 1)
            } else {
                1
            };
            let vma_bytes = vma_delta.saturating_mul(VMA_METADATA_BYTES);
            let request_total = new_committed.saturating_add(vma_bytes);
            let byte_delta = request_total.saturating_sub(replaced);
            match p.mm.reserve_delta(vma_delta, byte_delta, request_total) {
                Ok(r) => r,
                Err(err) => {
                    ctx.kernel.clear_fs_async_tid(ctx.tid);
                    return mm_charge_outcome(
                        ctx,
                        "mmap",
                        err,
                        SyscallOutcome::err(Errno::Enomem),
                    );
                }
            }
        }
        Err(e) => {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return SyscallOutcome::err(e);
        }
    };

    if let Err(e) =
        back_new_mapping(ctx.mem, plan.start, plan.aligned_len, plan.prot.into(), content)
    {
        drop(resv);
        // The range holds nothing usable now. Whatever was mapped there is gone, as it is
        // when Linux fails a `MAP_FIXED` request after unmapping its target.
        let _ = ctx.mem.discard_pages(plan.start, plan.aligned_len);
        if let Ok(p) = ctx.kernel.active_proc_mut() {
            let _ = p.mm.munmap(plan.start, plan.aligned_len);
            p.mm.reconcile_release();
        }
        ctx.kernel.clear_fs_async_tid(ctx.tid);
        return SyscallOutcome::err(e);
    }
    drop(file_backing);

    let base_addr = match ctx.kernel.active_proc_mut() {
        Ok(p) => {
            let addr = p.mm.commit_mmap_with_commit(&plan, backing_req, will_commit);
            p.mm.absorb_and_reconcile(resv);
            addr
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

#[cfg(test)]
#[path = "mm_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "mm_mirror_tests.rs"]
mod mirror_tests;

#[cfg(test)]
#[path = "mm_accounting_tests.rs"]
mod accounting_tests;
