//! Engine-free `mprotect`, `madvise`, `mremap` syscall handlers, commit-accounting charge helpers,
//! and the helpers that carry a change of the address space into page protection
//! (`docs/arch.md` §6; `docs/abi.md` §3; `docs/arch-plan.md` M3-01, M3-04, M3-05).

#![forbid(unsafe_code)]

use wasmos_abi::linux::{MAP_SHARED, O_ACCMODE, O_NOATIME, O_RDWR, O_WRONLY, PROT_WRITE};
use wasmos_abi::{Errno, PAGE_SHIFT};

use super::super::fs_async::{
    AsyncFsStep, dispatch_bind_read_at_guarded, lookup_or_pinned_ofd, poll_pending_fs_op,
    run_host_fs_op,
};
use super::super::seam::{SyscallBlockState, SyscallControl, SyscallCtx, SyscallOutcome};
use crate::budget::{BudgetGuard, ChargeError, VMA_METADATA_BYTES};
use crate::fd::{OpenFileKind, VfsFileTarget};
use crate::mem::{GuestMem, PagePerm};
use crate::mm::{
    MmChargeError, MremapPlan, MremapRequest, VmaBacking, bytes_to_pages_checked,
    extract_munmap_bind_flushes, next_msync_bind_chunk,
};
use crate::vfs::{HostFileRef, HostFsResult};

pub(super) struct MmapFileLoaded {
    pub ofd_id: u64,
    pub ino: Option<u64>,
    pub path: String,
    pub file_writable: bool,
    /// The host file the descriptor holds, for a file on a bind mount.
    pub host: Option<HostFileRef>,
    pub bytes: Vec<u8>,
    pub guard_opt: Option<BudgetGuard>,
}

/// Resolves and reads the initial content of a file-backed `SYS_mmap` request.
pub(super) fn resolve_mmap_file_backing(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    len: u64,
    prot: i32,
    flags: i32,
    offset: u64,
) -> Result<MmapFileLoaded, SyscallOutcome> {
    let Ok(max_len) = usize::try_from(len) else {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
        return Err(SyscallOutcome::err(Errno::Enomem));
    };
    let (ofd_id, target, status_flags) = match lookup_or_pinned_ofd(ctx.kernel, ctx.tid, fd) {
        Ok((id, OpenFileKind::VfsFile { target, .. }, sf)) => (id, target, sf),
        Ok(_) => {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return Err(SyscallOutcome::err(Errno::Enodev));
        }
        Err(e) => {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return Err(SyscallOutcome::err(e));
        }
    };
    let acc = status_flags & O_ACCMODE;
    if acc == O_WRONLY || ((flags & MAP_SHARED) != 0 && (prot & PROT_WRITE) != 0 && acc != O_RDWR) {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
        return Err(SyscallOutcome::err(Errno::Eacces));
    }
    let stashed = ctx.kernel.fs_async.take_stashed(ctx.tid);
    match target {
        VfsFileTarget::Inode { ino, dentry } => {
            let path = ctx.kernel.vfs.dentry_display_path(dentry);
            let (bytes, guard_opt) =
                if let Some(HostFsResult::ReadBytes { bytes, _guard, .. }) = stashed {
                    (bytes, Some(_guard))
                } else {
                    let update_atime = (status_flags & O_NOATIME) == 0;
                    match ctx.kernel.vfs.read_inode_at(ino, offset, max_len, update_atime) {
                        Ok(b) => (b, None),
                        Err(e) => {
                            ctx.kernel.clear_fs_async_tid(ctx.tid);
                            let err = if e == Errno::Eisdir { Errno::Eacces } else { e };
                            return Err(SyscallOutcome::err(err));
                        }
                    }
                };
            Ok(MmapFileLoaded {
                ofd_id,
                ino: Some(ino),
                path,
                file_writable: acc == O_RDWR,
                host: None,
                bytes,
                guard_opt,
            })
        }
        VfsFileTarget::Path(path) => {
            let (bytes, guard_opt) =
                if let Some(HostFsResult::ReadBytes { bytes, _guard, .. }) = stashed {
                    (bytes, Some(_guard))
                } else if ctx.kernel.vfs.is_bind_path(&path) {
                    match dispatch_bind_read_at_guarded(ctx, ofd_id, path.clone(), offset, max_len)
                    {
                        AsyncFsStep::Blocked => return Err(SyscallOutcome::Block),
                        AsyncFsStep::Ready(Ok((b, g))) => (b, Some(g)),
                        AsyncFsStep::Ready(Err(e)) => {
                            ctx.kernel.clear_fs_async_tid(ctx.tid);
                            let err = if e == Errno::Eisdir { Errno::Eacces } else { e };
                            return Err(SyscallOutcome::err(err));
                        }
                    }
                } else {
                    let view = ctx.kernel.build_proc_view();
                    match ctx.kernel.vfs.read_at(&path, offset, max_len, &view) {
                        Ok(b) => (b, None),
                        Err(e) => {
                            ctx.kernel.clear_fs_async_tid(ctx.tid);
                            let err = if e == Errno::Eisdir { Errno::Eacces } else { e };
                            return Err(SyscallOutcome::err(err));
                        }
                    }
                };
            Ok(MmapFileLoaded {
                ofd_id,
                ino: None,
                path,
                file_writable: acc == O_RDWR,
                host: ctx.kernel.ofd_host_file(ofd_id).map(HostFileRef),
                bytes,
                guard_opt,
            })
        }
    }
}

/// Translates an [`MmChargeError`] into either the caller's `ENOMEM`-equivalent outcome or
/// [`SyscallControl::OomKill`] carrying an [`crate::oom::OomDiagnosis`].
pub(crate) fn mm_charge_outcome(
    ctx: &SyscallCtx<'_>,
    op: &str,
    err: MmChargeError,
    enomem_outcome: SyscallOutcome,
) -> SyscallOutcome {
    match err {
        MmChargeError::VmaCap
        | MmChargeError::Budget(ChargeError::ExceedsLimit | ChargeError::FailedLimit) => {
            enomem_outcome
        }
        MmChargeError::Budget(ChargeError::KillOs {
            requested,
            used,
            limit,
        }) => {
            let diag = ctx
                .kernel
                .build_oom_diagnosis(ctx.pid, op, requested, used, limit);
            SyscallOutcome::Control(SyscallControl::OomKill(Box::new(diag)))
        }
    }
}

/// Brings the pages of `[start, end)` back in step with the caller's address space
/// (`docs/arch.md` §6.2): mapped pages get their mapping's protection, unmapped ones are
/// discarded.
pub(super) fn mirror(ctx: &mut SyscallCtx<'_>, start: u64, end: u64) -> Result<(), Errno> {
    let proc = ctx.kernel.active_proc()?;
    proc.mm.mirror_range(ctx.mem, start, end)
}

/// Backs a planned mapping of `[start, start + len)` with pages that hold `content` at their
/// start and zeros after it, with the access `perm`.
///
/// Whatever the range held is discarded first, so a mapping never shows what an earlier one
/// left behind. A mapping without non-empty content and without access needs no page at all.
pub(crate) fn back_new_mapping(
    mem: &mut dyn GuestMem,
    start: u64,
    len: u64,
    perm: PagePerm,
    content: Option<&[u8]>,
) -> Result<(), Errno> {
    mem.discard_pages(start, len)?;
    if let Some(bytes) = content.filter(|b| !b.is_empty()) {
        mem.protect_pages(start, len, PagePerm::RW)?;
        mem.copy_out(start, bytes)?;
    }
    mem.protect_pages(start, len, perm)
}

/// Ensures linear memory extends at least to `needed_end`, yielding
/// [`SyscallControl::GrowMemory`] when the [`GuestMem`] cannot grow inline.
pub(crate) fn ensure_flat_capacity(
    ctx: &mut SyscallCtx<'_>,
    needed_end: u64,
) -> Result<(), SyscallOutcome> {
    let cur_bytes = ctx.mem.mem_len();
    if needed_end <= cur_bytes {
        return Ok(());
    }
    if ctx.block_state() == SyscallBlockState::MemoryGrowFailed {
        return Err(SyscallOutcome::err(Errno::Enomem));
    }
    let Some(needed_pages) = bytes_to_pages_checked(needed_end) else {
        return Err(SyscallOutcome::err(Errno::Enomem));
    };
    let cur_pages = cur_bytes >> PAGE_SHIFT;
    if needed_pages <= cur_pages {
        return Ok(());
    }
    let delta = needed_pages.saturating_sub(cur_pages);
    if let Err(e) = ctx.mem.grow_pages(delta) {
        if !ctx.mem.can_grow_inline() {
            return Err(SyscallOutcome::Control(SyscallControl::GrowMemory {
                delta_pages: delta,
            }));
        }
        return Err(SyscallOutcome::err(e));
    }
    Ok(())
}

/// `SYS_mprotect` (`nr = 226`) — validates alignment, coverage, permissions, and `PROT_EXEC`
/// policy, charges any newly committed pages and split VMAs, updates and coalesces VMAs in
/// [`crate::mm::AddressSpace`], and gives the pages the new protection. Pages set to `PROT_NONE`
/// keep what they hold and stay charged until unmapped or dropped via `MADV_DONTNEED`.
pub fn sys_mprotect(ctx: &mut SyscallCtx<'_>, addr: u64, len: u64, prot: i32) -> SyscallOutcome {
    let plan = match ctx
        .kernel
        .active_proc()
        .and_then(|p| p.mm.plan_mprotect(addr, len, prot))
    {
        Ok(Some(plan)) => plan,
        Ok(None) => return SyscallOutcome::ok(0),
        Err(e) => return SyscallOutcome::err(e),
    };
    let vma_bytes = plan.vma_delta.saturating_mul(VMA_METADATA_BYTES);
    let charge_bytes = plan.commit_delta.saturating_add(vma_bytes);
    let resv = match ctx.kernel.active_proc() {
        Ok(p) => match p.mm.reserve_delta(plan.vma_delta, charge_bytes, charge_bytes) {
            Ok(r) => r,
            Err(err) => {
                return mm_charge_outcome(ctx, "mprotect", err, SyscallOutcome::err(Errno::Enomem));
            }
        },
        Err(e) => return SyscallOutcome::err(e),
    };
    if let Ok(p) = ctx.kernel.active_proc_mut() {
        p.mm.commit_mprotect(plan);
        p.mm.absorb_and_reconcile(resv);
    }
    // If the host cannot grant the access, the pages are left with less than the mapping
    // allows: a later touch faults, which is the safe way round.
    SyscallOutcome::from_result(
        mirror(ctx, plan.start, plan.end)
            .map(|()| 0)
            .map_err(|_| Errno::Enomem),
    )
}

/// `SYS_madvise` (`nr = 233`) — validates advice and VMA coverage, records VMA flags
/// (`MADV_DONTFORK`, `MADV_WIPEONFORK`, access hints), and on `MADV_DONTNEED` gives the pages of
/// private anonymous mappings back to the host, releasing committed budget for `PROT_NONE` pages.
pub fn sys_madvise(ctx: &mut SyscallCtx<'_>, addr: u64, len: u64, advice: i32) -> SyscallOutcome {
    let vma_delta = match ctx.kernel.active_proc() {
        Ok(p) => p.mm.predict_madvise_vma_delta(addr, len, advice),
        Err(e) => return SyscallOutcome::err(e),
    };
    let vma_bytes = vma_delta.saturating_mul(VMA_METADATA_BYTES);
    let resv = match ctx.kernel.active_proc() {
        Ok(p) => match p.mm.reserve_delta(vma_delta, vma_bytes, vma_bytes) {
            Ok(r) => r,
            Err(err) => {
                return mm_charge_outcome(ctx, "madvise", err, SyscallOutcome::err(Errno::Enomem));
            }
        },
        Err(e) => return SyscallOutcome::err(e),
    };
    let plan = match ctx
        .kernel
        .active_proc_mut()
        .and_then(|p| p.mm.madvise(addr, len, advice))
    {
        Ok(plan) => plan,
        Err(e) => return SyscallOutcome::err(e),
    };
    for (z_start, z_len) in plan.zero_ranges {
        let z_end = z_start.saturating_add(z_len).min(ctx.mem.mem_len());
        if z_end <= z_start {
            continue;
        }
        let dropped = ctx.mem.discard_pages(z_start, z_end.saturating_sub(z_start));
        if let Err(e) = dropped.and_then(|()| mirror(ctx, z_start, z_end)) {
            if let Ok(p) = ctx.kernel.active_proc_mut() {
                p.mm.absorb_and_reconcile(resv);
            }
            return SyscallOutcome::err(e);
        }
    }
    if let Ok(p) = ctx.kernel.active_proc_mut() {
        p.mm.absorb_and_reconcile(resv);
    }
    SyscallOutcome::ok(0)
}

/// Moves the content of a mapping that `mremap` relocates, before the address space changes.
///
/// The move is the kernel's, so the guest's protection does not apply to it: the source is
/// made readable and the destination writable for the copy. [`mirror`] then gives both ranges
/// the protection the address space ends up with.
fn move_mapping_content(mem: &mut dyn GuestMem, plan: &MremapPlan) -> Result<(), Errno> {
    let dest_perm = PagePerm::from(plan.new_vma.prot);
    if dest_perm == PagePerm::NONE && !plan.old_committed {
        return mem.discard_pages(plan.new_start, plan.new_len);
    }
    let back_len = if dest_perm == PagePerm::NONE {
        plan.copy_len
    } else {
        plan.new_len
    };
    mem.discard_pages(plan.new_start, plan.new_len)?;
    if back_len > 0 {
        mem.protect_pages(plan.new_start, back_len, PagePerm::RW)?;
    }
    if plan.copy_len > 0 {
        if dest_perm == PagePerm::NONE {
            mem.protect_pages(plan.old_start, plan.old_len, PagePerm::RO)?;
        }
        mem.copy_within(plan.old_start, plan.new_start, plan.copy_len)?;
    }
    Ok(())
}

/// `SYS_mremap` (`nr = 216`) — supports in-place shrink/grow, `MREMAP_MAYMOVE`, `MREMAP_FIXED`,
/// and `MREMAP_DONTUNMAP` over [`crate::mm::AddressSpace`] with commit and VMA accounting.
pub fn sys_mremap(
    ctx: &mut SyscallCtx<'_>,
    old_addr: u64,
    old_size: u64,
    new_size: u64,
    flags: i32,
    new_addr: u64,
) -> SyscallOutcome {
    if ctx.block_state() == SyscallBlockState::MemoryGrowFailed {
        return SyscallOutcome::err(Errno::Enomem);
    }
    let req = MremapRequest {
        old_addr,
        old_size,
        new_size,
        flags,
        new_addr,
    };
    let (pid, plan, charge) = match ctx.kernel.active_proc() {
        Ok(p) => match p.mm.plan_mremap(req) {
            Ok(plan) => {
                let charge = p.mm.predict_mremap_charge(&plan);
                (p.pid, plan, charge)
            }
            Err(e) => return SyscallOutcome::err(e),
        },
        Err(e) => return SyscallOutcome::err(e),
    };

    if let VmaBacking::SharedObject { object, offset, .. } = &plan.new_vma.backing {
        let obj = object.clone();
        let obj_offset = *offset;
        return super::mm_shared::sys_mremap_shared_object(ctx, pid, plan, charge, obj, obj_offset);
    }

    let (old_start, old_end) = (plan.old_start, plan.old_start.saturating_add(plan.old_len));
    let (new_start, new_end) = (plan.new_start, plan.new_start.saturating_add(plan.new_len));
    let (vma_delta, byte_delta, request_total) = charge;
    let resv = match ctx.kernel.active_proc() {
        Ok(p) => match p.mm.reserve_delta(vma_delta, byte_delta, request_total) {
            Ok(r) => r,
            Err(err) => {
                return mm_charge_outcome(ctx, "mremap", err, SyscallOutcome::err(Errno::Enomem));
            }
        },
        Err(e) => return SyscallOutcome::err(e),
    };
    if let Err(out) = ensure_flat_capacity(ctx, new_end) {
        return out;
    }

    let moves = new_start != old_start;
    if moves {
        if let Err(e) = move_mapping_content(ctx.mem, &plan) {
            // Nothing has changed in the address space: put both ranges back as it has them.
            let _ = mirror(ctx, new_start, new_end);
            let _ = mirror(ctx, old_start, old_end);
            return SyscallOutcome::err(e);
        }
    }

    let replace_target = plan.replace_target;
    // `MREMAP_DONTUNMAP` keeps the old range mapped but empty.
    let empties_old = moves && !plan.remove_old;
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
    if empties_old {
        let _ = ctx
            .mem
            .discard_pages(old_start, old_end.saturating_sub(old_start));
    }
    // The old range covers an in-place shrink (its tail is discarded); the new range covers an
    // in-place growth (its tail gets pages) and the target of a move.
    let old_res = mirror(ctx, old_start, old_end);
    if let Err(e) = old_res.and(mirror(ctx, new_start, new_end)) {
        return SyscallOutcome::err(e);
    }
    SyscallOutcome::ok(i64::try_from(ret_addr).unwrap_or(0))
}

/// `SYS_msync` (`nr = 227`).
pub fn sys_msync(ctx: &mut SyscallCtx<'_>, addr: u64, len: u64, flags: i32) -> SyscallOutcome {
    if let Some(step) = poll_pending_fs_op(ctx) {
        match step {
            AsyncFsStep::Blocked => return SyscallOutcome::Block,
            AsyncFsStep::Ready(Ok(_)) => {}
            AsyncFsStep::Ready(Err(e)) => {
                ctx.set_block_state(SyscallBlockState::Fresh);
                ctx.kernel.clear_fs_async_tid(ctx.tid);
                return SyscallOutcome::err(e);
            }
        }
    }
    let is_initial = !matches!(ctx.block_state(), SyscallBlockState::PartialTransfer { .. });
    let pid = match ctx.kernel.active_proc() {
        Ok(p) => {
            if is_initial {
                if let Err(e) = p.mm.validate_msync(addr, len, flags) {
                    ctx.set_block_state(SyscallBlockState::Fresh);
                    ctx.kernel.clear_fs_async_tid(ctx.tid);
                    return SyscallOutcome::err(e);
                }
            }
            p.pid
        }
        Err(e) => {
            ctx.set_block_state(SyscallBlockState::Fresh);
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return SyscallOutcome::err(e);
        }
    };
    if len == 0 {
        ctx.set_block_state(SyscallBlockState::Fresh);
        ctx.kernel.clear_fs_async_tid(ctx.tid);
        return SyscallOutcome::ok(0);
    }
    let mut cursor = match ctx.block_state() {
        SyscallBlockState::PartialTransfer { transferred } => {
            u64::try_from(transferred).unwrap_or(u64::MAX)
        }
        _ => 0,
    };
    loop {
        match next_msync_bind_chunk(ctx.kernel, ctx.mem, pid, addr, len, cursor) {
            Ok(Some((chunk, next_cursor))) => {
                cursor = next_cursor;
                ctx.set_block_state(SyscallBlockState::PartialTransfer {
                    transferred: usize::try_from(cursor).unwrap_or(usize::MAX),
                });
                ctx.kernel.fs_async.set_msync_pid(ctx.tid, pid);
                match run_host_fs_op(ctx, move || {
                    chunk.execute()?;
                    Ok(HostFsResult::Unit)
                }) {
                    AsyncFsStep::Blocked => return SyscallOutcome::Block,
                    AsyncFsStep::Ready(Ok(_)) => {}
                    AsyncFsStep::Ready(Err(e)) => {
                        ctx.set_block_state(SyscallBlockState::Fresh);
                        ctx.kernel.clear_fs_async_tid(ctx.tid);
                        return SyscallOutcome::err(e);
                    }
                }
            }
            Ok(None) => {
                ctx.set_block_state(SyscallBlockState::Fresh);
                ctx.kernel.clear_fs_async_tid(ctx.tid);
                return SyscallOutcome::ok(0);
            }
            Err(e) => {
                ctx.set_block_state(SyscallBlockState::Fresh);
                ctx.kernel.clear_fs_async_tid(ctx.tid);
                return SyscallOutcome::err(e);
            }
        }
    }
}
