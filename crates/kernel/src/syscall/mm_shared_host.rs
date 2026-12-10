//! `SYS_mmap` with `MAP_SHARED` of an open file: which path serves it, and the path for a
//! bind-mounted file, which maps the host file itself (`docs/arch.md` I10, §11.5;
//! `docs/arch-plan.md` M6-09).
//!
//! What is mapped is the host file the descriptor holds: another handle of it, taken off the
//! kernel lock ([`HostFile::mapping`](crate::vfs::HostFile::mapping)), so a mapping made after
//! the file was renamed or unlinked maps that file still. What the kernel then records is a shared object as for a mapped
//! tmpfs file, one per host file, so everything after `mmap` is the code that already exists.
//! When the file cannot be mapped that way (a host without the means, a backend that is not
//! the host's filesystem, something that is not a regular file) this returns `None` and the
//! caller maps a copy that is written back, as before.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{O_ACCMODE, O_PATH, O_RDWR, O_WRONLY, PROT_WRITE};

use super::super::fs_async::{
    AsyncFsStep, lookup_or_pinned_ofd, poll_pending_fs_op, run_host_fs_op_pinned,
};
use super::super::seam::{SyscallControl, SyscallCtx, SyscallOutcome};
use super::mm_ops::{ensure_flat_capacity, mm_charge_outcome};
use super::mm_shared::sys_mmap_shared_tmpfs;
use crate::budget::VMA_METADATA_BYTES;
use crate::fd::{OpenFileKind, VfsFileTarget};
use crate::mm::{MmapBackingReq, MmapRequest, page_align_up};
use crate::vfs::HostFsResult;
use crate::vfs::host_fs::{HostAccess, HostFileMapping};

/// Serves a shared mapping of the file behind `fd`, or returns `None` for the caller to map
/// a copy of it.
pub(super) fn sys_mmap_shared_file(
    ctx: &mut SyscallCtx<'_>,
    addr: u64,
    len: u64,
    prot: i32,
    flags: i32,
    fd: i32,
    offset: u64,
) -> Option<SyscallOutcome> {
    let (ofd_id, kind, status_flags) = lookup_or_pinned_ofd(ctx.kernel, ctx.tid, fd).ok()?;
    let OpenFileKind::VfsFile { target, .. } = kind else {
        return None;
    };
    match target {
        VfsFileTarget::Inode { ino, .. } => Some(sys_mmap_shared_tmpfs(
            ctx,
            addr,
            len,
            prot,
            flags,
            ino,
            offset,
            status_flags,
        )),
        VfsFileTarget::Path(path) if ctx.kernel.vfs.is_bind_path(&path) => {
            let req = MmapRequest { addr, len, prot, flags, backing: MmapBackingReq::Anonymous };
            mmap_host_file(ctx, &req, offset, ofd_id, path, status_flags)
        }
        VfsFileTarget::Path(_) => None,
    }
}

/// The host file to map, from an earlier entry of this call or opened now. `Err` carries what
/// the call returns instead: `Some(Block)` while the host is asked, `None` for a copy.
fn host_file(
    ctx: &mut SyscallCtx<'_>,
    ofd_id: u64,
    path: String,
    writable: bool,
) -> Result<HostFileMapping, Option<SyscallOutcome>> {
    let opened = match ctx.kernel.fs_async.take_stashed(ctx.tid) {
        Some(found) => found,
        None => {
            let step = match poll_pending_fs_op(ctx) {
                Some(step) => step,
                None => {
                    let binds = ctx.kernel.vfs.bind_snapshot().ok_or(None)?;
                    let held = ctx.kernel.ofd_host_file(ofd_id);
                    run_host_fs_op_pinned(ctx, Some(ofd_id), move || {
                        // The file the descriptor holds, not what its path names by now.
                        let file = match held {
                            Some(file) => file,
                            None => {
                                let writable = writable && !binds.is_read_only(&path);
                                let access = HostAccess { read: true, write: writable };
                                binds.open_path(&path, access)?
                            }
                        };
                        file.mapping(writable).map(HostFsResult::Mapping)
                    })
                }
            };
            match step {
                AsyncFsStep::Blocked => return Err(Some(SyscallOutcome::Block)),
                AsyncFsStep::Ready(Ok(found)) => found,
                // The copy path meets the same failure and answers as it always has.
                AsyncFsStep::Ready(Err(_)) => return Err(None),
            }
        }
    };
    match opened {
        HostFsResult::Mapping(mapping) => mapping.ok_or(None),
        // What the copy path left for itself (the file's bytes) when it had to give way.
        other => {
            ctx.kernel.fs_async.stash_result(ctx.tid, other);
            Err(None)
        }
    }
}

fn mmap_host_file(
    ctx: &mut SyscallCtx<'_>,
    req: &MmapRequest,
    offset: u64,
    ofd_id: u64,
    path: String,
    status_flags: i32,
) -> Option<SyscallOutcome> {
    let acc = status_flags & O_ACCMODE;
    if (status_flags & O_PATH) != 0
        || acc == O_WRONLY
        || ((req.prot & PROT_WRITE) != 0 && acc != O_RDWR)
        || page_align_up(req.len).and_then(|l| offset.checked_add(l)).is_none_or(|end| end > i64::MAX.unsigned_abs())
    {
        return None; // refused by the copy path, with the error it has always given
    }
    let mapping = match host_file(ctx, ofd_id, path, acc == O_RDWR) {
        Ok(mapping) => mapping,
        Err(out) => return out,
    };
    let fail = |ctx: &mut SyscallCtx<'_>, e: Errno| {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
        Some(SyscallOutcome::err(e))
    };

    let pre_mem_len = ctx.mem.mem_len();
    let planned = ctx.kernel.active_proc().and_then(|p| Ok((p.pid, p.mm.plan_mmap(req, Some(pre_mem_len))?)));
    let (pid, plan) = match planned {
        Ok(planned) => planned,
        Err(e) => return fail(ctx, e),
    };
    let needed_end = plan.end();
    if let Err(out) = ensure_flat_capacity(ctx, needed_end) {
        if matches!(out, SyscallOutcome::Control(SyscallControl::GrowMemory { .. })) {
            ctx.kernel.pin_fs_ofd(ctx.tid, ofd_id);
            ctx.kernel.fs_async.stash_result(ctx.tid, HostFsResult::Mapping(Some(mapping)));
        } else {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
        }
        return Some(out);
    }

    // The mapping is charged its VMA and nothing else: its pages are the host's, of a file
    // the host owns (`docs/arch.md` §6.3).
    let reserved = ctx.kernel.active_proc().map(|p| {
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
        p.mm.reserve_delta(vma_delta, vma_bytes.saturating_sub(replaced), vma_bytes)
    });
    let vma_resv = match reserved {
        Ok(Ok(resv)) => resv,
        Ok(Err(err)) => {
            ctx.kernel.clear_fs_async_tid(ctx.tid);
            return Some(mm_charge_outcome(ctx, "mmap", err, SyscallOutcome::err(Errno::Enomem)));
        }
        Err(e) => return fail(ctx, e),
    };

    let (object, writable) = match ctx.kernel.shm.host_file_object(mapping) {
        // Writable is what this descriptor allows and the host file was opened for.
        Ok((object, host_writable)) => (object, host_writable && acc == O_RDWR),
        Err(Errno::Enosys) => return None,
        Err(e) => return fail(ctx, e),
    };
    if (req.prot & PROT_WRITE) != 0 && !writable {
        return fail(ctx, Errno::Eacces);
    }
    if let Err(e) =
        ctx.mem.map_shared_pages(plan.start, plan.aligned_len, &object, offset, plan.prot.into())
    {
        drop((object, vma_resv));
        let _ = ctx.mem.discard_pages(plan.start, plan.aligned_len);
        if let Ok(p) = ctx.kernel.active_proc_mut() {
            let _ = p.mm.munmap(plan.start, plan.aligned_len);
            p.mm.reconcile_release();
        }
        return fail(ctx, e);
    }
    let backing = MmapBackingReq::SharedObject { object, offset, writable };
    let base = match ctx.kernel.active_proc_mut() {
        Ok(p) => {
            let base = p.mm.commit_mmap_with_commit(&plan, backing, true);
            p.mm.absorb_and_reconcile(vma_resv);
            base
        }
        Err(e) => return fail(ctx, e),
    };
    if plan.replace_existing {
        ctx.kernel.fs_async.trim_munmap_flushes_for_pid(pid, plan.start, needed_end, plan.start, needed_end);
    }
    ctx.kernel.clear_fs_async_tid(ctx.tid);
    Some(SyscallOutcome::ok(i64::try_from(base).unwrap_or(0)))
}

#[cfg(test)]
#[path = "mm_shared_host_tests.rs"]
mod tests;
