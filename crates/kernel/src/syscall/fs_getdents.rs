//! `getdents64`: name-based `O(1)` directory cursor over overlay inodes (`docs/arch.md` §11.5;
//! M6-04), plus snapshot/paged directory streaming for synthetic `/proc`/`/sys`/`/dev` and host
//! bind mounts.

#![forbid(unsafe_code)]

use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::linux::O_NOATIME;
use wasmos_abi::wire::{DirEntry, encode_dirent64};

use super::lookup_fd_kind;
use crate::budget::BudgetGuard;
use crate::fd::{DirSnapshot, DirStream, OpenFileKind, VfsFileTarget};
use crate::syscall::fs_async::{AsyncFsStep, acquire_ofd_pos, run_host_fs_op_pinned};
use crate::syscall::seam::{SyscallCtx, SyscallOutcome};
use crate::vfs::{DirCursorState, HostFsResult};

const MAX_GETDENTS_CHUNK: usize = 65_536;

/// Where one non-overlay `getdents64` call takes its entries from.
enum Listing {
    /// The whole directory, kept on the description for the calls after this one.
    Whole(Arc<DirSnapshot>),
    /// One page of a bind-mounted directory starting at the position, charged until encoded.
    Page { entries: Vec<DirEntry>, _charge: BudgetGuard },
}

fn encode_dirent64_page(page: &[DirEntry], base_idx: usize, max_bytes: usize) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut local_idx = 0_usize;
    while let Some(ent) = page.get(local_idx) {
        let name_bytes = ent.name.as_bytes();
        let reclen = 19_usize.saturating_add(name_bytes.len()).saturating_add(8) & !7_usize;
        let Ok(reclen_u16) = u16::try_from(reclen) else {
            break;
        };
        if out.len().saturating_add(reclen) > max_bytes {
            break;
        }
        let abs_next = base_idx.saturating_add(local_idx).saturating_add(1);
        let next_off = i64::try_from(abs_next).unwrap_or(i64::MAX);
        out.extend_from_slice(&ent.ino.to_le_bytes());
        out.extend_from_slice(&next_off.to_le_bytes());
        out.extend_from_slice(&reclen_u16.to_le_bytes());
        out.push(ent.dtype);
        out.extend_from_slice(name_bytes);
        let pad = reclen.saturating_sub(19_usize.saturating_add(name_bytes.len()));
        out.resize(out.len().saturating_add(pad), 0);
        local_idx = local_idx.saturating_add(1);
    }
    (out, base_idx.saturating_add(local_idx))
}

/// Lists a non-overlay directory afresh: whole when it fits, else the page at `start_idx` of a bind mount.
fn list(
    ctx: &mut SyscallCtx<'_>,
    ofd_id: u64,
    path: &str,
    start_idx: usize,
    max_bytes: usize,
) -> Result<Listing, SyscallOutcome> {
    if !ctx.kernel.vfs.is_bind_path(path) {
        let view = ctx.kernel.build_proc_view();
        return match ctx.kernel.vfs.readdir(path, &view) {
            Ok(entries) => Ok(Listing::Whole(Arc::new(DirSnapshot::new(entries, None)))),
            Err(e) => Err(SyscallOutcome::err(e)),
        };
    }
    let Some(binds) = ctx.kernel.vfs.bind_snapshot() else {
        return Err(SyscallOutcome::err(Errno::Enoent));
    };
    let path = path.to_string();
    // The directory the description holds is the one listed, wherever its name leads now.
    let dir = ctx.kernel.ofd_host_dir(ofd_id);
    let step = run_host_fs_op_pinned(ctx, Some(ofd_id), move || {
        let whole = match &dir {
            Some(dir) => binds.list_dir_budgeted(&path, Some(&**dir)),
            None => binds.readdir_path_budgeted(&path),
        };
        match whole {
            Ok((entries, guard)) => Ok(HostFsResult::ReadDirAll { entries, guard }),
            Err(Errno::Enomem) => match &dir {
                Some(dir) => binds.list_dir_page_budgeted(&path, Some(&**dir), start_idx, max_bytes),
                None => binds.readdir_page_budgeted(&path, start_idx, max_bytes),
            }
            .map(|(entries, guard)| HostFsResult::ReadDir { entries, _guard: guard }),
            Err(e) => Err(e),
        }
    });
    match step {
        AsyncFsStep::Blocked => Err(SyscallOutcome::Block),
        AsyncFsStep::Ready(Ok(HostFsResult::ReadDirAll { entries, guard })) => {
            Ok(Listing::Whole(Arc::new(DirSnapshot::new(entries, Some(guard)))))
        }
        AsyncFsStep::Ready(Ok(HostFsResult::ReadDir { entries, _guard: guard })) => {
            Ok(Listing::Page { entries, _charge: guard })
        }
        AsyncFsStep::Ready(Ok(_)) => Err(SyscallOutcome::err(Errno::Eio)),
        AsyncFsStep::Ready(Err(e)) => Err(SyscallOutcome::err(e)),
    }
}

pub fn sys_getdents64(ctx: &mut SyscallCtx<'_>, fd: i32, dirp: u64, count: u64) -> SyscallOutcome {
    let ofd_id = match lookup_fd_kind(ctx.kernel, ctx.tid, fd) {
        Ok((id, OpenFileKind::VfsFile { .. })) => id,
        Ok(_) => return SyscallOutcome::err(Errno::Enotdir),
        Err(e) => return SyscallOutcome::err(e),
    };
    if let Err(out) = acquire_ofd_pos(ctx, ofd_id) {
        return out;
    }
    let out = (|| -> SyscallOutcome {
        let Some((target, dir_stream, status_flags)) =
            ctx.kernel.open_files.get(&ofd_id).and_then(|o| match &o.kind {
                OpenFileKind::VfsFile { target, dir, .. } => {
                    Some((target.clone(), dir.clone(), o.status_flags))
                }
                _ => None,
            })
        else {
            return SyscallOutcome::err(Errno::Ebadf);
        };
        let max_bytes = usize::try_from(count).unwrap_or(usize::MAX).min(MAX_GETDENTS_CHUNK);

        match target {
            VfsFileTarget::Inode { ino, .. } => {
                let mut state = match dir_stream {
                    DirStream::Cursor(s) => s,
                    // The first read makes the description a directory stream, which
                    // remembers names: charged once, with the description.
                    _ => match ctx.kernel.begin_dir_stream(ofd_id) {
                        Ok(()) => DirCursorState::default(),
                        Err(e) => return SyscallOutcome::err(e),
                    },
                };
                let update_atime = (status_flags & O_NOATIME) == 0;
                let encoded =
                    match ctx.kernel.vfs.read_dir_inode(ino, &mut state, max_bytes, update_atime) {
                        Ok(b) => b,
                        Err(e) => return SyscallOutcome::err(e),
                    };
                if !encoded.is_empty() {
                    if let Err(e) = ctx.mem.copy_out(dirp, &encoded) {
                        return SyscallOutcome::err(e);
                    }
                }
                if let Some(ofd) = ctx.kernel.open_files.get_mut(&ofd_id) {
                    if let OpenFileKind::VfsFile { offset, dir, .. } = &mut ofd.kind {
                        *offset = state.pos;
                        *dir = DirStream::Cursor(state);
                    }
                }
                SyscallOutcome::ok(i64::try_from(encoded.len()).unwrap_or(0))
            }
            VfsFileTarget::Path(path) => {
                let (start_idx, held) = match dir_stream {
                    DirStream::Snapshot { index, held } => (index, held),
                    _ => (0, None),
                };
                let listing = match held.filter(|_| start_idx != 0) {
                    Some(snapshot) => Listing::Whole(snapshot),
                    None => match list(ctx, ofd_id, &path, start_idx, max_bytes) {
                        Ok(listing) => listing,
                        Err(out) => return out,
                    },
                };
                let (encoded, next_idx) = match &listing {
                    Listing::Whole(snapshot) if start_idx >= snapshot.entries.len() => {
                        return SyscallOutcome::ok(0);
                    }
                    Listing::Page { entries, .. } if entries.is_empty() => {
                        return SyscallOutcome::ok(0);
                    }
                    Listing::Whole(snapshot) => {
                        encode_dirent64(&snapshot.entries, start_idx, max_bytes)
                    }
                    Listing::Page { entries, .. } => {
                        encode_dirent64_page(entries, start_idx, max_bytes)
                    }
                };
                if encoded.is_empty() {
                    return SyscallOutcome::err(Errno::Einval);
                }
                if let Err(e) = ctx.mem.copy_out(dirp, &encoded) {
                    return SyscallOutcome::err(e);
                }
                if let Some(ofd) = ctx.kernel.open_files.get_mut(&ofd_id) {
                    if let OpenFileKind::VfsFile { offset, dir, .. } = &mut ofd.kind {
                        *offset = u64::try_from(next_idx).unwrap_or(u64::MAX);
                        let held_next = match listing {
                            Listing::Whole(snapshot) => Some(snapshot),
                            Listing::Page { .. } => None,
                        };
                        *dir = DirStream::Snapshot {
                            index: next_idx,
                            held: held_next,
                        };
                    }
                }
                SyscallOutcome::ok(i64::try_from(encoded.len()).unwrap_or(0))
            }
        }
    })();
    if out != SyscallOutcome::Block {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
    }
    out
}
