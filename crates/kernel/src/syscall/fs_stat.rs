//! VFS metadata, directory listing (`getdents64`), `stat*`, `statfs`, `readlinkat`, and sync syscalls.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW};
use wasmos_abi::wire::{KStat, StatFs, encode_dirent64};

use super::{lookup_fd_kind, parse_proc_self_fd};
use crate::fd::{OpenFileKind, fstat_fd};
use crate::syscall::resolve_at;
use crate::syscall::seam::{SyscallCtx, SyscallOutcome};

pub fn sys_readlinkat(
    ctx: &mut SyscallCtx<'_>,
    dirfd: i32,
    path_ptr: u64,
    buf_ptr: u64,
    bufsiz: u64,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let (norm, view) = resolve_at(ctx, dirfd, path_ptr, false)?;
        let target = ctx.kernel.vfs.readlink(&norm, &view)?;
        let max = usize::try_from(bufsiz).unwrap_or(usize::MAX);
        let bytes = target.as_bytes();
        let take = bytes.len().min(max);
        ctx.mem.copy_out(buf_ptr, bytes.get(..take).unwrap_or(&[]))?;
        Ok(i64::try_from(take).unwrap_or(0))
    })();
    res.into()
}

pub fn sys_getdents64(ctx: &mut SyscallCtx<'_>, fd: i32, dirp: u64, count: u64) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let (ofd_id, path, start_idx) = match lookup_fd_kind(ctx.kernel, fd)? {
            (id, OpenFileKind::VfsFile { path, dir_index, .. }) => (id, path.clone(), *dir_index),
            _ => return Err(Errno::Enotdir),
        };
        let view = ctx.kernel.build_proc_view();
        let entries = ctx.kernel.vfs.readdir(&path, &view)?;
        if start_idx >= entries.len() {
            return Ok(0);
        }
        let max_bytes = usize::try_from(count).unwrap_or(usize::MAX);
        let (encoded, next_idx) = encode_dirent64(&entries, start_idx, max_bytes);
        if encoded.is_empty() {
            return Err(Errno::Einval);
        }
        ctx.mem.copy_out(dirp, &encoded)?;
        if let Some(ofd) = ctx.kernel.open_files.get_mut(&ofd_id) {
            if let OpenFileKind::VfsFile { dir_index, .. } = &mut ofd.kind {
                *dir_index = next_idx;
            }
        }
        Ok(i64::try_from(encoded.len()).unwrap_or(0))
    })();
    res.into()
}

fn stat_at_target(ctx: &SyscallCtx<'_>, dirfd: i32, path_ptr: u64, flags: i32) -> Result<KStat, Errno> {
    if (flags & AT_EMPTY_PATH) != 0 && ctx.mem.read_cstr(path_ptr).is_ok_and(|s| s.is_empty()) {
        return fstat_fd(ctx.kernel, dirfd);
    }
    let follow = (flags & AT_SYMLINK_NOFOLLOW) == 0;
    let (norm, view) = resolve_at(ctx, dirfd, path_ptr, follow)?;
    if let Some(target_fd) = follow.then(|| parse_proc_self_fd(&norm, view.current_pid)).flatten() {
        return fstat_fd(ctx.kernel, target_fd);
    }
    ctx.kernel.vfs.stat(&norm, &view)
}

pub fn sys_fstat(ctx: &mut SyscallCtx<'_>, fd: i32, stat_ptr: u64) -> SyscallOutcome {
    fstat_fd(ctx.kernel, fd)
        .and_then(|kstat| ctx.write_struct(stat_ptr, &kstat))
        .map(|()| 0)
        .into()
}

pub fn sys_newfstatat(
    ctx: &mut SyscallCtx<'_>,
    dirfd: i32,
    path_ptr: u64,
    stat_ptr: u64,
    flags: i32,
) -> SyscallOutcome {
    stat_at_target(ctx, dirfd, path_ptr, flags)
        .and_then(|kstat| ctx.write_struct(stat_ptr, &kstat))
        .map(|()| 0)
        .into()
}

pub fn sys_statx(
    ctx: &mut SyscallCtx<'_>,
    dirfd: i32,
    path_ptr: u64,
    flags: i32,
    statx_ptr: u64,
) -> SyscallOutcome {
    stat_at_target(ctx, dirfd, path_ptr, flags)
        .and_then(|kstat| ctx.mem.copy_out(statx_ptr, &kstat.encode_statx()))
        .map(|()| 0)
        .into()
}

pub fn sys_statfs(ctx: &mut SyscallCtx<'_>, buf_ptr: u64) -> SyscallOutcome {
    let total_blocks = ctx.kernel.budget.limit() >> 12;
    let used_blocks = ctx.kernel.budget.used() >> 12;
    let statfs = StatFs::tmpfs(total_blocks, total_blocks.saturating_sub(used_blocks));
    ctx.write_struct(buf_ptr, &statfs).map(|()| 0).into()
}

pub fn sys_sync(_ctx: &SyscallCtx<'_>) -> SyscallOutcome {
    SyscallOutcome::ok(0)
}

pub fn sys_fsync(_ctx: &SyscallCtx<'_>, _fd: i32) -> SyscallOutcome {
    SyscallOutcome::ok(0)
}

pub fn sys_utimensat(
    _ctx: &SyscallCtx<'_>,
    _dirfd: i32,
    _path_ptr: u64,
    _times_ptr: u64,
    _flags: i32,
) -> SyscallOutcome {
    SyscallOutcome::ok(0)
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use wasmos_abi::linux::{
        AT_FDCWD, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL, O_NOFOLLOW, O_RDONLY, O_RDWR, O_WRONLY,
        S_IFIFO, S_IFMT, S_IFREG,
    };
    use wasmos_abi::wire::TMPFS_MAGIC;

    use super::*;
    use crate::mem::{GuestMem, GuestMemExt};
    use crate::syscall::SyscallHarness;
    use crate::syscall::fs::{
        sys_chdir, sys_faccessat, sys_fchdir, sys_fchmod, sys_fchmodat, sys_fchown, sys_fchownat,
        sys_flock, sys_ftruncate, sys_getcwd, sys_linkat, sys_mkdirat, sys_openat, sys_renameat,
        sys_symlinkat, sys_truncate, sys_unlinkat, sys_xattr,
    };
    use crate::syscall::process::sys_umask;

    #[test]
    fn mkdir_chdir_fchdir_getcwd_open_stat_and_getdents_roundtrip() {
        let mut h = SyscallHarness::new();
        assert_eq!(h.call(|c| sys_umask(c, 0o027)), SyscallOutcome::ok(0o022));
        let work_p = h.alloc_cstr("/work");
        let cwd_buf = h.alloc(64);
        assert_eq!(h.call(|c| sys_mkdirat(c, AT_FDCWD, work_p, 0o777)), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_chdir(c, work_p)), SyscallOutcome::ok(0));

        assert_eq!(h.call(|c| sys_getcwd(c, cwd_buf, 3)), SyscallOutcome::err(Errno::Erange));
        assert_eq!(h.call(|c| sys_getcwd(c, cwd_buf, 64)), SyscallOutcome::ok(6));
        assert_eq!(h.mem.read_cstr(cwd_buf), Ok("/work".to_string()));

        let note_p = h.alloc_cstr("note.txt");
        assert_eq!(
            h.call(|c| sys_openat(c, AT_FDCWD, note_p, O_CREAT | O_EXCL | O_RDWR, 0o640)),
            SyscallOutcome::ok(3)
        );
        assert_eq!(
            h.call(|c| sys_openat(c, AT_FDCWD, note_p, O_CREAT | O_EXCL | O_RDWR, 0o640)),
            SyscallOutcome::err(Errno::Eexist)
        );
        assert_eq!(h.call(|c| sys_fchdir(c, 3)), SyscallOutcome::err(Errno::Enotdir));
        assert_eq!(h.call(|c| sys_ftruncate(c, 3, 128)), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_fchmod(c, 3, 0o755)), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_fchmodat(c, AT_FDCWD, note_p, 0o755)), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_faccessat(c, AT_FDCWD, note_p, 1, 0)), SyscallOutcome::ok(0));

        let stat_buf = h.alloc(128);
        assert_eq!(h.call(|c| sys_fstat(c, 3, stat_buf)), SyscallOutcome::ok(0));
        assert_eq!(
            h.mem.read_struct::<KStat>(stat_buf).map(|s| (s.size, s.mode & S_IFMT)),
            Ok((128, S_IFREG))
        );

        let empty_p = h.alloc_cstr("");
        let stat2_buf = h.alloc(128);
        let statx_buf = h.alloc(256);
        assert_eq!(
            h.call(|c| sys_newfstatat(c, 3, empty_p, stat2_buf, AT_EMPTY_PATH)),
            SyscallOutcome::ok(0)
        );
        assert_eq!(h.call(|c| sys_statx(c, AT_FDCWD, note_p, 0, statx_buf)), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_u64(statx_buf.saturating_add(40)), Ok(128));

        let SyscallOutcome::Done(dir_fd_i64) =
            h.call(|c| sys_openat(c, AT_FDCWD, work_p, O_RDONLY | O_DIRECTORY, 0))
        else {
            panic!("expected dir fd");
        };
        let dir_fd = i32::try_from(dir_fd_i64).unwrap_or(-1);
        assert_eq!(h.call(|c| sys_fchdir(c, dir_fd)), SyscallOutcome::ok(0));
        let dent_buf = h.alloc(512);
        assert_eq!(h.call(|c| sys_getdents64(c, dir_fd, dent_buf, 4)), SyscallOutcome::err(Errno::Einval));
        assert!(matches!(h.call(|c| sys_getdents64(c, dir_fd, dent_buf, 512)), SyscallOutcome::Done(n) if n > 0));
        assert_eq!(h.call(|c| sys_getdents64(c, dir_fd, dent_buf, 512)), SyscallOutcome::ok(0));
    }

    #[test]
    fn symlink_rename_proc_fd_dup_unlink_open_and_statfs() {
        let mut h = SyscallHarness::new();
        let orig_p = h.alloc_cstr("/orig.txt");
        let moved_p = h.alloc_cstr("/moved.txt");
        let link_p = h.alloc_cstr("/link.txt");
        let proc_fd_p = h.alloc_cstr("/proc/self/fd/1");
        let out_buf = h.alloc(64);
        let stat_buf = h.alloc(128);
        let sfs_buf = h.alloc(120);

        assert_eq!(h.call(|c| sys_openat(c, AT_FDCWD, orig_p, O_CREAT | O_RDWR, 0o600)), SyscallOutcome::ok(3));
        assert_eq!(h.call(|c| sys_faccessat(c, AT_FDCWD, orig_p, 1, 0)), SyscallOutcome::err(Errno::Eacces));
        assert_eq!(h.call(|c| sys_renameat(c, AT_FDCWD, orig_p, AT_FDCWD, moved_p)), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_truncate(c, moved_p, 64)), SyscallOutcome::ok(0));

        assert_eq!(h.call(|c| sys_symlinkat(c, moved_p, AT_FDCWD, link_p)), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_readlinkat(c, AT_FDCWD, link_p, out_buf, 32)), SyscallOutcome::ok(10));
        assert_eq!(h.mem.read_bytes(out_buf, 10), Ok(b"/moved.txt".to_vec()));
        assert_eq!(
            h.call(|c| sys_openat(c, AT_FDCWD, link_p, O_RDONLY | O_NOFOLLOW, 0)),
            SyscallOutcome::err(Errno::Eloop)
        );

        assert_eq!(h.call(|c| sys_openat(c, AT_FDCWD, proc_fd_p, O_WRONLY | O_CLOEXEC, 0)), SyscallOutcome::ok(4));
        assert_eq!(
            h.kernel.active_proc().ok().and_then(|p| p.fds.get(&4)).map(|e| e.cloexec),
            Some(true)
        );
        assert_eq!(h.call(|c| sys_newfstatat(c, AT_FDCWD, proc_fd_p, stat_buf, 0)), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_struct::<KStat>(stat_buf).map(|s| s.mode & S_IFMT), Ok(S_IFIFO));

        assert_eq!(h.call(|c| sys_openat(c, AT_FDCWD, moved_p, O_RDONLY, 0)), SyscallOutcome::ok(5));
        assert_eq!(h.call(|c| sys_unlinkat(c, AT_FDCWD, moved_p, 0)), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_fstat(c, 5, stat_buf)), SyscallOutcome::ok(0));
        let fds = std::mem::take(&mut h.kernel.active_proc_mut().unwrap_or_else(|_| panic!("no proc")).fds);
        h.kernel.release_fd_table(fds);

        assert_eq!(h.call(|c| sys_statfs(c, sfs_buf)), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_struct::<StatFs>(sfs_buf).map(|x| x.f_type), Ok(TMPFS_MAGIC));
        assert_eq!(h.call(|c| sys_xattr(c)), SyscallOutcome::err(Errno::Eopnotsupp));
        assert_eq!(
            (h.call(|c| sys_sync(c)), h.call(|c| sys_fsync(c, 1)), h.call(|c| sys_flock(c, 1, 0))),
            (SyscallOutcome::ok(0), SyscallOutcome::ok(0), SyscallOutcome::ok(0))
        );
        assert_eq!(
            (h.call(|c| sys_fchown(c, 1, 0, 0)), h.call(|c| sys_fchownat(c, AT_FDCWD, 0, 0, 0, 0))),
            (SyscallOutcome::ok(0), SyscallOutcome::ok(0))
        );
        assert_eq!(h.call(|c| sys_utimensat(c, AT_FDCWD, 0, 0, 0)), SyscallOutcome::ok(0));
    }

    #[test]
    fn linkat_hardlinks_files_handles_symlink_follow_and_empty_path() {
        let mut h = SyscallHarness::new();
        let src = h.alloc_cstr("/src.txt");
        let hard = h.alloc_cstr("/hard.txt");
        let sym = h.alloc_cstr("/sym.txt");
        let link_sym = h.alloc_cstr("/link_sym.txt");
        let link_follow = h.alloc_cstr("/link_follow.txt");
        let link_fd = h.alloc_cstr("/link_fd.txt");
        let empty = h.alloc_cstr("");
        let stat_buf = h.alloc(128);

        assert_eq!(h.call(|c| sys_openat(c, AT_FDCWD, src, O_CREAT | O_RDWR, 0o644)), SyscallOutcome::ok(3));
        assert_eq!(h.call(|c| sys_linkat(c, AT_FDCWD, src, AT_FDCWD, hard, 0)), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_newfstatat(c, AT_FDCWD, hard, stat_buf, 0)), SyscallOutcome::ok(0));
        let st_hard = h.mem.read_struct::<KStat>(stat_buf);
        assert_eq!(st_hard.as_ref().map(|s| s.nlink), Ok(2));

        // Unknown flags must return EINVAL.
        assert_eq!(h.call(|c| sys_linkat(c, AT_FDCWD, src, AT_FDCWD, link_fd, 0x2000)), SyscallOutcome::err(Errno::Einval));

        // Without AT_SYMLINK_FOLLOW, linking a symlink links the symlink itself; with AT_SYMLINK_FOLLOW, links its target.
        assert_eq!(h.call(|c| sys_symlinkat(c, src, AT_FDCWD, sym)), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_linkat(c, AT_FDCWD, sym, AT_FDCWD, link_sym, 0)), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_newfstatat(c, AT_FDCWD, link_sym, stat_buf, AT_SYMLINK_NOFOLLOW)), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_struct::<KStat>(stat_buf).map(|s| s.mode & S_IFMT), Ok(wasmos_abi::linux::S_IFLNK));

        assert_eq!(
            h.call(|c| sys_linkat(c, AT_FDCWD, sym, AT_FDCWD, link_follow, wasmos_abi::linux::AT_SYMLINK_FOLLOW)),
            SyscallOutcome::ok(0)
        );
        assert_eq!(h.call(|c| sys_newfstatat(c, AT_FDCWD, link_follow, stat_buf, AT_SYMLINK_NOFOLLOW)), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_struct::<KStat>(stat_buf).map(|s| (s.ino, s.nlink)), st_hard.map(|s| (s.ino, 3)));

        // AT_EMPTY_PATH links directly from an open fd.
        assert_eq!(h.call(|c| sys_linkat(c, 3, empty, AT_FDCWD, link_fd, AT_EMPTY_PATH)), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_newfstatat(c, AT_FDCWD, src, stat_buf, 0)), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_struct::<KStat>(stat_buf).map(|s| s.nlink), Ok(4));
    }
}
