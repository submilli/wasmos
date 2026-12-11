//! Unit tests for `syscall::fs` path, directory, metadata, hardlink, and timestamp handlers.

#![allow(clippy::panic)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AT_EMPTY_PATH, AT_FDCWD, AT_SYMLINK_FOLLOW, AT_SYMLINK_NOFOLLOW, O_CLOEXEC, O_CREAT,
    O_DIRECTORY, O_EXCL, O_NOFOLLOW, O_RDONLY, O_RDWR, O_WRONLY, S_IFIFO, S_IFLNK, S_IFMT,
    S_IFREG, UTIME_NOW, UTIME_OMIT,
};
use wasmos_abi::wire::{KStat, StatFs, TMPFS_MAGIC, Timespec};

use super::*;
use crate::mem::{GuestMem, GuestMemExt};
use crate::syscall::SyscallHarness;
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
    assert_eq!(h.call(|c| sys_fchmodat(c, AT_FDCWD, note_p, 0o755, 0)), SyscallOutcome::ok(0));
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
    assert_eq!(h.call(|c| sys_utimensat(c, AT_FDCWD, link_p, 0, AT_SYMLINK_NOFOLLOW)), SyscallOutcome::ok(0));
}

#[test]
fn real_mtime_and_utimensat_update_nanosecond_timestamps() {
    let mut h = SyscallHarness::new();
    let file_p = h.alloc_cstr("/stamp.txt");
    let stat_buf = h.alloc(128);
    let times_buf = h.alloc(32);
    let mtime_slot = times_buf.saturating_add(16);

    h.fake_clock.advance(std::time::Duration::new(10, 250_000_000));
    assert_eq!(h.call(|c| sys_openat(c, AT_FDCWD, file_p, O_CREAT | O_RDWR, 0o644)), SyscallOutcome::ok(3));
    assert_eq!(h.call(|c| sys_fstat(c, 3, stat_buf)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_struct::<KStat>(stat_buf).map(|s| (s.mtime_sec, s.mtime_nsec)), Ok((1_700_000_010, 250_000_000)));

    h.fake_clock.advance(std::time::Duration::new(5, 500_000_000));
    assert_eq!(h.call(|c| sys_ftruncate(c, 3, 4)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_fstat(c, 3, stat_buf)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_struct::<KStat>(stat_buf).map(|s| (s.mtime_sec, s.mtime_nsec)), Ok((1_700_000_015, 750_000_000)));

    assert_eq!(h.mem.write_struct(times_buf, &Timespec { secs: 1_750_000_000, nsecs: 0 }), Ok(()));
    assert_eq!(h.mem.write_struct(mtime_slot, &Timespec { secs: 1_760_000_123, nsecs: 456_789_000 }), Ok(()));
    assert_eq!(h.call(|c| sys_utimensat(c, AT_FDCWD, file_p, times_buf, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_fstat(c, 3, stat_buf)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_struct::<KStat>(stat_buf).map(|s| (s.mtime_sec, s.mtime_nsec)), Ok((1_760_000_123, 456_789_000)));

    assert_eq!(h.mem.write_struct(mtime_slot, &Timespec { secs: 0, nsecs: UTIME_OMIT }), Ok(()));
    assert_eq!(h.call(|c| sys_utimensat(c, 3, 0, times_buf, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_fstat(c, 3, stat_buf)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_struct::<KStat>(stat_buf).map(|s| (s.mtime_sec, s.mtime_nsec)), Ok((1_760_000_123, 456_789_000)));

    h.fake_clock.advance(std::time::Duration::new(2, 0));
    assert_eq!(h.call(|c| sys_utimensat(c, AT_FDCWD, file_p, 0, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_fstat(c, 3, stat_buf)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_struct::<KStat>(stat_buf).map(|s| (s.mtime_sec, s.mtime_nsec)), Ok((1_700_000_017, 750_000_000)));

    assert_eq!(h.mem.write_struct(mtime_slot, &Timespec { secs: 0, nsecs: 1_000_000_000 }), Ok(()));
    assert_eq!(h.call(|c| sys_utimensat(c, AT_FDCWD, file_p, times_buf, 0)), SyscallOutcome::err(Errno::Einval));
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

    assert_eq!(h.call(|c| sys_linkat(c, AT_FDCWD, src, AT_FDCWD, link_fd, 0x2000)), SyscallOutcome::err(Errno::Einval));

    assert_eq!(h.call(|c| sys_symlinkat(c, src, AT_FDCWD, sym)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_linkat(c, AT_FDCWD, sym, AT_FDCWD, link_sym, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_newfstatat(c, AT_FDCWD, link_sym, stat_buf, AT_SYMLINK_NOFOLLOW)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_struct::<KStat>(stat_buf).map(|s| s.mode & S_IFLNK), Ok(S_IFLNK));

    assert_eq!(
        h.call(|c| sys_linkat(c, AT_FDCWD, sym, AT_FDCWD, link_follow, AT_SYMLINK_FOLLOW)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(h.call(|c| sys_newfstatat(c, AT_FDCWD, link_follow, stat_buf, AT_SYMLINK_NOFOLLOW)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_struct::<KStat>(stat_buf).map(|s| (s.ino, s.nlink)), st_hard.map(|s| (s.ino, 3)));

    assert_eq!(h.call(|c| sys_linkat(c, 3, empty, AT_FDCWD, link_fd, AT_EMPTY_PATH)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_newfstatat(c, AT_FDCWD, src, stat_buf, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_struct::<KStat>(stat_buf).map(|s| s.nlink), Ok(4));
}

#[test]
fn utimensat_tracks_independent_atime_and_rejects_non_dir_traversal() {
    let mut h = SyscallHarness::new();
    let file_p = h.alloc_cstr("/utime_test.txt");
    let file_child_p = h.alloc_cstr("/utime_test.txt/child");
    let dev_null_child_p = h.alloc_cstr("/dev/null/invalid");
    let stat_buf = h.alloc(128);
    let times_buf = h.alloc(32);
    let mtime_slot = times_buf.saturating_add(16);

    assert_eq!(h.call(|c| sys_openat(c, AT_FDCWD, file_p, O_CREAT | O_RDWR, 0o644)), SyscallOutcome::ok(3));

    assert_eq!(h.mem.write_struct(times_buf, &Timespec { secs: 0, nsecs: UTIME_OMIT }), Ok(()));
    assert_eq!(h.mem.write_struct(mtime_slot, &Timespec { secs: 0, nsecs: UTIME_OMIT }), Ok(()));
    assert_eq!(h.call(|c| sys_utimensat(c, AT_FDCWD, dev_null_child_p, times_buf, 0)), SyscallOutcome::err(Errno::Enotdir));
    assert_eq!(h.call(|c| sys_utimensat(c, AT_FDCWD, file_child_p, times_buf, 0)), SyscallOutcome::err(Errno::Enotdir));

    h.fake_clock.advance(std::time::Duration::new(42, 123_000));
    assert_eq!(h.mem.write_struct(times_buf, &Timespec { secs: 0, nsecs: UTIME_NOW }), Ok(()));
    assert_eq!(h.mem.write_struct(mtime_slot, &Timespec { secs: 0, nsecs: 0 }), Ok(()));
    assert_eq!(h.call(|c| sys_utimensat(c, AT_FDCWD, file_p, times_buf, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_fstat(c, 3, stat_buf)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_i64(stat_buf.saturating_add(72)), Ok(1_700_000_042));
    assert_eq!(h.mem.read_i64(stat_buf.saturating_add(80)), Ok(123_000));
    assert_eq!(h.mem.read_i64(stat_buf.saturating_add(88)), Ok(0));
    assert_eq!(h.mem.read_i64(stat_buf.saturating_add(96)), Ok(0));

    h.fake_clock.advance(std::time::Duration::new(8, 456_000));
    assert_eq!(h.mem.write_struct(times_buf, &Timespec { secs: 0, nsecs: 0 }), Ok(()));
    assert_eq!(h.mem.write_struct(mtime_slot, &Timespec { secs: 0, nsecs: UTIME_NOW }), Ok(()));
    assert_eq!(h.call(|c| sys_utimensat(c, AT_FDCWD, file_p, times_buf, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_fstat(c, 3, stat_buf)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_i64(stat_buf.saturating_add(72)), Ok(0));
    assert_eq!(h.mem.read_i64(stat_buf.saturating_add(88)), Ok(1_700_000_050));
    assert_eq!(h.mem.read_i64(stat_buf.saturating_add(96)), Ok(579_000));
}

#[test]
fn fallocate_grows_a_file_and_refuses_what_it_cannot_do() {
    let mut h = SyscallHarness::new();
    let file_p = h.alloc_cstr("/grow");
    assert_eq!(h.call(|c| sys_openat(c, AT_FDCWD, file_p, O_CREAT | O_RDWR, 0o600)), SyscallOutcome::ok(3));
    let stat_buf = h.alloc(128);
    let size = |h: &mut SyscallHarness| {
        assert_eq!(h.call(|c| sys_fstat(c, 3, stat_buf)), SyscallOutcome::ok(0));
        h.mem.read_struct::<KStat>(stat_buf).map(|s| s.size)
    };

    assert_eq!(h.call(|c| sys_fallocate(c, 3, 0, 0, 5000)), SyscallOutcome::ok(0));
    assert_eq!(size(&mut h), Ok(5000));
    // `FALLOC_FL_KEEP_SIZE` reserves without growing, and a range inside the file changes
    // nothing.
    assert_eq!(h.call(|c| sys_fallocate(c, 3, 1, 0, 9000)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_fallocate(c, 3, 0, 100, 100)), SyscallOutcome::ok(0));
    assert_eq!(size(&mut h), Ok(5000));

    // Punching holes and the other modes are not supported; bad ranges are invalid.
    assert_eq!(h.call(|c| sys_fallocate(c, 3, 3, 0, 10)), SyscallOutcome::err(Errno::Eopnotsupp));
    assert_eq!(h.call(|c| sys_fallocate(c, 3, 0, 0, 0)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_fallocate(c, 3, 0, -1, 10)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_fallocate(c, 3, 0, i64::MAX, 10)), SyscallOutcome::err(Errno::Efbig));

    let ro_fd = h.call(|c| sys_openat(c, AT_FDCWD, file_p, O_RDONLY, 0));
    assert_eq!(ro_fd, SyscallOutcome::ok(4));
    assert_eq!(h.call(|c| sys_fallocate(c, 4, 0, 0, 10)), SyscallOutcome::err(Errno::Ebadf));
    let pair = h.alloc(8);
    assert_eq!(h.call(|c| crate::syscall::io::sys_pipe2(c, pair, 0)), SyscallOutcome::ok(0));
    let wfd = h.mem.read_i32(pair.saturating_add(4)).unwrap_or(-1);
    assert_eq!(h.call(|c| sys_fallocate(c, wfd, 0, 0, 10)), SyscallOutcome::err(Errno::Espipe));
}

#[test]
fn sync_file_range_and_fadvise64_validate_fd_and_arguments() {
    let mut h = SyscallHarness::new();
    let file_p = h.alloc_cstr("/advisory");
    assert_eq!(h.call(|c| sys_openat(c, AT_FDCWD, file_p, O_CREAT | O_RDWR, 0o600)), SyscallOutcome::ok(3));

    assert_eq!(h.call(|c| sys_sync_file_range(c, 3, 0, 4096, 2)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_sync_file_range(c, 3, -1, 4096, 2)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_sync_file_range(c, 3, 0, -1, 2)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_sync_file_range(c, 3, 0, 4096, 0x10)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_sync_file_range(c, 99, 0, 4096, 2)), SyscallOutcome::err(Errno::Ebadf));

    assert_eq!(h.call(|c| sys_fadvise64(c, 3, 0, 4096, 4)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_fadvise64(c, 3, 0, -1, 0)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_fadvise64(c, 3, 0, 0, 99)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_fadvise64(c, 99, 0, 0, 0)), SyscallOutcome::err(Errno::Ebadf));

    let pair = h.alloc(8);
    assert_eq!(h.call(|c| crate::syscall::io::sys_pipe2(c, pair, 0)), SyscallOutcome::ok(0));
    let wfd = h.mem.read_i32(pair.saturating_add(4)).unwrap_or(-1);
    assert_eq!(h.call(|c| sys_sync_file_range(c, wfd, 0, 0, 2)), SyscallOutcome::err(Errno::Espipe));
    assert_eq!(h.call(|c| sys_fadvise64(c, wfd, 0, 0, 0)), SyscallOutcome::err(Errno::Espipe));
}
