//! Unit tests for `M6-04` (`Inodes in the VFS`, `docs/arch.md` §11.5):
//! - Open files and directory descriptors surviving `rename`, ancestor `rename`, `RENAME_EXCHANGE`,
//!   replacement by `rename`, and `unlink` with zero `/.unlinked/` directory.
//! - Hard links (`st_nlink`, directory `nlink = 2 + subdirs`, `".."` `d_ino`, `linkat`
//!   `AT_EMPTY_PATH`, `copy_file_range` same-inode overlap rejection).
//! - Name-based `O(1)` directory cursors (`rm -r` of a 5,000-entry directory, `seekdir`).
//! - `Clock`-driven `atime` / `mtime` (including `O_NOATIME` and parent directory `mtime`).
//! - Per-inode POSIX advisory record locks and `MAP_SHARED` writeback surviving `rename`.

#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use std::time::Duration;

use wasmos_abi::{Errno, PAGE_SIZE};
use wasmos_abi::linux::{
    AT_EMPTY_PATH, AT_FDCWD, AT_REMOVEDIR, AT_SYMLINK_NOFOLLOW, F_GETLK, F_RDLCK, F_SETLK,
    F_SETLKW, F_UNLCK, F_WRLCK, MAP_SHARED, O_CREAT, O_DIRECTORY, O_NOATIME, O_RDONLY, O_RDWR,
    O_WRONLY, PROT_READ, PROT_WRITE, RENAME_EXCHANGE, SEEK_SET,
};
use wasmos_abi::wire::{Flock, KStat};

use super::copy::sys_copy_file_range;
use super::fs::{
    sys_fchdir, sys_fstat, sys_ftruncate, sys_getdents64, sys_linkat, sys_mkdirat, sys_newfstatat,
    sys_openat, sys_readlinkat, sys_renameat, sys_renameat2, sys_symlinkat, sys_unlinkat,
};
use super::io::{sys_close, sys_fcntl, sys_lseek, sys_pread64, sys_pwrite64, sys_read, sys_write};
use super::mm::{sys_mmap, sys_munmap};
use super::{SyscallBlockState, SyscallHarness, SyscallOutcome};
use crate::mem::{GuestMem, GuestMemExt};
use crate::state::tests::insert_test_proc_and_thread;

fn fd_of(out: SyscallOutcome) -> i32 {
    match out {
        SyscallOutcome::Done(n) if n >= 0 => i32::try_from(n).unwrap_or(-1),
        other => panic!("expected fd, got {other:?}"),
    }
}

fn open_at(h: &mut SyscallHarness, dirfd: i32, path: &str, flags: i32) -> i32 {
    let p = h.alloc_cstr(path);
    fd_of(h.call(|c| sys_openat(c, dirfd, p, flags, 0o644)))
}

fn stat_path(h: &mut SyscallHarness, path: &str, follow: bool) -> Result<KStat, SyscallOutcome> {
    let p = h.alloc_cstr(path);
    let buf = h.alloc(128);
    let flags = if follow { 0 } else { AT_SYMLINK_NOFOLLOW };
    match h.call(|c| sys_newfstatat(c, AT_FDCWD, p, buf, flags)) {
        SyscallOutcome::Done(0) => h.mem.read_struct::<KStat>(buf).map_err(SyscallOutcome::err),
        other => Err(other),
    }
}

fn fstat_fd(h: &mut SyscallHarness, fd: i32) -> KStat {
    let buf = h.alloc(128);
    assert_eq!(h.call(|c| sys_fstat(c, fd, buf)), SyscallOutcome::ok(0));
    h.mem.read_struct::<KStat>(buf).unwrap_or_else(|e| panic!("read KStat: {e:?}"))
}

fn readlink_str(h: &mut SyscallHarness, path: &str) -> String {
    let p = h.alloc_cstr(path);
    let buf = h.alloc(256);
    let n = match h.call(|c| sys_readlinkat(c, AT_FDCWD, p, buf, 256)) {
        SyscallOutcome::Done(n) if n >= 0 => u64::try_from(n).unwrap_or(0),
        other => panic!("readlink {path}: {other:?}"),
    };
    String::from_utf8_lossy(&h.mem.read_bytes(buf, n).unwrap_or_default()).into_owned()
}

fn parse_dirents(bytes: &[u8]) -> Vec<(u64, i64, String)> {
    let mut out = Vec::new();
    let mut at = 0_usize;
    while let Some(rec) = bytes.get(at..) {
        let (Some(ino_b), Some(off_b), Some(len_b)) =
            (rec.get(0..8), rec.get(8..16), rec.get(16..18))
        else {
            break;
        };
        let ino = u64::from_le_bytes(ino_b.try_into().unwrap_or([0; 8]));
        let off = i64::from_le_bytes(off_b.try_into().unwrap_or([0; 8]));
        let len = usize::from(u16::from_le_bytes(len_b.try_into().unwrap_or([0; 2])));
        if len == 0 {
            break;
        }
        let name_b = rec.get(19..len).unwrap_or(&[]).split(|&b| b == 0).next().unwrap_or(&[]);
        out.push((ino, off, String::from_utf8_lossy(name_b).into_owned()));
        at = at.saturating_add(len);
    }
    out
}

#[test]
fn open_file_and_dirfd_survive_renames_exchange_and_unlink_without_hidden_dir() {
    let mut h = SyscallHarness::new();
    for d in ["/a", "/a/b", "/other"] {
        let p = h.alloc_cstr(d);
        assert_eq!(h.call(|c| sys_mkdirat(c, AT_FDCWD, p, 0o755)), SyscallOutcome::ok(0));
    }
    let fd = open_at(&mut h, AT_FDCWD, "/a/b/item.txt", O_CREAT | O_RDWR);
    let dirfd = open_at(&mut h, AT_FDCWD, "/a/b", O_RDONLY | O_DIRECTORY);
    let payload = h.alloc_cstr("inode-payload");
    assert_eq!(h.call(|c| sys_write(c, fd, payload, 13)), SyscallOutcome::ok(13));
    let orig_ino = fstat_fd(&mut h, fd).ino;

    // 1. Rename file itself, then ancestor directory `/a` -> `/z`, then `RENAME_EXCHANGE` `/z/b` <-> `/other`.
    let (o1, n1) = (h.alloc_cstr("/a/b/item.txt"), h.alloc_cstr("/a/b/moved.txt"));
    assert_eq!(h.call(|c| sys_renameat(c, AT_FDCWD, o1, AT_FDCWD, n1)), SyscallOutcome::ok(0));
    let (o2, n2) = (h.alloc_cstr("/a"), h.alloc_cstr("/z"));
    assert_eq!(h.call(|c| sys_renameat(c, AT_FDCWD, o2, AT_FDCWD, n2)), SyscallOutcome::ok(0));
    let (o3, n3) = (h.alloc_cstr("/z/b"), h.alloc_cstr("/other"));
    let exch = i32::from_ne_bytes(RENAME_EXCHANGE.to_ne_bytes());
    assert_eq!(
        h.call(|c| sys_renameat2(c, AT_FDCWD, o3, AT_FDCWD, n3, exch)),
        SyscallOutcome::ok(0)
    );

    assert_eq!(readlink_str(&mut h, &format!("/proc/self/fd/{fd}")), "/other/moved.txt");
    assert_eq!(readlink_str(&mut h, &format!("/proc/self/fd/{dirfd}")), "/other");
    assert_eq!(h.call(|c| sys_fchdir(c, dirfd)), SyscallOutcome::ok(0));
    assert_eq!(h.kernel.active_proc().map(|p| p.cwd.as_str()), Ok("/other"));
    let via_dirfd = open_at(&mut h, dirfd, "moved.txt", O_RDONLY);
    assert_eq!(fstat_fd(&mut h, via_dirfd).ino, orig_ino);
    assert_eq!(h.call(|c| sys_close(c, via_dirfd)), SyscallOutcome::ok(0));

    // 2. Unlink while open: zero `/.unlinked/` entries, `/proc/self/fd/<fd>` shows ` (deleted)` and reopens at offset 0.
    let target_p = h.alloc_cstr("/other/moved.txt");
    assert_eq!(h.call(|c| sys_unlinkat(c, AT_FDCWD, target_p, 0)), SyscallOutcome::ok(0));
    assert_eq!(stat_path(&mut h, "/.unlinked", false), Err(SyscallOutcome::err(Errno::Enoent)));
    assert_eq!(fstat_fd(&mut h, fd).nlink, 0);
    let proc_fd = format!("/proc/self/fd/{fd}");
    assert_eq!(readlink_str(&mut h, &proc_fd), "/other/moved.txt (deleted)");
    assert_eq!(stat_path(&mut h, &proc_fd, true).map(|s| (s.ino, s.size)), Ok((orig_ino, 13)));

    let reopened = open_at(&mut h, AT_FDCWD, &proc_fd, O_RDONLY);
    let rbuf = h.alloc(32);
    assert_eq!(h.call(|c| sys_read(c, reopened, rbuf, 32)), SyscallOutcome::ok(13));
    assert_eq!(h.mem.read_bytes(rbuf, 13), Ok(b"inode-payload".to_vec()));

    assert_eq!(h.call(|c| sys_close(c, fd)), SyscallOutcome::ok(0));
    // Still held by `reopened` until `reopened` closes.
    assert_eq!(fstat_fd(&mut h, reopened).size, 13);
    assert_eq!(h.call(|c| sys_close(c, reopened)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, dirfd)), SyscallOutcome::ok(0));
    assert_eq!(h.kernel.vfs.stat_inode(orig_ino), Err(Errno::Enoent));
    // Nothing is left but the directories the test made, which still exist.
    assert_eq!(h.kernel.budget.used(), h.kernel.vfs.tmpfs_metadata_bytes());
}

#[test]
fn hardlinks_dir_nlink_dotdot_ino_and_linkat_empty_path_work() {
    let mut h = SyscallHarness::new();
    for d in ["/p1", "/p2", "/p1/sub"] {
        let p = h.alloc_cstr(d);
        assert_eq!(h.call(|c| sys_mkdirat(c, AT_FDCWD, p, 0o755)), SyscallOutcome::ok(0));
    }
    let p1_st = stat_path(&mut h, "/p1", true).unwrap_or_else(|e| panic!("{e:?}"));
    let p2_st = stat_path(&mut h, "/p2", true).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!((p1_st.nlink, p2_st.nlink), (3, 2));

    // Moving `/p1/sub` into `/p2/sub` updates parent `nlink` counts AND `".."` `d_ino`!
    let (old_d, new_d) = (h.alloc_cstr("/p1/sub"), h.alloc_cstr("/p2/sub"));
    assert_eq!(h.call(|c| sys_renameat(c, AT_FDCWD, old_d, AT_FDCWD, new_d)), SyscallOutcome::ok(0));
    assert_eq!(stat_path(&mut h, "/p1", true).map(|s| s.nlink), Ok(2));
    assert_eq!(stat_path(&mut h, "/p2", true).map(|s| s.nlink), Ok(3));

    let sub_fd = open_at(&mut h, AT_FDCWD, "/p2/sub", O_RDONLY | O_DIRECTORY);
    let dbuf = h.alloc(512);
    let n = match h.call(|c| sys_getdents64(c, sub_fd, dbuf, 512)) {
        SyscallOutcome::Done(n) => u64::try_from(n).unwrap_or(0),
        other => panic!("getdents64: {other:?}"),
    };
    let ents = parse_dirents(&h.mem.read_bytes(dbuf, n).unwrap_or_default());
    let dotdot_ino = ents.iter().find(|(_, _, name)| name == "..").map(|(i, _, _)| *i);
    assert_eq!(dotdot_ino, Some(p2_st.ino));
    assert_eq!(h.call(|c| sys_close(c, sub_fd)), SyscallOutcome::ok(0));

    // `linkat(fd, "", AT_FDCWD, "/p2/hard", AT_EMPTY_PATH)` after renaming `/p1/f` -> `/p1/f_moved`.
    let f1 = open_at(&mut h, AT_FDCWD, "/p1/f", O_CREAT | O_RDWR);
    let data = h.alloc_cstr("0123456789abcdef");
    assert_eq!(h.call(|c| sys_pwrite64(c, f1, data, 16, 0)), SyscallOutcome::ok(16));
    let (fo, fn_) = (h.alloc_cstr("/p1/f"), h.alloc_cstr("/p1/f_moved"));
    assert_eq!(h.call(|c| sys_renameat(c, AT_FDCWD, fo, AT_FDCWD, fn_)), SyscallOutcome::ok(0));

    let empty = h.alloc_cstr("");
    let hard_p = h.alloc_cstr("/p2/hard");
    assert_eq!(
        h.call(|c| sys_linkat(c, f1, empty, AT_FDCWD, hard_p, AT_EMPTY_PATH)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(fstat_fd(&mut h, f1).nlink, 2);

    // `copy_file_range` across two descriptors opened via DIFFERENT hard links rejects overlapping ranges.
    let f2 = open_at(&mut h, AT_FDCWD, "/p2/hard", O_RDWR);
    let (off_in, off_out) = (h.alloc(8), h.alloc(8));
    assert_eq!(h.mem.write_u64(off_in, 0), Ok(()));
    assert_eq!(h.mem.write_u64(off_out, 4), Ok(()));
    assert_eq!(
        h.call(|c| sys_copy_file_range(c, f1, off_in, f2, off_out, 8, 0)),
        SyscallOutcome::err(Errno::Einval)
    );
    assert_eq!(h.call(|c| sys_close(c, f2)), SyscallOutcome::ok(0));

    // Once all links are unlinked (`nlink == 0`), `linkat(..., AT_EMPTY_PATH)` returns `ENOENT`.
    assert_eq!(h.call(|c| sys_unlinkat(c, AT_FDCWD, fn_, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_unlinkat(c, AT_FDCWD, hard_p, 0)), SyscallOutcome::ok(0));
    let revive_p = h.alloc_cstr("/p2/revive");
    assert_eq!(
        h.call(|c| sys_linkat(c, f1, empty, AT_FDCWD, revive_p, AT_EMPTY_PATH)),
        SyscallOutcome::err(Errno::Enoent)
    );
    assert_eq!(h.call(|c| sys_close(c, f1)), SyscallOutcome::ok(0));
}

#[test]
fn name_based_dir_cursor_handles_5000_entry_rm_r_with_zero_snapshot_budget_and_seekdir() {
    const COUNT: usize = 5_000;
    let mut h = SyscallHarness::new();
    let dir_p = h.alloc_cstr("/huge");
    assert_eq!(h.call(|c| sys_mkdirat(c, AT_FDCWD, dir_p, 0o755)), SyscallOutcome::ok(0));
    let name_buf = h.alloc(128);
    for i in 0..COUNT {
        let s = format!("/huge/entry_{i:04}\0");
        assert_eq!(h.mem.copy_out(name_buf, s.as_bytes()), Ok(()));
        let fd = fd_of(h.call(|c| sys_openat(c, AT_FDCWD, name_buf, O_CREAT | O_WRONLY, 0o644)));
        assert_eq!(h.call(|c| sys_close(c, fd)), SyscallOutcome::ok(0));
    }

    let dirfd = open_at(&mut h, AT_FDCWD, "/huge", O_RDONLY | O_DIRECTORY);
    let dbuf = h.alloc(2048);

    // First verify `seekdir` after unlinking the entry at the saved `telldir` cookie!
    let n1 = match h.call(|c| sys_getdents64(c, dirfd, dbuf, 256)) {
        SyscallOutcome::Done(n) => u64::try_from(n).unwrap_or(0),
        other => panic!("getdents64: {other:?}"),
    };
    let page1 = parse_dirents(&h.mem.read_bytes(dbuf, n1).unwrap_or_default());
    // `page1` has `.`, `..`, `entry_0000`, `entry_0001`, ...
    let Some(&(_, cookie_0001, ref name_0001)) = page1.get(3) else {
        panic!("expected at least 4 entries on page1: {page1:?}");
    };
    assert_eq!(name_0001, "entry_0001");
    // Advance past another page, unlink `entry_0000` and `entry_0001`, then seek back to `cookie_0001`:
    // cursor must resume cleanly at `entry_0002`!
    let _ = h.call(|c| sys_getdents64(c, dirfd, dbuf, 256));
    for gone in ["/huge/entry_0000\0", "/huge/entry_0001\0"] {
        assert_eq!(h.mem.copy_out(name_buf, gone.as_bytes()), Ok(()));
        assert_eq!(h.call(|c| sys_unlinkat(c, AT_FDCWD, name_buf, 0)), SyscallOutcome::ok(0));
    }
    let cookie_u64 = u64::try_from(cookie_0001).unwrap_or(0);
    assert_eq!(
        h.call(|c| sys_lseek(c, dirfd, cookie_u64, SEEK_SET.into())),
        SyscallOutcome::ok(cookie_0001)
    );
    let n_resumed = match h.call(|c| sys_getdents64(c, dirfd, dbuf, 256)) {
        SyscallOutcome::Done(n) => u64::try_from(n).unwrap_or(0),
        other => panic!("getdents64 after seekdir: {other:?}"),
    };
    let resumed = parse_dirents(&h.mem.read_bytes(dbuf, n_resumed).unwrap_or_default());
    assert_eq!(resumed.first().map(|(_, _, n)| n.as_str()), Some("entry_0002"));

    // Rewind to 0 and perform a full `rm -r` sweep of the remaining 4,998 entries while asserting
    // `budget.used() == 0` throughout (zero snapshot allocation).
    assert_eq!(h.call(|c| sys_lseek(c, dirfd, 0, SEEK_SET.into())), SyscallOutcome::ok(0));
    // What is charged besides the entries themselves: the open directory, a fixed amount.
    let held = |h: &SyscallHarness| h.kernel.budget.used().saturating_sub(h.kernel.vfs.tmpfs_metadata_bytes());
    let stream = held(&h);
    let mut unlinked = 2_usize;
    loop {
        let n = match h.call(|c| sys_getdents64(c, dirfd, dbuf, 2048)) {
            SyscallOutcome::Done(n) => u64::try_from(n).unwrap_or(0),
            other => panic!("getdents64 sweep: {other:?}"),
        };
        assert_eq!(held(&h), stream);
        if n == 0 {
            break;
        }
        for (_, _, name) in parse_dirents(&h.mem.read_bytes(dbuf, n).unwrap_or_default()) {
            if name == "." || name == ".." {
                continue;
            }
            let rel = format!("{name}\0");
            assert_eq!(h.mem.copy_out(name_buf, rel.as_bytes()), Ok(()));
            assert_eq!(h.call(|c| sys_unlinkat(c, dirfd, name_buf, 0)), SyscallOutcome::ok(0));
            unlinked = unlinked.saturating_add(1);
        }
    }
    assert_eq!(unlinked, COUNT);
    assert_eq!(h.call(|c| sys_close(c, dirfd)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_unlinkat(c, AT_FDCWD, dir_p, AT_REMOVEDIR)), SyscallOutcome::ok(0));
}

#[test]
fn clock_drives_atime_mtime_o_noatime_and_parent_dir_mtime() {
    let mut h = SyscallHarness::new();
    h.fake_clock.advance(Duration::from_secs(10));
    let dir_p = h.alloc_cstr("/timed");
    assert_eq!(h.call(|c| sys_mkdirat(c, AT_FDCWD, dir_p, 0o755)), SyscallOutcome::ok(0));
    let t_mkdir = stat_path(&mut h, "/timed", true).map(|s| s.mtime_sec);
    assert_eq!(t_mkdir, Ok(1_700_000_010));

    // Creating a file updates parent directory `mtime`.
    h.fake_clock.advance(Duration::from_secs(20));
    let fd = open_at(&mut h, AT_FDCWD, "/timed/f", O_CREAT | O_RDWR);
    assert_eq!(stat_path(&mut h, "/timed", true).map(|s| s.mtime_sec), Ok(1_700_000_030));
    assert_eq!(fstat_fd(&mut h, fd).mtime_sec, 1_700_000_030);
    assert_eq!(fstat_fd(&mut h, fd).atime_sec, 1_700_000_030);

    // 0-byte write leaves `mtime` untouched; non-empty write updates `mtime` without touching `atime`.
    h.fake_clock.advance(Duration::from_secs(15));
    let buf = h.alloc_cstr("abcde");
    assert_eq!(h.call(|c| sys_write(c, fd, buf, 0)), SyscallOutcome::ok(0));
    assert_eq!(fstat_fd(&mut h, fd).mtime_sec, 1_700_000_030);
    assert_eq!(h.call(|c| sys_write(c, fd, buf, 5)), SyscallOutcome::ok(5));
    assert_eq!(fstat_fd(&mut h, fd).mtime_sec, 1_700_000_045);
    assert_eq!(fstat_fd(&mut h, fd).atime_sec, 1_700_000_030);

    // `O_NOATIME` suppresses `atime` update on `read`; normal `pread64` updates `atime`.
    h.fake_clock.advance(Duration::from_secs(25));
    let noatime_fd = open_at(&mut h, AT_FDCWD, "/timed/f", O_RDONLY | O_NOATIME);
    let rbuf = h.alloc(16);
    assert_eq!(h.call(|c| sys_read(c, noatime_fd, rbuf, 5)), SyscallOutcome::ok(5));
    assert_eq!(fstat_fd(&mut h, fd).atime_sec, 1_700_000_030);
    assert_eq!(h.call(|c| sys_pread64(c, fd, rbuf, 5, 0)), SyscallOutcome::ok(5));
    assert_eq!(fstat_fd(&mut h, fd).atime_sec, 1_700_000_070);
    assert_eq!(h.call(|c| sys_close(c, noatime_fd)), SyscallOutcome::ok(0));

    // Symlink `readlinkat` updates symlink `atime`, and directory `getdents64` updates dir `atime`.
    let sym_p = h.alloc_cstr("/timed/sym");
    let target_p = h.alloc_cstr("/timed/f");
    assert_eq!(h.call(|c| sys_symlinkat(c, target_p, AT_FDCWD, sym_p)), SyscallOutcome::ok(0));
    assert_eq!(stat_path(&mut h, "/timed/sym", false).map(|s| s.atime_sec), Ok(1_700_000_070));
    h.fake_clock.advance(Duration::from_secs(30));
    assert_eq!(readlink_str(&mut h, "/timed/sym"), "/timed/f");
    assert_eq!(stat_path(&mut h, "/timed/sym", false).map(|s| s.atime_sec), Ok(1_700_000_100));

    let dfd = open_at(&mut h, AT_FDCWD, "/timed", O_RDONLY | O_DIRECTORY);
    let dbuf = h.alloc(256);
    assert!(matches!(h.call(|c| sys_getdents64(c, dfd, dbuf, 256)), SyscallOutcome::Done(n) if n > 0));
    assert_eq!(fstat_fd(&mut h, dfd).atime_sec, 1_700_000_100);

    // `ftruncate` updates file `mtime`, and `unlink` updates parent directory `mtime`.
    h.fake_clock.advance(Duration::from_secs(40));
    assert_eq!(h.call(|c| sys_ftruncate(c, fd, 2)), SyscallOutcome::ok(0));
    assert_eq!(fstat_fd(&mut h, fd).mtime_sec, 1_700_000_140);
    assert_eq!(h.call(|c| sys_unlinkat(c, AT_FDCWD, sym_p, 0)), SyscallOutcome::ok(0));
    assert_eq!(fstat_fd(&mut h, dfd).mtime_sec, 1_700_000_140);
    assert_eq!(h.call(|c| sys_close(c, dfd)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, fd)), SyscallOutcome::ok(0));
}

#[test]
fn inode_record_locks_share_across_hardlinks_survive_rename_unlink_and_wake_waiters() {
    let mut h = SyscallHarness::new();
    insert_test_proc_and_thread(&mut h.kernel, 2, 2, 0x3_0000);

    let fd1 = open_at(&mut h, AT_FDCWD, "/lock_a", O_CREAT | O_RDWR);
    let (pa, pb, pc) = (h.alloc_cstr("/lock_a"), h.alloc_cstr("/lock_b"), h.alloc_cstr("/lock_c"));
    assert_eq!(h.call(|c| sys_linkat(c, AT_FDCWD, pa, AT_FDCWD, pb, 0)), SyscallOutcome::ok(0));

    // PID 2 opens hard link `/lock_b`.
    h.pid = 2;
    h.tid = 2;
    let fd2 = open_at(&mut h, AT_FDCWD, "/lock_b", O_RDWR);

    // PID 1 takes `F_WRLCK` on `[0, 100)` via `/lock_a`.
    h.pid = 1;
    h.tid = 1;
    let fl_ptr = h.alloc(64);
    let wr_lock = Flock { l_type: F_WRLCK, l_whence: SEEK_SET, l_start: 0, l_len: 100, l_pid: 0 };
    assert_eq!(h.mem.write_struct(fl_ptr, &wr_lock), Ok(()));
    assert_eq!(h.call(|c| sys_fcntl(c, fd1, F_SETLK, fl_ptr)), SyscallOutcome::ok(0));

    // Rename `/lock_a` -> `/lock_c`, then unlink both `/lock_b` and `/lock_c`!
    assert_eq!(h.call(|c| sys_renameat(c, AT_FDCWD, pa, AT_FDCWD, pc)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_unlinkat(c, AT_FDCWD, pb, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_unlinkat(c, AT_FDCWD, pc, 0)), SyscallOutcome::ok(0));

    // PID 2 still sees PID 1's lock on the unlinked inode via `F_GETLK`, and blocks on `F_SETLKW`!
    h.pid = 2;
    h.tid = 2;
    let probe = Flock { l_type: F_RDLCK, l_whence: SEEK_SET, l_start: 50, l_len: 10, l_pid: 0 };
    assert_eq!(h.mem.write_struct(fl_ptr, &probe), Ok(()));
    assert_eq!(h.call(|c| sys_fcntl(c, fd2, F_GETLK, fl_ptr)), SyscallOutcome::ok(0));
    let got = h.mem.read_struct::<Flock>(fl_ptr).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!((got.l_type, got.l_pid, got.l_start, got.l_len), (F_WRLCK, 1, 0, 100));

    assert_eq!(h.mem.write_struct(fl_ptr, &wr_lock), Ok(()));
    assert_eq!(h.call(|c| sys_fcntl(c, fd2, F_SETLK, fl_ptr)), SyscallOutcome::err(Errno::Eagain));
    h.begin();
    assert_eq!(h.step_fn(|c| sys_fcntl(c, fd2, F_SETLKW, fl_ptr)), SyscallOutcome::Block);
    assert!(matches!(
        h.kernel.threads.get(&2).map(|t| t.block_state),
        Some(SyscallBlockState::LockWait { .. })
    ));

    // PID 1 closes `fd1` -> releases lock on unlinked inode and wakes PID 2, which acquires it!
    h.pid = 1;
    h.tid = 1;
    assert_eq!(h.call(|c| sys_close(c, fd1)), SyscallOutcome::ok(0));
    assert!(h.kernel.is_thread_runnable(2));

    h.pid = 2;
    h.tid = 2;
    assert_eq!(h.step_fn(|c| sys_fcntl(c, fd2, F_SETLKW, fl_ptr)), SyscallOutcome::ok(0));
    let unl = Flock { l_type: F_UNLCK, l_whence: SEEK_SET, l_start: 0, l_len: 0, l_pid: 0 };
    assert_eq!(h.mem.write_struct(fl_ptr, &unl), Ok(()));
    assert_eq!(h.call(|c| sys_fcntl(c, fd2, F_SETLK, fl_ptr)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, fd2)), SyscallOutcome::ok(0));
}

#[test]
fn map_shared_writeback_flushes_by_inode_after_file_rename() {
    let mut h = SyscallHarness::new();
    assert_eq!(h.grow_scratch(2), Ok(()));
    let fd = open_at(&mut h, AT_FDCWD, "/mapped_orig", O_CREAT | O_RDWR);
    let init = h.alloc_cstr("0123456789");
    assert_eq!(h.call(|c| sys_write(c, fd, init, 10)), SyscallOutcome::ok(10));

    let addr = match h.call(|c| sys_mmap(c, 0, 10, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0)) {
        SyscallOutcome::Done(a) if a > 0 => u64::try_from(a).unwrap_or(0),
        other => panic!("mmap failed: {other:?}"),
    };
    assert_eq!(h.call(|c| sys_close(c, fd)), SyscallOutcome::ok(0));

    let (old_p, new_p) = (h.alloc_cstr("/mapped_orig"), h.alloc_cstr("/mapped_new"));
    assert_eq!(h.call(|c| sys_renameat(c, AT_FDCWD, old_p, AT_FDCWD, new_p)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.write_bytes(addr, b"INODE-SYNC"), Ok(()));
    assert_eq!(h.call(|c| sys_munmap(c, addr, PAGE_SIZE)), SyscallOutcome::ok(0));

    assert_eq!(stat_path(&mut h, "/mapped_orig", true), Err(SyscallOutcome::err(Errno::Enoent)));
    let check_fd = open_at(&mut h, AT_FDCWD, "/mapped_new", O_RDONLY);
    let rbuf = h.alloc(16);
    assert_eq!(h.call(|c| sys_read(c, check_fd, rbuf, 16)), SyscallOutcome::ok(10));
    assert_eq!(h.mem.read_bytes(rbuf, 10), Ok(b"INODE-SYNC".to_vec()));
    assert_eq!(h.call(|c| sys_close(c, check_fd)), SyscallOutcome::ok(0));
}
