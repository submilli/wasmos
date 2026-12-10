//! Open descriptions follow their file across `rename` and `unlink`, on the overlay and on a
//! host bind mount (a `MemHostFs`), where a description holds the host file itself.

#![allow(clippy::panic)]

use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::linux::{AT_FDCWD, AT_SYMLINK_NOFOLLOW, O_CREAT, O_RDONLY, O_RDWR};
use wasmos_abi::wire::KStat;

use super::*;
use crate::mem::{GuestMem, GuestMemExt};
use crate::syscall::SyscallHarness;
use crate::syscall::io::{sys_close, sys_pread64, sys_pwrite64};
use crate::vfs::MemHostFs;

pub(super) fn fd_of(out: SyscallOutcome) -> i32 {
    match out {
        SyscallOutcome::Done(n) => i32::try_from(n).unwrap_or(-1),
        other => panic!("expected a descriptor, got {other:?}"),
    }
}

pub(super) fn open(h: &mut SyscallHarness, path: &str, flags: i32) -> i32 {
    let p = h.alloc_cstr(path);
    fd_of(h.call(|c| sys_openat(c, AT_FDCWD, p, flags, 0o644)))
}

pub(super) fn fstat(h: &mut SyscallHarness, fd: i32) -> Result<KStat, SyscallOutcome> {
    let buf = h.alloc(128);
    match h.call(|c| sys_fstat(c, fd, buf)) {
        SyscallOutcome::Done(0) => h.mem.read_struct::<KStat>(buf).map_err(SyscallOutcome::err),
        other => Err(other),
    }
}

pub(super) fn lstat(h: &mut SyscallHarness, path: &str) -> Result<KStat, SyscallOutcome> {
    let p = h.alloc_cstr(path);
    let buf = h.alloc(128);
    match h.call(|c| sys_newfstatat(c, AT_FDCWD, p, buf, AT_SYMLINK_NOFOLLOW)) {
        SyscallOutcome::Done(0) => h.mem.read_struct::<KStat>(buf).map_err(SyscallOutcome::err),
        other => Err(other),
    }
}

pub(super) fn pwrite(h: &mut SyscallHarness, fd: i32, data: &[u8], off: u64) -> SyscallOutcome {
    let buf = h.alloc(u64::try_from(data.len()).unwrap_or(0).max(1));
    assert_eq!(h.mem.copy_out(buf, data), Ok(()));
    let len = u64::try_from(data.len()).unwrap_or(0);
    h.call(|c| sys_pwrite64(c, fd, buf, len, off))
}

pub(super) fn pread(h: &mut SyscallHarness, fd: i32) -> Vec<u8> {
    let buf = h.alloc(256);
    match h.call(|c| sys_pread64(c, fd, buf, 256, 0)) {
        SyscallOutcome::Done(n) => h.mem.read_bytes(buf, u64::try_from(n).unwrap_or(0)).unwrap_or_default(),
        other => panic!("pread failed: {other:?}"),
    }
}

pub(super) fn rename(h: &mut SyscallHarness, old: &str, new: &str) -> SyscallOutcome {
    let (o, n) = (h.alloc_cstr(old), h.alloc_cstr(new));
    h.call(|c| sys_renameat(c, AT_FDCWD, o, AT_FDCWD, n))
}

pub(super) fn unlink(h: &mut SyscallHarness, path: &str) -> SyscallOutcome {
    let p = h.alloc_cstr(path);
    h.call(|c| sys_unlinkat(c, AT_FDCWD, p, 0))
}

pub(super) fn close(h: &mut SyscallHarness, fd: i32) {
    assert_eq!(h.call(|c| sys_close(c, fd)), SyscallOutcome::ok(0));
}

/// Path the description behind `fd` names in `/proc/<pid>/fd/<fd>`.
fn fd_path(h: &SyscallHarness, fd: i32) -> String {
    let ofd = h.kernel.active_proc().ok().and_then(|p| p.fds.get(&fd)).map(|e| e.ofd_id);
    match ofd.and_then(|id| h.kernel.open_files.get(&id)) {
        Some(o) if matches!(o.kind, OpenFileKind::VfsFile { .. }) => o.proc_link(&h.kernel.vfs),
        other => panic!("fd {fd} is not a VFS file: {:?}", other.map(|o| &o.kind)),
    }
}

/// A harness with a fresh host filesystem whose root is bind-mounted read-write at `/mnt`.
pub(super) fn bind_harness() -> (SyscallHarness, Arc<MemHostFs>) {
    let host = MemHostFs::new();
    let mut h = SyscallHarness::new();
    h.kernel.vfs.add_bind_dir("/mnt", host.root(), false);
    (h, host)
}

/// The names in the mounted directory, as the host sees them.
pub(super) fn host_names(host: &MemHostFs) -> Vec<String> {
    host.list("")
}

#[test]
fn overlay_open_file_follows_rename_of_itself_and_of_its_directory() {
    let mut h = SyscallHarness::new();
    let d = h.alloc_cstr("/d");
    assert_eq!(h.call(|c| sys_mkdirat(c, AT_FDCWD, d, 0o755)), SyscallOutcome::ok(0));
    let fd = open(&mut h, "/d/a", O_CREAT | O_RDWR);
    assert_eq!(pwrite(&mut h, fd, b"hello", 0), SyscallOutcome::ok(5));

    assert_eq!(rename(&mut h, "/d/a", "/d/b"), SyscallOutcome::ok(0));
    let st = fstat(&mut h, fd);
    assert_eq!(st.as_ref().map(|s| s.size), Ok(5));
    assert_eq!(st.map(|s| s.ino), lstat(&mut h, "/d/b").map(|s| s.ino));
    assert_eq!(pwrite(&mut h, fd, b" world", 5), SyscallOutcome::ok(6));
    assert_eq!(lstat(&mut h, "/d/a").map(|_| ()), Err(SyscallOutcome::err(Errno::Enoent)));

    assert_eq!(rename(&mut h, "/d", "/e"), SyscallOutcome::ok(0));
    assert_eq!(fd_path(&h, fd), "/e/b");
    assert_eq!(fstat(&mut h, fd).map(|s| s.size), Ok(11));
    let again = open(&mut h, "/e/b", O_RDONLY);
    assert_eq!(pread(&mut h, again), b"hello world".to_vec());
}

#[test]
fn overlay_rename_over_an_open_file_leaves_its_descriptor_on_the_old_file() {
    let mut h = SyscallHarness::new();
    let target = open(&mut h, "/target", O_CREAT | O_RDWR);
    assert_eq!(pwrite(&mut h, target, b"old", 0), SyscallOutcome::ok(3));
    let src = open(&mut h, "/src", O_CREAT | O_RDWR);
    assert_eq!(pwrite(&mut h, src, b"newer", 0), SyscallOutcome::ok(5));
    let old_ino = fstat(&mut h, target).map(|s| s.ino);

    assert_eq!(rename(&mut h, "/src", "/target"), SyscallOutcome::ok(0));
    assert_eq!(pread(&mut h, target), b"old".to_vec());
    assert_eq!(
        fstat(&mut h, target).map(|s| (s.ino, s.nlink)),
        old_ino.clone().map(|i| (i, 0))
    );
    assert_eq!(pread(&mut h, src), b"newer".to_vec());
    let fresh = open(&mut h, "/target", O_RDONLY);
    assert_eq!(pread(&mut h, fresh), b"newer".to_vec());

    assert_eq!(fd_path(&h, target), "/target (deleted)");
    let view = h.kernel.build_proc_view();
    assert_eq!(h.kernel.vfs.stat("/.unlinked", &view).map(|_| ()), Err(Errno::Enoent));
    close(&mut h, target);
    if let Ok(ino) = old_ino {
        assert_eq!(h.kernel.vfs.stat_inode(ino).map(|_| ()), Err(Errno::Enoent));
    }
}

#[test]
fn bind_open_file_follows_rename_and_writes_never_recreate_the_old_name() {
    let (mut h, host) = bind_harness();
    let fd = open(&mut h, "/mnt/a", O_CREAT | O_RDWR);
    assert_eq!(pwrite(&mut h, fd, b"hello", 0), SyscallOutcome::ok(5));

    assert_eq!(rename(&mut h, "/mnt/a", "/mnt/b"), SyscallOutcome::ok(0));
    assert_eq!(fd_path(&h, fd), "/mnt/b");
    let st = fstat(&mut h, fd);
    assert_eq!(st.as_ref().map(|s| s.size), Ok(5));
    assert_eq!(st.map(|s| (s.dev, s.ino)), lstat(&mut h, "/mnt/b").map(|s| (s.dev, s.ino)));
    assert_eq!(pwrite(&mut h, fd, b" world", 5), SyscallOutcome::ok(6));
    assert_eq!(host_names(&host), vec!["b".to_string()]);
    assert_eq!(host.read("b"), Some(b"hello world".to_vec()));

    let sub = h.alloc_cstr("/mnt/sub");
    assert_eq!(h.call(|c| sys_mkdirat(c, AT_FDCWD, sub, 0o755)), SyscallOutcome::ok(0));
    assert_eq!(rename(&mut h, "/mnt/b", "/mnt/sub/c"), SyscallOutcome::ok(0));
    assert_eq!(rename(&mut h, "/mnt/sub", "/mnt/sub2"), SyscallOutcome::ok(0));
    assert_eq!(fd_path(&h, fd), "/mnt/sub2/c");
    assert_eq!(pread(&mut h, fd), b"hello world".to_vec());
    // A host process moves the file: the description still holds it.
    assert_eq!(host.rename("sub2/c", "elsewhere"), Ok(()));
    assert_eq!(pwrite(&mut h, fd, b"!", 11), SyscallOutcome::ok(1));
    assert_eq!(host.read("elsewhere"), Some(b"hello world!".to_vec()));
    assert!(!host.exists("sub2/c"), "the write did not make the old name again");
}

#[test]
fn bind_rename_over_an_open_file_leaves_its_descriptor_on_the_old_file() {
    let (mut h, host) = bind_harness();
    let target = open(&mut h, "/mnt/target", O_CREAT | O_RDWR);
    assert_eq!(pwrite(&mut h, target, b"old", 0), SyscallOutcome::ok(3));
    let src = open(&mut h, "/mnt/src", O_CREAT | O_RDWR);
    assert_eq!(pwrite(&mut h, src, b"newer", 0), SyscallOutcome::ok(5));

    assert_eq!(rename(&mut h, "/mnt/src", "/mnt/target"), SyscallOutcome::ok(0));
    assert_eq!(pread(&mut h, target), b"old".to_vec());
    assert_eq!(fstat(&mut h, target).map(|s| s.nlink), Ok(0));
    assert_eq!(pread(&mut h, src), b"newer".to_vec());
    assert_eq!(fd_path(&h, src), "/mnt/target");
    assert_eq!(fd_path(&h, target), "/mnt/target (deleted)");
    assert_eq!(host.read("target"), Some(b"newer".to_vec()));
    // The old file has no name on the host, hidden or otherwise: only the description.
    assert_eq!(host_names(&host), vec!["target".to_string()]);
    assert_eq!(pwrite(&mut h, target, b"er", 3), SyscallOutcome::ok(2));
    assert_eq!(pread(&mut h, target), b"older".to_vec());
    assert_eq!(host.read("target"), Some(b"newer".to_vec()));

    close(&mut h, target);
    assert_eq!(host_names(&host), vec!["target".to_string()]);
}

#[test]
fn bind_unlink_of_an_open_file_keeps_it_usable_with_no_name_on_the_host() {
    let (mut h, host) = bind_harness();
    let fd = open(&mut h, "/mnt/f", O_CREAT | O_RDWR);
    let dup = h.call(|c| crate::syscall::io::sys_dup(c, fd, 0, false));
    let dup = fd_of(dup);
    assert_eq!(pwrite(&mut h, fd, b"data", 0), SyscallOutcome::ok(4));

    assert_eq!(unlink(&mut h, "/mnt/f"), SyscallOutcome::ok(0));
    assert_eq!(lstat(&mut h, "/mnt/f").map(|_| ()), Err(SyscallOutcome::err(Errno::Enoent)));
    assert_eq!(fstat(&mut h, fd).map(|s| (s.size, s.nlink)), Ok((4, 0)));
    assert_eq!(pwrite(&mut h, fd, b"more", 4), SyscallOutcome::ok(4));
    assert_eq!(pread(&mut h, dup), b"datamore".to_vec());
    assert!(!host.exists("f"));
    assert_eq!(host_names(&host), Vec::<String>::new());
    assert_eq!(fd_path(&h, fd), "/mnt/f (deleted)");
    // A new file of the same name is another file.
    let again = open(&mut h, "/mnt/f", O_CREAT | O_RDWR);
    assert_eq!(pwrite(&mut h, again, b"new", 0), SyscallOutcome::ok(3));
    assert_eq!(fd_path(&h, again), "/mnt/f");
    assert_eq!(pread(&mut h, dup), b"datamore".to_vec());
    assert_eq!(host.read("f"), Some(b"new".to_vec()));

    let dirfd = open(&mut h, "/mnt", O_RDONLY | wasmos_abi::linux::O_DIRECTORY);
    let dents = h.alloc(1024);
    let n = match h.call(|c| sys_getdents64(c, dirfd, dents, 1024)) {
        SyscallOutcome::Done(n) => n,
        other => panic!("getdents64: {other:?}"),
    };
    let raw = h.mem.read_bytes(dents, u64::try_from(n).unwrap_or(0)).unwrap_or_default();
    assert!(!String::from_utf8_lossy(&raw).contains("wasmos-unlinked"));

    close(&mut h, fd);
    assert_eq!(pread(&mut h, dup), b"datamore".to_vec());
    close(&mut h, dup);
    assert_eq!(host_names(&host), vec!["f".to_string()]);
}
