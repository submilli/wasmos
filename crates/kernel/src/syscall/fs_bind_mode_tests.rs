//! Modes on a host bind mount through the syscalls, against the in-memory host: creation
//! applies the caller's umask, `fchmod` and `fchmodat` set the host mode and `fstat` sees it,
//! setuid never reaches the host, `AT_SYMLINK_NOFOLLOW` refuses a symlink, a read-only bind is
//! `EROFS`, and a watch sees `IN_ATTRIB`.

#![allow(clippy::panic)]

use std::path::PathBuf;
use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AT_FDCWD, AT_SYMLINK_NOFOLLOW, O_CREAT, O_DIRECTORY, O_EXCL, O_RDONLY, O_WRONLY, S_IFDIR, S_IFREG,
};
use wasmos_abi::wire::KStat;
use wasmos_abi::wire::inotify::IN_ATTRIB;

use super::fs::{sys_fchmod, sys_fchmodat, sys_fstat, sys_mkdirat, sys_newfstatat, sys_openat};
use super::inotify_tests::{close, events, init, num, watch};
use super::process::sys_umask;
use super::{SyscallHarness, SyscallOutcome};
use crate::mem::GuestMemExt;
use crate::vfs::bind::mem_host_fs::MemHostFs;
use crate::vfs::{BaseImage, HostEntryKind, Vfs};

/// A harness whose `/mnt` is the in-memory host's `/h`, read-write, and `/ro` its `/h/ro`.
fn harness() -> (SyscallHarness, Arc<MemHostFs>) {
    let host = Arc::new(MemHostFs::new("/h"));
    host.put("/h/ro", HostEntryKind::Dir, 0o755, "");
    host.put("/h/ro/f", HostEntryKind::File, 0o644, "");
    host.put("/h/f", HostEntryKind::File, 0o644, "");
    host.put("/h/link", HostEntryKind::Symlink, 0o755, "f");
    let mut h = SyscallHarness::new();
    let mut vfs = Vfs::with_host_fs(&BaseImage::new(), Arc::clone(&h.kernel.budget), host.clone());
    vfs.add_bind_mount("/mnt", PathBuf::from("/h"), false);
    vfs.add_bind_mount("/ro", PathBuf::from("/h/ro"), true);
    h.kernel.vfs = vfs;
    (h, host)
}

fn open_mode(h: &mut SyscallHarness, path: &str, flags: i32, mode: i32) -> i32 {
    let p = h.alloc_cstr(path);
    num(h.call(|c| sys_openat(c, AT_FDCWD, p, flags, mode)))
}

fn mkdir_mode(h: &mut SyscallHarness, path: &str, mode: i32) -> SyscallOutcome {
    let p = h.alloc_cstr(path);
    h.call(|c| sys_mkdirat(c, AT_FDCWD, p, mode))
}

fn chmod_at(h: &mut SyscallHarness, path: &str, mode: i32, flags: i32) -> SyscallOutcome {
    let p = h.alloc_cstr(path);
    h.call(|c| sys_fchmodat(c, AT_FDCWD, p, mode, flags))
}

fn fstat_mode(h: &mut SyscallHarness, fd: i32) -> Option<u32> {
    let buf = h.alloc(128);
    (h.call(|c| sys_fstat(c, fd, buf)) == SyscallOutcome::ok(0))
        .then(|| h.mem.read_struct::<KStat>(buf).ok().map(|st| st.mode))
        .flatten()
}

fn stat_mode(h: &mut SyscallHarness, path: &str) -> Option<u32> {
    let (p, buf) = (h.alloc_cstr(path), h.alloc(128));
    (h.call(|c| sys_newfstatat(c, AT_FDCWD, p, buf, 0)) == SyscallOutcome::ok(0))
        .then(|| h.mem.read_struct::<KStat>(buf).ok().map(|st| st.mode))
        .flatten()
}

#[test]
fn creation_applies_the_callers_umask_exactly() {
    let (mut h, host) = harness();
    assert_eq!(h.call(|c| sys_umask(c, 0o027)), SyscallOutcome::ok(0o022));
    assert_eq!(mkdir_mode(&mut h, "/mnt/d", 0o777), SyscallOutcome::ok(0));
    assert_eq!(host.mode_of("/h/d"), Some(0o750));
    let fd = open_mode(&mut h, "/mnt/d/f", O_CREAT | O_EXCL | O_WRONLY, 0o666);
    assert_eq!(host.mode_of("/h/d/f"), Some(0o640));
    assert_eq!(fstat_mode(&mut h, fd), Some(S_IFREG | 0o640));
    close(&mut h, fd);
    // mkdtemp asks for 0700 and must get it, whatever the umask leaves.
    assert_eq!(h.call(|c| sys_umask(c, 0)), SyscallOutcome::ok(0o027));
    assert_eq!(mkdir_mode(&mut h, "/mnt/tmp", 0o700), SyscallOutcome::ok(0));
    assert_eq!(stat_mode(&mut h, "/mnt/tmp"), Some(S_IFDIR | 0o700));
    let fd = open_mode(&mut h, "/mnt/g", O_CREAT | O_WRONLY, 0o4777);
    assert_eq!(host.mode_of("/h/g"), Some(0o777));
    close(&mut h, fd);
    // O_CREAT on what is there changes nothing.
    let fd = open_mode(&mut h, "/mnt/f", O_CREAT | O_WRONLY, 0o600);
    assert_eq!(host.mode_of("/h/f"), Some(0o644));
    close(&mut h, fd);
}

#[test]
fn fchmod_and_fchmodat_set_the_host_mode_and_fstat_sees_it() {
    let (mut h, host) = harness();
    assert_eq!(chmod_at(&mut h, "/mnt/f", 0o640, 0), SyscallOutcome::ok(0));
    assert_eq!(host.mode_of("/h/f"), Some(0o640));
    assert_eq!(mkdir_mode(&mut h, "/mnt/d", 0o755), SyscallOutcome::ok(0));
    let dfd = open_mode(&mut h, "/mnt/d", O_RDONLY | O_DIRECTORY, 0);
    assert_eq!(h.call(|c| sys_fchmod(c, dfd, 0o711)), SyscallOutcome::ok(0));
    assert_eq!(host.mode_of("/h/d"), Some(0o711));
    assert_eq!(fstat_mode(&mut h, dfd), Some(S_IFDIR | 0o711));
    close(&mut h, dfd);
    let fd = open_mode(&mut h, "/mnt/f", O_RDONLY, 0);
    assert_eq!(h.call(|c| sys_fchmod(c, fd, 0o4755)), SyscallOutcome::ok(0));
    assert_eq!(host.mode_of("/h/f"), Some(0o755));
    assert_eq!(fstat_mode(&mut h, fd), Some(S_IFREG | 0o755));
    close(&mut h, fd);
}

#[test]
fn fchmodat_nofollow_refuses_a_symlink_as_linux_does() {
    let (mut h, host) = harness();
    assert_eq!(chmod_at(&mut h, "/mnt/link", 0o600, AT_SYMLINK_NOFOLLOW), SyscallOutcome::err(Errno::Eopnotsupp));
    assert_eq!(host.mode_of("/h/f"), Some(0o644));
    assert_eq!(chmod_at(&mut h, "/mnt/f", 0o600, AT_SYMLINK_NOFOLLOW), SyscallOutcome::ok(0));
    assert_eq!(host.mode_of("/h/f"), Some(0o600));
    assert_eq!(chmod_at(&mut h, "/mnt/link", 0o640, 0), SyscallOutcome::ok(0));
    assert_eq!(host.mode_of("/h/f"), Some(0o640));
    assert_eq!(chmod_at(&mut h, "/mnt/f", 0o600, 0x1000), SyscallOutcome::err(Errno::Einval));
}

#[test]
fn read_only_binds_are_erofs_for_chmod_and_creation() {
    let (mut h, host) = harness();
    assert_eq!(chmod_at(&mut h, "/ro/f", 0o600, 0), SyscallOutcome::err(Errno::Erofs));
    let fd = open_mode(&mut h, "/ro/f", O_RDONLY, 0);
    assert_eq!(h.call(|c| sys_fchmod(c, fd, 0o600)), SyscallOutcome::err(Errno::Erofs));
    close(&mut h, fd);
    assert_eq!(mkdir_mode(&mut h, "/ro/d", 0o755), SyscallOutcome::err(Errno::Erofs));
    assert_eq!(host.mode_of("/h/ro/f"), Some(0o644));
}

#[test]
fn chmod_on_a_bind_path_is_reported_as_in_attrib() {
    let (mut h, _host) = harness();
    let ifd = init(&mut h);
    let wd = watch(&mut h, ifd, "/mnt", IN_ATTRIB);
    let attrib = (wd, IN_ATTRIB, 0, "f".to_string());
    assert_eq!(chmod_at(&mut h, "/mnt/f", 0o600, 0), SyscallOutcome::ok(0));
    assert_eq!(events(&mut h, ifd), vec![attrib.clone()]);
    let fd = open_mode(&mut h, "/mnt/f", O_RDONLY, 0);
    assert_eq!(h.call(|c| sys_fchmod(c, fd, 0o640)), SyscallOutcome::ok(0));
    close(&mut h, fd);
    assert_eq!(events(&mut h, ifd), vec![attrib]);
}
