//! `renameat2`: flag validation, `RENAME_NOREPLACE` and `RENAME_EXCHANGE` on the overlay and on
//! a host bind mount, open descriptions following an exchange, and the filesystems that refuse.

#![allow(clippy::panic)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AT_FDCWD, O_CREAT, O_RDWR, RENAME_EXCHANGE, RENAME_NOREPLACE, RENAME_WHITEOUT,
};

use super::open_rename_tests::{bind_harness, host_names, lstat, open, pread, pwrite};
use super::*;
use crate::budget::MemoryBudget;
use crate::syscall::SyscallHarness;
use crate::vfs::{BaseImage, HostEntryKind, HostFs, HostMetadata, StdHostFs, Vfs};

fn rename2(h: &mut SyscallHarness, old: &str, new: &str, flags: u32) -> SyscallOutcome {
    let (o, n) = (h.alloc_cstr(old), h.alloc_cstr(new));
    let flags = i32::from_ne_bytes(flags.to_ne_bytes());
    h.call(|c| sys_renameat2(c, AT_FDCWD, o, AT_FDCWD, n, flags))
}

fn write_file(h: &mut SyscallHarness, path: &str, data: &[u8]) -> i32 {
    let fd = open(h, path, O_CREAT | O_RDWR);
    assert_eq!(pwrite(h, fd, data, 0), SyscallOutcome::ok(i64::try_from(data.len()).unwrap_or(0)));
    fd
}

fn read_path(h: &mut SyscallHarness, path: &str) -> Vec<u8> {
    let fd = open(h, path, O_RDWR);
    pread(h, fd)
}

fn fd_path(h: &SyscallHarness, fd: i32) -> String {
    let ofd = h.kernel.active_proc().ok().and_then(|p| p.fds.get(&fd)).map(|e| e.ofd_id);
    match ofd.and_then(|id| h.kernel.open_files.get(&id)).map(|o| &o.kind) {
        Some(kind @ OpenFileKind::VfsFile { .. }) => kind.proc_link(&h.kernel.vfs),
        other => panic!("fd {fd} is not a VFS file: {other:?}"),
    }
}

fn mkdir(h: &mut SyscallHarness, path: &str) {
    let p = h.alloc_cstr(path);
    assert_eq!(h.call(|c| sys_mkdirat(c, AT_FDCWD, p, 0o755)), SyscallOutcome::ok(0));
}

const EINVAL: SyscallOutcome = SyscallOutcome::Done(-22);

#[test]
fn bad_flags_are_einval_before_either_path_is_looked_up() {
    let mut h = SyscallHarness::new();
    assert_eq!(SyscallOutcome::err(Errno::Einval), EINVAL);
    for flags in [8, 0x8000_0000, RENAME_NOREPLACE | RENAME_EXCHANGE, RENAME_WHITEOUT | RENAME_EXCHANGE] {
        assert_eq!(rename2(&mut h, "/missing", "/also-missing", flags), EINVAL, "flags {flags:#x}");
    }
    // No filesystem here has whiteouts: EINVAL, as Linux says for one without the flag.
    write_file(&mut h, "/w", b"w");
    assert_eq!(rename2(&mut h, "/w", "/w2", RENAME_WHITEOUT), EINVAL);
    assert_eq!(rename2(&mut h, "/w", "/w2", RENAME_WHITEOUT | RENAME_NOREPLACE), EINVAL);
    assert!(lstat(&mut h, "/w").is_ok());
    // Zero flags are plain rename.
    assert_eq!(rename2(&mut h, "/w", "/w2", 0), SyscallOutcome::ok(0));
    assert!(lstat(&mut h, "/w2").is_ok());
}

#[test]
fn overlay_noreplace_fails_on_an_existing_destination_and_moves_otherwise() {
    let mut h = SyscallHarness::new();
    write_file(&mut h, "/a", b"aaa");
    write_file(&mut h, "/b", b"bbb");
    mkdir(&mut h, "/d");

    for dst in ["/b", "/d", "/a"] {
        assert_eq!(rename2(&mut h, "/a", dst, RENAME_NOREPLACE), SyscallOutcome::err(Errno::Eexist));
    }
    assert_eq!(read_path(&mut h, "/a"), b"aaa".to_vec());
    assert_eq!(read_path(&mut h, "/b"), b"bbb".to_vec());
    assert_eq!(rename2(&mut h, "/nope", "/c", RENAME_NOREPLACE), SyscallOutcome::err(Errno::Enoent));
    assert_eq!(rename2(&mut h, "/a", "/missing-dir/c", RENAME_NOREPLACE), SyscallOutcome::err(Errno::Enoent));

    assert_eq!(rename2(&mut h, "/a", "/d/c", RENAME_NOREPLACE), SyscallOutcome::ok(0));
    assert_eq!(read_path(&mut h, "/d/c"), b"aaa".to_vec());
    assert_eq!(lstat(&mut h, "/a").map(|_| ()), Err(SyscallOutcome::err(Errno::Enoent)));
}

#[test]
fn overlay_exchange_swaps_files_and_trees_and_open_descriptions_follow() {
    let mut h = SyscallHarness::new();
    let fa = write_file(&mut h, "/a", b"aaa");
    let fb = write_file(&mut h, "/b", b"bbb");
    let (ino_a, ino_b) = (lstat(&mut h, "/a").map(|s| s.ino), lstat(&mut h, "/b").map(|s| s.ino));

    assert_eq!(rename2(&mut h, "/a", "/b", RENAME_EXCHANGE), SyscallOutcome::ok(0));
    assert_eq!(read_path(&mut h, "/a"), b"bbb".to_vec());
    assert_eq!(read_path(&mut h, "/b"), b"aaa".to_vec());
    assert_eq!(lstat(&mut h, "/a").map(|s| s.ino), ino_b);
    assert_eq!(lstat(&mut h, "/b").map(|s| s.ino), ino_a);
    assert_eq!((fd_path(&h, fa), fd_path(&h, fb)), ("/b".to_string(), "/a".to_string()));
    assert_eq!(pread(&mut h, fa), b"aaa".to_vec());

    // A directory and a file trade places, the directory's tree with it.
    mkdir(&mut h, "/d");
    let inner = write_file(&mut h, "/d/inner", b"in");
    assert_eq!(rename2(&mut h, "/d", "/a", RENAME_EXCHANGE), SyscallOutcome::ok(0));
    assert_eq!(read_path(&mut h, "/a/inner"), b"in".to_vec());
    assert_eq!(read_path(&mut h, "/d"), b"bbb".to_vec());
    assert_eq!(fd_path(&h, inner), "/a/inner");
    assert_eq!(lstat(&mut h, "/d/inner").map(|_| ()), Err(SyscallOutcome::err(Errno::Enotdir)));

    // Same name: nothing to do. Either side missing: ENOENT. One under the other: EINVAL.
    assert_eq!(rename2(&mut h, "/b", "/b", RENAME_EXCHANGE), SyscallOutcome::ok(0));
    assert_eq!(rename2(&mut h, "/b", "/nope", RENAME_EXCHANGE), SyscallOutcome::err(Errno::Enoent));
    assert_eq!(rename2(&mut h, "/nope", "/b", RENAME_EXCHANGE), SyscallOutcome::err(Errno::Enoent));
    assert_eq!(rename2(&mut h, "/a", "/a/inner", RENAME_EXCHANGE), EINVAL);
    assert_eq!(rename2(&mut h, "/a/inner", "/a", RENAME_EXCHANGE), EINVAL);
    assert_eq!(read_path(&mut h, "/a/inner"), b"in".to_vec());
}

#[test]
fn proc_dev_and_devpts_names_cannot_be_renamed_with_flags() {
    let mut h = SyscallHarness::new();
    h.kernel.vfs.add_pts(1);
    write_file(&mut h, "/tmp/f", b"f");
    for (a, b) in [
        ("/proc/version", "/tmp/f"),
        ("/tmp/f", "/proc/version"),
        ("/dev/null", "/tmp/f"),
        ("/tmp/f", "/dev/pts/1"),
        ("/dev/pts/1", "/tmp/f"),
    ] {
        for flags in [RENAME_NOREPLACE, RENAME_EXCHANGE] {
            assert_eq!(rename2(&mut h, a, b, flags), SyscallOutcome::err(Errno::Eperm), "{a} {b} {flags}");
        }
    }
    assert_eq!(read_path(&mut h, "/tmp/f"), b"f".to_vec());
}

#[test]
fn bind_noreplace_and_exchange_are_done_by_the_host_in_one_step() {
    let (mut h, dir) = bind_harness("rename2-bind");
    let fa = write_file(&mut h, "/mnt/a", b"aaa");
    write_file(&mut h, "/mnt/b", b"bbb");
    mkdir(&mut h, "/mnt/d");
    write_file(&mut h, "/mnt/d/inner", b"in");

    assert_eq!(rename2(&mut h, "/mnt/a", "/mnt/b", RENAME_NOREPLACE), SyscallOutcome::err(Errno::Eexist));
    assert_eq!(rename2(&mut h, "/mnt/a", "/mnt/a", RENAME_NOREPLACE), SyscallOutcome::err(Errno::Eexist));
    assert_eq!(rename2(&mut h, "/mnt/zz", "/mnt/c", RENAME_NOREPLACE), SyscallOutcome::err(Errno::Enoent));
    assert_eq!(std::fs::read(dir.join("b")).ok(), Some(b"bbb".to_vec()));
    assert_eq!(rename2(&mut h, "/mnt/a", "/mnt/c", RENAME_NOREPLACE), SyscallOutcome::ok(0));
    assert_eq!(fd_path(&h, fa), "/mnt/c");

    assert_eq!(rename2(&mut h, "/mnt/c", "/mnt/b", RENAME_EXCHANGE), SyscallOutcome::ok(0));
    assert_eq!(std::fs::read(dir.join("b")).ok(), Some(b"aaa".to_vec()));
    assert_eq!(std::fs::read(dir.join("c")).ok(), Some(b"bbb".to_vec()));
    assert_eq!(fd_path(&h, fa), "/mnt/b");
    assert_eq!(pread(&mut h, fa), b"aaa".to_vec());

    assert_eq!(rename2(&mut h, "/mnt/d", "/mnt/c", RENAME_EXCHANGE), SyscallOutcome::ok(0));
    assert_eq!(std::fs::read(dir.join("c/inner")).ok(), Some(b"in".to_vec()));
    assert_eq!(std::fs::read(dir.join("d")).ok(), Some(b"bbb".to_vec()));
    assert_eq!(rename2(&mut h, "/mnt/c", "/mnt/zz", RENAME_EXCHANGE), SyscallOutcome::err(Errno::Enoent));
    assert_eq!(rename2(&mut h, "/mnt/c", "/mnt/c/inner", RENAME_EXCHANGE), EINVAL);
    assert_eq!(host_names(&dir), vec!["b".to_string(), "c".to_string(), "d".to_string()]);

    // Between the overlay and a bind mount: EXDEV.
    write_file(&mut h, "/tmp/o", b"o");
    for flags in [RENAME_NOREPLACE, RENAME_EXCHANGE] {
        assert_eq!(rename2(&mut h, "/tmp/o", "/mnt/b", flags), SyscallOutcome::err(Errno::Exdev));
        assert_eq!(rename2(&mut h, "/mnt/b", "/tmp/o", flags), SyscallOutcome::err(Errno::Exdev));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A host that keeps `HostFs::rename_with`'s default: no atomic flags.
struct PlainRenameHost(StdHostFs);

impl HostFs for PlainRenameHost {
    fn canonicalize(&self, p: &Path) -> Result<PathBuf, Errno> { self.0.canonicalize(p) }
    fn symlink_metadata(&self, p: &Path) -> Result<HostMetadata, Errno> { self.0.symlink_metadata(p) }
    fn read_all(&self, p: &Path, max: u64) -> Result<Vec<u8>, Errno> { self.0.read_all(p, max) }
    fn read_at(&self, p: &Path, off: u64, len: usize) -> Result<Vec<u8>, Errno> { self.0.read_at(p, off, len) }
    fn create_empty(&self, p: &Path) -> Result<(), Errno> { self.0.create_empty(p) }
    fn write_at(&self, p: &Path, off: u64, d: &[u8], app: bool, end: u64) -> Result<(usize, u64), Errno> {
        self.0.write_at(p, off, d, app, end)
    }
    fn truncate(&self, p: &Path, len: u64) -> Result<(), Errno> { self.0.truncate(p, len) }
    fn mkdir(&self, p: &Path, mode: u32) -> Result<(), Errno> { self.0.mkdir(p, mode) }
    fn create_file(&self, p: &Path, mode: u32) -> Result<(), Errno> { self.0.create_file(p, mode) }
    fn set_mode(&self, p: &Path, mode: u32) -> Result<(), Errno> { self.0.set_mode(p, mode) }
    fn unlink(&self, p: &Path, dir: bool) -> Result<(), Errno> { self.0.unlink(p, dir) }
    fn rename(&self, from: &Path, to: &Path) -> Result<(), Errno> { self.0.rename(from, to) }
    fn hard_link(&self, s: &Path, d: &Path) -> Result<(), Errno> { self.0.hard_link(s, d) }
    fn symlink(&self, t: &str, l: &Path) -> Result<(), Errno> { self.0.symlink(t, l) }
    fn readlink(&self, p: &Path) -> Result<PathBuf, Errno> { self.0.readlink(p) }
    fn readdir(&self, p: &Path) -> Result<Vec<(String, HostEntryKind)>, Errno> { self.0.readdir(p) }
}

#[test]
fn a_host_without_atomic_flags_gives_einval_and_changes_nothing() {
    let dir = std::env::temp_dir().join(format!("wasmos-rename2-plain-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    assert!(std::fs::write(dir.join("a"), b"a").is_ok());
    assert!(std::fs::write(dir.join("b"), b"b").is_ok());
    let mut h = SyscallHarness::new();
    let budget = MemoryBudget::new(4 << 20);
    h.kernel.vfs = Vfs::with_host_fs(&BaseImage::new(), budget, Arc::new(PlainRenameHost(StdHostFs)));
    h.kernel.vfs.add_bind_mount("/mnt", dir.clone(), false);

    assert_eq!(rename2(&mut h, "/mnt/a", "/mnt/b", RENAME_EXCHANGE), EINVAL);
    assert_eq!(rename2(&mut h, "/mnt/a", "/mnt/c", RENAME_NOREPLACE), EINVAL);
    assert_eq!(std::fs::read(dir.join("a")).ok(), Some(b"a".to_vec()));
    assert_eq!(std::fs::read(dir.join("b")).ok(), Some(b"b".to_vec()));
    assert!(!dir.join("c").exists());
    // Existence is still checked first, as Linux does before the filesystem sees the flags.
    assert_eq!(rename2(&mut h, "/mnt/a", "/mnt/b", RENAME_NOREPLACE), SyscallOutcome::err(Errno::Eexist));
    assert_eq!(rename2(&mut h, "/mnt/a", "/mnt/b", 0), SyscallOutcome::ok(0));
    let _ = std::fs::remove_dir_all(&dir);
}
