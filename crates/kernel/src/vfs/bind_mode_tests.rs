//! Modes on host bind mounts against the in-memory host: `stat` shows the host's bits,
//! `chmod` sets them without setuid (or setgid on a file), creation gives exactly the mode
//! asked, a read-only bind is `EROFS`, and a symlink named without following is `EOPNOTSUPP`.

#![allow(clippy::panic)]

use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::linux::{S_IFDIR, S_IFLNK, S_IFREG};

use super::host_mode;
use crate::budget::MemoryBudget;
use crate::vfs::{BaseImage, BindTable, HostDir, MemHostFs, Vfs};

fn done<T>(what: &str, result: Result<T, Errno>) -> T {
    result.unwrap_or_else(|e| panic!("{what}: {e:?}"))
}

/// A VFS with the in-memory host's `h` bound read-write at `/mnt` and `h/ro` read-only at
/// `/ro`, plus `/mnt/syn/b` bound to `h/d` so `/mnt/syn` is a directory with no host file.
fn setup() -> (Vfs, Arc<MemHostFs>) {
    let host = MemHostFs::new();
    for (dir, mode) in [("h/ro", 0o750), ("h/d", 0o755), ("h/private", 0o700)] {
        done(dir, host.mkdir_all(dir));
        done(dir, host.set_mode(dir, mode));
    }
    for file in ["h/ro/f", "h/f"] {
        done(file, host.write(file, b""));
        done(file, host.set_mode(file, 0o640));
    }
    done("h/link", host.symlink("f", "h/link"));
    done("h/link", host.set_mode("h/link", 0o755));
    let dir = |path: &str| -> Arc<dyn HostDir> { done(path, host.dir(path)) };
    let mut vfs = Vfs::from_base_image(&BaseImage::new(), MemoryBudget::new(1 << 20));
    vfs.add_bind_dir("/mnt", dir("h"), false);
    vfs.add_bind_dir("/ro", dir("h/ro"), true);
    vfs.add_bind_dir("/mnt/syn/b", dir("h/d"), false);
    (vfs, host)
}

fn binds(vfs: &Vfs) -> BindTable {
    match vfs.bind_snapshot() {
        Some(b) => b,
        None => panic!("no bind mounts"),
    }
}

fn mode_at(b: &BindTable, path: &str) -> Result<u32, Errno> {
    b.stat_path(path).map(|st| st.mode)
}

#[test]
fn host_mode_drops_setuid_always_and_setgid_off_directories() {
    assert_eq!(host_mode(0o4755, false), 0o755);
    assert_eq!(host_mode(0o2755, false), 0o755);
    assert_eq!(host_mode(0o6777, false), 0o777);
    assert_eq!(host_mode(0o2775, true), 0o2775);
    assert_eq!(host_mode(0o1777, true), 0o1777);
    assert_eq!(host_mode(0o7777, true), 0o3777);
    assert_eq!(host_mode(0o100_644, false), 0o644);
}

#[test]
fn stat_reports_the_host_permission_bits() {
    let (vfs, _host) = setup();
    let b = binds(&vfs);
    assert_eq!(mode_at(&b, "/mnt/f"), Ok(S_IFREG | 0o640));
    assert_eq!(mode_at(&b, "/mnt/private"), Ok(S_IFDIR | 0o700));
    assert_eq!(mode_at(&b, "/mnt"), Ok(S_IFDIR | 0o755));
    assert_eq!(mode_at(&b, "/ro"), Ok(S_IFDIR | 0o750));
    // A symlink is 0777 whatever the host says, as on Linux; a made-up directory is 0755.
    assert_eq!(mode_at(&b, "/mnt/link"), Ok(S_IFLNK | 0o777));
    assert_eq!(mode_at(&b, "/mnt/syn"), Ok(S_IFDIR | 0o755));
}

#[test]
fn chmod_sets_the_host_mode_and_stat_sees_it() {
    let (mut vfs, host) = setup();
    assert_eq!(vfs.chmod("/mnt/f", 0o600), Ok(()));
    assert_eq!(host.mode("h/f"), Some(0o600));
    assert_eq!(mode_at(&binds(&vfs), "/mnt/f"), Ok(S_IFREG | 0o600));
    assert_eq!(vfs.chmod("/mnt/private", 0o750), Ok(()));
    assert_eq!(host.mode("h/private"), Some(0o750));
    // The mount point itself is the host directory.
    assert_eq!(vfs.chmod("/mnt", 0o711), Ok(()));
    assert_eq!(host.mode("h"), Some(0o711));
}

#[test]
fn chmod_never_gives_the_host_setuid_or_a_setgid_file() {
    let (mut vfs, host) = setup();
    assert_eq!(vfs.chmod("/mnt/f", 0o4755), Ok(()));
    assert_eq!(host.mode("h/f"), Some(0o755));
    assert_eq!(vfs.chmod("/mnt/f", 0o2755), Ok(()));
    assert_eq!(host.mode("h/f"), Some(0o755));
    assert_eq!(vfs.chmod("/mnt/private", 0o6775), Ok(()));
    assert_eq!(host.mode("h/private"), Some(0o2775));
    assert_eq!(vfs.chmod("/mnt/private", 0o1777), Ok(()));
    assert_eq!(host.mode("h/private"), Some(0o1777));
}

#[test]
fn chmod_follows_a_symlink_unless_told_not_to() {
    let (vfs, host) = setup();
    let b = binds(&vfs);
    assert_eq!(b.chmod_path("/mnt/link", 0o604, true), Ok(()));
    assert_eq!(host.mode("h/f"), Some(0o604));
    assert_eq!(b.chmod_path("/mnt/link", 0o600, false), Err(Errno::Eopnotsupp));
    assert_eq!(host.mode("h/f"), Some(0o604));
    assert_eq!(host.mode("h/link"), Some(0o755));
    // Without following, anything but a symlink changes as usual.
    assert_eq!(b.chmod_path("/mnt/f", 0o640, false), Ok(()));
    assert_eq!(host.mode("h/f"), Some(0o640));
}

#[test]
fn read_only_binds_refuse_chmod() {
    let (mut vfs, host) = setup();
    assert_eq!(vfs.chmod("/ro/f", 0o600), Err(Errno::Erofs));
    assert_eq!(vfs.chmod("/ro", 0o700), Err(Errno::Erofs));
    assert_eq!(host.mode("h/ro/f"), Some(0o640));
    assert_eq!(binds(&vfs).chmod_path("/mnt/missing", 0o600, true), Err(Errno::Enoent));
    // A made-up directory has no host file to change.
    assert_eq!(vfs.chmod("/mnt/syn", 0o700), Ok(()));
    assert_eq!(mode_at(&binds(&vfs), "/mnt/syn"), Ok(S_IFDIR | 0o755));
}

#[test]
fn mkdir_and_file_creation_give_exactly_the_mode_asked() {
    let (mut vfs, host) = setup();
    assert_eq!(vfs.mkdir("/mnt/d700", 0o700), Ok(()));
    assert_eq!(host.mode("h/d700"), Some(0o700));
    assert_eq!(vfs.mkdir("/mnt/sgid", 0o2750), Ok(()));
    assert_eq!(host.mode("h/sgid"), Some(0o2750));
    assert_eq!(vfs.ensure_file("/mnt/new", 0o600, false, true), Ok(()));
    assert_eq!(host.mode("h/new"), Some(0o600));
    assert_eq!(vfs.ensure_file("/mnt/suid", 0o6755, false, false), Ok(()));
    assert_eq!(host.mode("h/suid"), Some(0o755));
    // Opening what is there with O_CREAT leaves its mode alone, truncating or not.
    assert_eq!(vfs.ensure_file("/mnt/f", 0o777, true, false), Ok(()));
    assert_eq!(host.mode("h/f"), Some(0o640));
    assert_eq!(vfs.ensure_file("/mnt/f", 0o777, false, true), Err(Errno::Eexist));
    assert_eq!(vfs.ensure_file("/ro/new", 0o644, false, false), Err(Errno::Erofs));
    assert_eq!(vfs.mkdir("/ro/new", 0o755), Err(Errno::Erofs));
}

#[test]
fn open_resolved_creates_with_the_mode_it_is_given() {
    use wasmos_abi::linux::{O_CREAT, O_EXCL, O_WRONLY};
    let (vfs, host) = setup();
    let b = binds(&vfs);
    assert!(b.open_resolved("/mnt/o".to_string(), O_CREAT | O_EXCL | O_WRONLY, 0o640).is_ok());
    assert_eq!(host.mode("h/o"), Some(0o640));
    assert!(b.open_resolved("/mnt/o".to_string(), O_CREAT | O_WRONLY, 0o777).is_ok());
    assert_eq!(host.mode("h/o"), Some(0o640));
}
