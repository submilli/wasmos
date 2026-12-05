//! A bind-mounted host file reports the host's identity: hard links share `(st_dev, st_ino)`
//! and count in `st_nlink`, on `fstat`, `lstat` and `statx` alike, and never collide with an
//! overlay inode.

#![allow(clippy::panic)]

use wasmos_abi::linux::{AT_FDCWD, O_CREAT, O_EXCL, O_RDWR};

use super::open_rename_tests::{bind_harness, close, fstat, lstat, open, pwrite, unlink};
use super::*;
use crate::mem::GuestMem;

fn link(h: &mut crate::syscall::SyscallHarness, old: &str, new: &str) -> SyscallOutcome {
    let (o, n) = (h.alloc_cstr(old), h.alloc_cstr(new));
    h.call(|c| sys_linkat(c, AT_FDCWD, o, AT_FDCWD, n, 0))
}

#[test]
fn bind_hard_link_shares_identity_and_counts_links() {
    let (mut h, dir) = bind_harness("bind-identity");
    let fd = open(&mut h, "/mnt/temp", O_CREAT | O_EXCL | O_RDWR);
    assert_eq!(pwrite(&mut h, fd, b"lock", 0), SyscallOutcome::ok(4));
    let alone = fstat(&mut h, fd);
    assert_eq!(alone.as_ref().map(|s| s.nlink), Ok(1));

    assert_eq!(link(&mut h, "/mnt/temp", "/mnt/target"), SyscallOutcome::ok(0));
    let by_fd = fstat(&mut h, fd).map(|s| (s.dev, s.ino, s.nlink));
    let by_temp = lstat(&mut h, "/mnt/temp").map(|s| (s.dev, s.ino, s.nlink));
    let by_target = lstat(&mut h, "/mnt/target").map(|s| (s.dev, s.ino, s.nlink));
    assert_eq!(by_fd.as_ref().map(|s| s.2), Ok(2));
    assert_eq!(by_fd, by_temp);
    assert_eq!(by_fd, by_target);

    // The lock's publication check: drop the temporary name while it is still open.
    assert_eq!(unlink(&mut h, "/mnt/temp"), SyscallOutcome::ok(0));
    let by_fd = fstat(&mut h, fd).map(|s| (s.dev, s.ino, s.nlink));
    assert_eq!(by_fd.as_ref().map(|s| s.2), Ok(1));
    assert_eq!(by_fd, lstat(&mut h, "/mnt/target").map(|s| (s.dev, s.ino, s.nlink)));
    close(&mut h, fd);
    assert_eq!(lstat(&mut h, "/mnt/target").map(|s| s.nlink), Ok(1));
    assert_eq!(std::fs::read(dir.join("target")).ok(), Some(b"lock".to_vec()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bind_unlink_of_one_closed_link_drops_the_count() {
    let (mut h, dir) = bind_harness("bind-nlink");
    let fd = open(&mut h, "/mnt/a", O_CREAT | O_RDWR);
    close(&mut h, fd);
    assert_eq!(link(&mut h, "/mnt/a", "/mnt/b"), SyscallOutcome::ok(0));
    assert_eq!(lstat(&mut h, "/mnt/b").map(|s| s.nlink), Ok(2));
    assert_eq!(unlink(&mut h, "/mnt/a"), SyscallOutcome::ok(0));
    assert_eq!(lstat(&mut h, "/mnt/b").map(|s| s.nlink), Ok(1));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bind_files_never_share_a_device_with_the_overlay_and_statx_agrees() {
    let (mut h, dir) = bind_harness("bind-dev");
    let fd = open(&mut h, "/mnt/f", O_CREAT | O_RDWR);
    let overlay = open(&mut h, "/f", O_CREAT | O_RDWR);
    let bind_st = fstat(&mut h, fd);
    let overlay_st = fstat(&mut h, overlay);
    assert!(bind_st.is_ok() && overlay_st.is_ok());
    assert_ne!(bind_st.as_ref().map(|s| s.dev), overlay_st.as_ref().map(|s| s.dev));

    let p = h.alloc_cstr("/mnt/f");
    let sx = h.alloc(256);
    assert_eq!(h.call(|c| sys_statx(c, AT_FDCWD, p, 0, sx)), SyscallOutcome::ok(0));
    let ino = h.mem.read_u64(sx.saturating_add(32));
    let major = h.mem.read_u32(sx.saturating_add(136)).map(u64::from);
    let minor = h.mem.read_u32(sx.saturating_add(140)).map(u64::from);
    assert_eq!(ino, bind_st.as_ref().map(|s| s.ino).map_err(|_| wasmos_abi::Errno::Eio));
    let dev = bind_st.map(|s| s.dev).unwrap_or(0);
    let want_major = ((dev >> 32) & 0xffff_f000) | ((dev >> 8) & 0xfff);
    let want_minor = ((dev >> 12) & 0xffff_ff00) | (dev & 0xff);
    assert_eq!((major, minor), (Ok(want_major), Ok(want_minor)));
    let _ = std::fs::remove_dir_all(&dir);
}
