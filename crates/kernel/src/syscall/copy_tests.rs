//! `sendfile` and `copy_file_range` on the overlay, on a host bind mount and into pipes:
//! positions, short counts, and the errors Linux gives.

#![allow(clippy::panic)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AT_FDCWD, O_APPEND, O_CREAT, O_DIRECTORY, O_NONBLOCK, O_RDONLY, O_RDWR, O_WRONLY, SEEK_CUR,
};

use super::copy::{sys_copy_file_range, sys_sendfile};
use super::io::{sys_lseek, sys_pipe2, sys_read};
use super::{SyscallHarness, SyscallOutcome};
use crate::mem::GuestMem;
use crate::syscall::fs::sys_openat;
use crate::syscall::io::sys_pwrite64;

fn fd_of(out: SyscallOutcome) -> i32 {
    match out {
        SyscallOutcome::Done(n) if n >= 0 => i32::try_from(n).unwrap_or(-1),
        other => panic!("expected a descriptor, got {other:?}"),
    }
}

fn open(h: &mut SyscallHarness, path: &str, flags: i32) -> i32 {
    let p = h.alloc_cstr(path);
    fd_of(h.call(|c| sys_openat(c, AT_FDCWD, p, flags, 0o644)))
}

fn file_with(h: &mut SyscallHarness, path: &str, data: &[u8]) -> i32 {
    let fd = open(h, path, O_CREAT | O_RDWR);
    let buf = h.alloc(u64::try_from(data.len()).unwrap_or(0).max(1));
    assert_eq!(h.mem.copy_out(buf, data), Ok(()));
    let len = u64::try_from(data.len()).unwrap_or(0);
    assert_eq!(h.call(|c| sys_pwrite64(c, fd, buf, len, 0)), SyscallOutcome::ok(i64::try_from(len).unwrap_or(0)));
    fd
}

fn contents(h: &mut SyscallHarness, path: &str) -> Vec<u8> {
    let view = h.kernel.build_proc_view();
    h.kernel.vfs.read_all(path, &view).unwrap_or_default()
}

fn pos(h: &mut SyscallHarness, fd: i32) -> SyscallOutcome {
    h.call(|c| sys_lseek(c, fd, 0, i32::from(SEEK_CUR)))
}

fn off_slot(h: &mut SyscallHarness, v: i64) -> u64 {
    let p = h.alloc(8);
    assert_eq!(h.mem.copy_out(p, &v.to_le_bytes()), Ok(()));
    p
}

fn read_slot(h: &SyscallHarness, p: u64) -> i64 {
    let b = h.mem.read_bytes(p, 8).unwrap_or_default();
    i64::from_le_bytes(<[u8; 8]>::try_from(b.as_slice()).unwrap_or([0xff; 8]))
}

fn pipe(h: &mut SyscallHarness, flags: i32) -> (i32, i32) {
    let fds = h.alloc(8);
    assert_eq!(h.call(|c| sys_pipe2(c, fds, flags)), SyscallOutcome::ok(0));
    let b = h.mem.read_bytes(fds, 8).unwrap_or_default();
    let r = i32::from_le_bytes(<[u8; 4]>::try_from(b.get(..4).unwrap_or(&[])).unwrap_or([0; 4]));
    let w = i32::from_le_bytes(<[u8; 4]>::try_from(b.get(4..).unwrap_or(&[])).unwrap_or([0; 4]));
    (r, w)
}

fn err(e: Errno) -> SyscallOutcome {
    SyscallOutcome::err(e)
}

#[test]
fn sendfile_uses_and_moves_the_file_position_or_the_offset_it_is_given() {
    let mut h = SyscallHarness::new();
    let src = file_with(&mut h, "/src", b"0123456789");
    assert_eq!(h.call(|c| sys_lseek(c, src, 2, 0)), SyscallOutcome::ok(2));
    let dst = open(&mut h, "/dst", O_CREAT | O_WRONLY);

    assert_eq!(h.call(|c| sys_sendfile(c, dst, src, 0, 3)), SyscallOutcome::ok(3));
    assert_eq!((pos(&mut h, src), pos(&mut h, dst)), (SyscallOutcome::ok(5), SyscallOutcome::ok(3)));
    // With an offset: read there, move the offset, leave the source's position alone.
    let off = off_slot(&mut h, 7);
    assert_eq!(h.call(|c| sys_sendfile(c, dst, src, off, 100)), SyscallOutcome::ok(3));
    assert_eq!(read_slot(&h, off), 10);
    assert_eq!(pos(&mut h, src), SyscallOutcome::ok(5));
    assert_eq!(contents(&mut h, "/dst"), b"234789".to_vec());
    // At the end of the source, and for a count of 0: nothing.
    assert_eq!(h.call(|c| sys_sendfile(c, dst, src, off, 100)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_sendfile(c, dst, src, 0, 0)), SyscallOutcome::ok(0));
    assert_eq!(read_slot(&h, off), 10);
}

#[test]
fn sendfile_moves_at_most_a_chunk_per_call() {
    let mut h = SyscallHarness::new();
    let big = vec![7_u8; (1 << 20) + 4096];
    assert!(h.kernel.vfs.ensure_file("/big", 0o644, false, false).is_ok());
    assert!(h.kernel.vfs.write_at("/big", 0, &big, false).is_ok());
    let src = open(&mut h, "/big", O_RDONLY);
    let dst = open(&mut h, "/copy", O_CREAT | O_WRONLY);
    assert_eq!(h.call(|c| sys_sendfile(c, dst, src, 0, 1 << 30)), SyscallOutcome::ok(1 << 20));
    assert_eq!(h.call(|c| sys_sendfile(c, dst, src, 0, 1 << 30)), SyscallOutcome::ok(4096));
    assert_eq!(contents(&mut h, "/copy"), big);
}

#[test]
fn sendfile_into_a_pipe_gives_partial_counts_eagain_and_epipe() {
    let mut h = SyscallHarness::new();
    let src = file_with(&mut h, "/src", &vec![1_u8; 100_000]);
    let (r, w) = pipe(&mut h, O_NONBLOCK);
    let off = off_slot(&mut h, 0);
    let first = h.call(|c| sys_sendfile(c, w, src, off, 100_000));
    let SyscallOutcome::Done(n) = first else { panic!("sendfile: {first:?}") };
    assert!(n > 0 && n < 100_000, "a pipe takes what fits: {n}");
    assert_eq!(read_slot(&h, off), n);
    assert_eq!(h.call(|c| sys_sendfile(c, w, src, off, 100_000)), err(Errno::Eagain));
    assert_eq!(read_slot(&h, off), n);
    let buf = h.alloc(16);
    assert_eq!(h.call(|c| sys_read(c, r, buf, 16)), SyscallOutcome::ok(16));
    assert_eq!(h.mem.read_bytes(buf, 2), Ok(vec![1, 1]));
    assert_eq!(h.call(|c| super::io::sys_close(c, r)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_sendfile(c, w, src, off, 10)), err(Errno::Epipe));
}

#[test]
fn sendfile_refuses_what_linux_refuses() {
    let mut h = SyscallHarness::new();
    let src = file_with(&mut h, "/src", b"abc");
    let wo = open(&mut h, "/src", O_WRONLY);
    let dst = open(&mut h, "/dst", O_CREAT | O_WRONLY);
    let ro = open(&mut h, "/dst", O_RDONLY);
    let app = open(&mut h, "/dst", O_WRONLY | O_APPEND);
    let dir = open(&mut h, "/tmp", O_RDONLY | O_DIRECTORY);
    let (pr, _pw) = pipe(&mut h, 0);
    assert_eq!(h.call(|c| sys_sendfile(c, dst, wo, 0, 3)), err(Errno::Ebadf));
    assert_eq!(h.call(|c| sys_sendfile(c, ro, src, 0, 3)), err(Errno::Ebadf));
    assert_eq!(h.call(|c| sys_sendfile(c, dst, 99, 0, 3)), err(Errno::Ebadf));
    assert_eq!(h.call(|c| sys_sendfile(c, dst, pr, 0, 3)), err(Errno::Einval));
    assert_eq!(h.call(|c| sys_sendfile(c, app, src, 0, 3)), err(Errno::Einval));
    assert_eq!(h.call(|c| sys_sendfile(c, dst, dir, 0, 3)), err(Errno::Einval));
    let neg = off_slot(&mut h, -1);
    assert_eq!(h.call(|c| sys_sendfile(c, dst, src, neg, 3)), err(Errno::Einval));
    assert_eq!(h.call(|c| sys_sendfile(c, dst, src, 0xffff_ffff_0000, 3)), err(Errno::Efault));
    assert_eq!(contents(&mut h, "/dst"), Vec::<u8>::new());
}

#[test]
fn copy_file_range_copies_between_offsets_and_positions() {
    let mut h = SyscallHarness::new();
    let src = file_with(&mut h, "/src", b"hello world");
    let dst = file_with(&mut h, "/dst", b"..........");
    let (oi, oo) = (off_slot(&mut h, 6), off_slot(&mut h, 2));
    assert_eq!(h.call(|c| sys_copy_file_range(c, src, oi, dst, oo, 5, 0)), SyscallOutcome::ok(5));
    assert_eq!((read_slot(&h, oi), read_slot(&h, oo)), (11, 7));
    assert_eq!(contents(&mut h, "/dst"), b"..world...".to_vec());
    assert_eq!((pos(&mut h, src), pos(&mut h, dst)), (SyscallOutcome::ok(0), SyscallOutcome::ok(0)));
    // Without offsets: both positions.
    assert_eq!(h.call(|c| sys_lseek(c, dst, 10, 0)), SyscallOutcome::ok(10));
    assert_eq!(h.call(|c| sys_copy_file_range(c, src, 0, dst, 0, 5, 0)), SyscallOutcome::ok(5));
    assert_eq!((pos(&mut h, src), pos(&mut h, dst)), (SyscallOutcome::ok(5), SyscallOutcome::ok(15)));
    assert_eq!(contents(&mut h, "/dst"), b"..world...hello".to_vec());
    // Within one file, ranges that do not overlap.
    let (a, b) = (off_slot(&mut h, 0), off_slot(&mut h, 20));
    assert_eq!(h.call(|c| sys_copy_file_range(c, dst, a, dst, b, 2, 0)), SyscallOutcome::ok(2));
    assert_eq!(contents(&mut h, "/dst").get(15..).map(<[u8]>::to_vec), Some(b"\0\0\0\0\0..".to_vec()));
}

#[test]
fn copy_file_range_refuses_what_linux_refuses() {
    let mut h = SyscallHarness::new();
    let src = file_with(&mut h, "/src", b"abcdef");
    let dst = open(&mut h, "/dst", O_CREAT | O_RDWR);
    let ro = open(&mut h, "/dst", O_RDONLY);
    let wo = open(&mut h, "/src", O_WRONLY);
    let app = open(&mut h, "/dst", O_WRONLY | O_APPEND);
    let dir = open(&mut h, "/tmp", O_RDONLY | O_DIRECTORY);
    let (pr, pw) = pipe(&mut h, 0);
    let cfr = |h: &mut SyscallHarness, i: i32, oi: u64, o: i32, oo: u64, len: u64, fl: i32| {
        h.call(|c| sys_copy_file_range(c, i, oi, o, oo, len, fl))
    };
    assert_eq!(cfr(&mut h, src, 0, dst, 0, 3, 1), err(Errno::Einval));
    assert_eq!(cfr(&mut h, dir, 0, dst, 0, 3, 0), err(Errno::Eisdir));
    assert_eq!(cfr(&mut h, pr, 0, dst, 0, 3, 0), err(Errno::Einval));
    assert_eq!(cfr(&mut h, src, 0, pw, 0, 3, 0), err(Errno::Einval));
    assert_eq!(cfr(&mut h, wo, 0, dst, 0, 3, 0), err(Errno::Ebadf));
    assert_eq!(cfr(&mut h, src, 0, ro, 0, 3, 0), err(Errno::Ebadf));
    assert_eq!(cfr(&mut h, src, 0, app, 0, 3, 0), err(Errno::Ebadf));
    let (a, b, neg) = (off_slot(&mut h, 0), off_slot(&mut h, 2), off_slot(&mut h, -5));
    assert_eq!(cfr(&mut h, src, a, src, b, 3, 0), err(Errno::Einval));
    assert_eq!(cfr(&mut h, src, neg, dst, 0, 3, 0), err(Errno::Einval));
    assert_eq!(cfr(&mut h, src, a, dst, 0, 0, 0), SyscallOutcome::ok(0));
    assert_eq!(contents(&mut h, "/dst"), Vec::<u8>::new());
}

#[test]
fn both_calls_work_on_a_host_bind_mount_and_across_to_the_overlay() {
    let dir = std::env::temp_dir().join(format!("wasmos-copy-bind-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    assert!(std::fs::write(dir.join("in"), b"from the host").is_ok());
    let mut h = SyscallHarness::new();
    h.kernel.vfs.add_bind_mount("/mnt", dir.clone(), false);

    let host_in = open(&mut h, "/mnt/in", O_RDONLY);
    let host_out = open(&mut h, "/mnt/out", O_CREAT | O_WRONLY);
    let ov = open(&mut h, "/ov", O_CREAT | O_RDWR);
    assert_eq!(h.call(|c| sys_copy_file_range(c, host_in, 0, host_out, 0, 100, 0)), SyscallOutcome::ok(13));
    assert_eq!(std::fs::read(dir.join("out")).ok(), Some(b"from the host".to_vec()));
    assert_eq!(pos(&mut h, host_out), SyscallOutcome::ok(13));
    let off = off_slot(&mut h, 5);
    assert_eq!(h.call(|c| sys_copy_file_range(c, host_in, off, ov, 0, 100, 0)), SyscallOutcome::ok(8));
    assert_eq!(contents(&mut h, "/ov"), b"the host".to_vec());
    assert_eq!(h.call(|c| sys_lseek(c, ov, 0, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_sendfile(c, host_out, ov, 0, 3)), SyscallOutcome::ok(3));
    assert_eq!(std::fs::read(dir.join("out")).ok(), Some(b"from the hostthe".to_vec()));
    let (r, w) = pipe(&mut h, 0);
    let off = off_slot(&mut h, 0);
    assert_eq!(h.call(|c| sys_sendfile(c, w, host_in, off, 4)), SyscallOutcome::ok(4));
    let buf = h.alloc(8);
    assert_eq!(h.call(|c| sys_read(c, r, buf, 8)), SyscallOutcome::ok(4));
    assert_eq!(h.mem.read_bytes(buf, 4), Ok(b"from".to_vec()));
    let _ = std::fs::remove_dir_all(&dir);
}
