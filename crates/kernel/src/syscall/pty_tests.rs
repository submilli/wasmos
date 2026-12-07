//! Pseudo-terminal pairs through the syscalls a program uses: `open("/dev/ptmx")`,
//! `TIOCGPTN` / `TIOCSPTLCK` (musl's `ptsname_r` / `unlockpt`), `read`, `write`, `poll`.

#![allow(clippy::panic)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AT_FDCWD, ECHO, ICANON, O_NOCTTY, O_NONBLOCK, O_RDWR, POLLHUP, POLLIN, POLLOUT, S_IFCHR,
    S_IFMT, TCFLSH, TCGETS, TCSETS, TIOCGPTLCK, TIOCGPTN, TIOCGPTPEER, TIOCSPTLCK, dev_major, dev_minor,
};
use wasmos_abi::wire::{KStat, Termios};

use crate::fd::{OpenFileKind, poll_fd_revents};
use crate::mem::{GuestMem, GuestMemExt};
use crate::syscall::SyscallHarness;
use crate::syscall::fs::{sys_fstat, sys_newfstatat, sys_openat};
use crate::syscall::io::{sys_close, sys_dup, sys_ioctl, sys_read, sys_write};
use crate::syscall::seam::SyscallOutcome;
use crate::tty::pty::PTY_INPUT_CAP;

/// `TIOCGPTN` as musl's `int` request parameter delivers it: sign-extended.
pub(super) const TIOCGPTN_SEXT: u64 = 0xffff_ffff_8004_5430;

pub(super) fn ok_fd(out: SyscallOutcome) -> i32 {
    match out {
        SyscallOutcome::Done(v) if v >= 0 => i32::try_from(v).unwrap_or(-1),
        other => panic!("expected a descriptor, got {other:?}"),
    }
}

pub(super) fn open(h: &mut SyscallHarness, path: &str, flags: i32) -> SyscallOutcome {
    let p = h.alloc_cstr(path);
    h.call(|c| sys_openat(c, AT_FDCWD, p, flags, 0))
}

pub(super) fn write(h: &mut SyscallHarness, fd: i32, data: &[u8]) -> SyscallOutcome {
    let buf = h.alloc(u64::try_from(data.len()).unwrap_or(0));
    assert_eq!(h.mem.write_bytes(buf, data), Ok(()));
    h.call(|c| sys_write(c, fd, buf, u64::try_from(data.len()).unwrap_or(0)))
}

pub(super) fn read(h: &mut SyscallHarness, fd: i32, max: u64) -> Result<Vec<u8>, SyscallOutcome> {
    let buf = h.alloc(max);
    match h.call(|c| sys_read(c, fd, buf, max)) {
        SyscallOutcome::Done(n) if n >= 0 => Ok(h.mem.read_bytes(buf, u64::try_from(n).unwrap_or(0)).unwrap_or_default()),
        other => Err(other),
    }
}

pub(super) fn ioctl_get(h: &mut SyscallHarness, fd: i32, req: u64) -> Result<i32, SyscallOutcome> {
    let p = h.alloc(8);
    match h.call(|c| sys_ioctl(c, fd, req, p)) {
        SyscallOutcome::Done(0) => Ok(h.mem.read_i32(p).unwrap_or(-1)),
        other => Err(other),
    }
}

pub(super) fn ioctl_set(h: &mut SyscallHarness, fd: i32, req: u64, val: i32) -> SyscallOutcome {
    let p = h.alloc(8);
    assert_eq!(h.mem.write_i32(p, val), Ok(()));
    h.call(|c| sys_ioctl(c, fd, req, p))
}

/// Opens a pair as `openpty` does: master and slave, both `O_NOCTTY`.
pub(super) fn openpty(h: &mut SyscallHarness, extra: i32) -> (i32, i32, i32) {
    let m = ok_fd(open(h, "/dev/ptmx", O_RDWR | O_NOCTTY | extra));
    assert_eq!(ioctl_set(h, m, TIOCSPTLCK, 0), SyscallOutcome::ok(0));
    let n = ioctl_get(h, m, TIOCGPTN_SEXT).unwrap_or(-1);
    let s = ok_fd(open(h, &format!("/dev/pts/{n}"), O_RDWR | O_NOCTTY | extra));
    (m, s, n)
}

pub(super) fn revents(h: &SyscallHarness, fd: i32) -> u32 {
    let bits = poll_fd_revents(&h.kernel, fd, i16::try_from(POLLIN | POLLOUT).unwrap_or(0));
    u32::from(u16::from_ne_bytes(bits.to_ne_bytes()))
}

fn stat_path(h: &mut SyscallHarness, path: &str) -> Result<KStat, SyscallOutcome> {
    let p = h.alloc_cstr(path);
    let st = h.alloc(256);
    match h.call(|c| sys_newfstatat(c, AT_FDCWD, p, st, 0)) {
        SyscallOutcome::Done(0) => h.mem.read_struct::<KStat>(st).map_err(SyscallOutcome::err),
        other => Err(other),
    }
}

fn fstat(h: &mut SyscallHarness, fd: i32) -> Option<KStat> {
    let st = h.alloc(256);
    (h.call(|c| sys_fstat(c, fd, st)) == SyscallOutcome::ok(0)).then(|| h.mem.read_struct::<KStat>(st).ok()).flatten()
}

#[test]
fn ptmx_allocates_locked_pairs_from_one_and_pts_nodes_follow_them() {
    let mut h = SyscallHarness::new();
    let m = ok_fd(open(&mut h, "/dev/ptmx", O_RDWR | O_NOCTTY));
    assert_eq!(m, 3);
    assert_eq!(ioctl_get(&mut h, m, TIOCGPTN_SEXT), Ok(1));
    assert_eq!(ioctl_get(&mut h, m, TIOCGPTN), Ok(1));
    assert_eq!(ioctl_get(&mut h, m, TIOCGPTLCK), Ok(1));

    let st = stat_path(&mut h, "/dev/pts/1");
    assert_eq!(st.as_ref().map(|s| s.mode & S_IFMT), Ok(S_IFCHR));
    assert_eq!(st.as_ref().map(|s| (dev_major(s.rdev), dev_minor(s.rdev))), Ok((136, 1)));
    let view = h.kernel.build_proc_view();
    let names: Vec<String> = h.kernel.vfs.readdir("/dev/pts", &view).unwrap_or_default().into_iter().map(|e| e.name).collect();
    assert!(names.iter().any(|n| n == "0") && names.iter().any(|n| n == "1"), "{names:?}");
    let dev: Vec<String> = h.kernel.vfs.readdir("/dev", &view).unwrap_or_default().into_iter().map(|e| e.name).collect();
    assert!(dev.iter().any(|n| n == "ptmx"));
    assert_eq!(stat_path(&mut h, "/dev/pts/2").map(|_| ()), Err(SyscallOutcome::err(Errno::Enoent)));

    // Locked: the slave cannot be opened, and writing to the master has no slave.
    assert_eq!(open(&mut h, "/dev/pts/1", O_RDWR | O_NOCTTY), SyscallOutcome::err(Errno::Eio));
    assert_eq!(write(&mut h, m, b"x"), SyscallOutcome::err(Errno::Eio));
    assert_eq!(ioctl_set(&mut h, m, TIOCSPTLCK, 0), SyscallOutcome::ok(0));
    assert_eq!(ioctl_get(&mut h, m, TIOCGPTLCK), Ok(0));
    let s = ok_fd(open(&mut h, "/dev/pts/1", O_RDWR | O_NOCTTY));

    // `ttyname` compares the link target's `stat` with the descriptor's `fstat`.
    assert_eq!(fstat(&mut h, s).map(|st| st.ino), st.ok().map(|st| st.ino));
    let link = h.kernel.active_proc().ok().and_then(|p| p.fds.get(&s).copied()).and_then(|e| h.kernel.open_files.get(&e.ofd_id)).map(|o| o.kind.proc_link(&h.kernel.vfs));
    assert_eq!(link.as_deref(), Some("/dev/pts/1"));
    assert_eq!(fstat(&mut h, m).map(|st| (dev_major(st.rdev), dev_minor(st.rdev))), Some((5, 2)));

    // Both ends are terminals; the pty ioctls are the master's.
    let t = h.alloc(64);
    assert_eq!(h.call(|c| sys_ioctl(c, m, TCGETS, t)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_ioctl(c, s, TCGETS, t)), SyscallOutcome::ok(0));
    assert_eq!(ioctl_get(&mut h, s, TIOCGPTN), Err(SyscallOutcome::err(Errno::Enotty)));
    assert_eq!(ioctl_set(&mut h, s, TIOCSPTLCK, 1), SyscallOutcome::err(Errno::Enotty));

    let m2 = ok_fd(open(&mut h, "/dev/ptmx", O_RDWR));
    assert_eq!(ioctl_get(&mut h, m2, TIOCGPTN), Ok(2));
    assert_eq!(h.call(|c| sys_close(c, m2)), SyscallOutcome::ok(0));
    assert!(h.kernel.ptys.get(2).is_none());
    assert_eq!(stat_path(&mut h, "/dev/pts/2").map(|_| ()), Err(SyscallOutcome::err(Errno::Enoent)));
    let m3 = ok_fd(open(&mut h, "/dev/ptmx", O_RDWR));
    assert_eq!(ioctl_get(&mut h, m3, TIOCGPTN), Ok(2));
}

#[test]
fn data_flows_both_ways_through_the_line_discipline() {
    let mut h = SyscallHarness::new();
    let (m, s, _) = openpty(&mut h, O_NONBLOCK);
    assert_eq!(read(&mut h, s, 64), Err(SyscallOutcome::err(Errno::Eagain)));
    assert_eq!(read(&mut h, m, 64), Err(SyscallOutcome::err(Errno::Eagain)));

    assert_eq!(write(&mut h, m, b"echo hi\r"), SyscallOutcome::ok(8));
    assert_eq!(ioctl_get(&mut h, s, wasmos_abi::linux::FIONREAD), Ok(8));
    assert_eq!(read(&mut h, s, 64), Ok(b"echo hi\n".to_vec()));
    assert_eq!(ioctl_get(&mut h, m, wasmos_abi::linux::FIONREAD), Ok(9));
    assert_eq!(read(&mut h, m, 64), Ok(b"echo hi\r\n".to_vec()));

    assert_eq!(write(&mut h, s, b"hi\n"), SyscallOutcome::ok(3));
    assert_eq!(read(&mut h, m, 64), Ok(b"hi\r\n".to_vec()));

    // Raw mode set through the master applies to the slave.
    let t = h.alloc(64);
    assert_eq!(h.call(|c| sys_ioctl(c, m, TCGETS, t)), SyscallOutcome::ok(0));
    let mut termios = h.mem.read_struct::<Termios>(t).unwrap_or_default();
    termios.c_lflag &= !(ICANON | ECHO);
    assert_eq!(h.mem.write_struct(t, &termios), Ok(()));
    assert_eq!(h.call(|c| sys_ioctl(c, m, TCSETS, t)), SyscallOutcome::ok(0));
    assert_eq!(write(&mut h, m, b"k"), SyscallOutcome::ok(1));
    assert_eq!(read(&mut h, s, 64), Ok(b"k".to_vec()));
    assert_eq!(read(&mut h, m, 64), Err(SyscallOutcome::err(Errno::Eagain)));

    // `tcflush`: the master's input is the slave's output.
    assert_eq!(write(&mut h, m, b"drop"), SyscallOutcome::ok(4));
    assert_eq!(write(&mut h, s, b"gone"), SyscallOutcome::ok(4));
    assert_eq!(h.call(|c| sys_ioctl(c, s, TCFLSH, 0)), SyscallOutcome::ok(0));
    assert_eq!(read(&mut h, s, 64), Err(SyscallOutcome::err(Errno::Eagain)));
    assert_eq!(h.call(|c| sys_ioctl(c, m, TCFLSH, 0)), SyscallOutcome::ok(0));
    assert_eq!(read(&mut h, m, 64), Err(SyscallOutcome::err(Errno::Eagain)));
    assert_eq!(h.call(|c| sys_ioctl(c, m, TCFLSH, 3)), SyscallOutcome::err(Errno::Einval));
}

#[test]
fn poll_readiness_and_nonblocking_writes_follow_the_bounded_buffers() {
    let mut h = SyscallHarness::new();
    let (m, s, _) = openpty(&mut h, O_NONBLOCK);
    assert_eq!(revents(&h, m), POLLOUT);
    assert_eq!(revents(&h, s), POLLOUT);
    let t = h.alloc(64);
    assert_eq!(h.call(|c| sys_ioctl(c, s, TCGETS, t)), SyscallOutcome::ok(0));
    let mut termios = h.mem.read_struct::<Termios>(t).unwrap_or_default();
    termios.c_lflag &= !(ICANON | ECHO);
    assert_eq!(h.mem.write_struct(t, &termios), Ok(()));
    assert_eq!(h.call(|c| sys_ioctl(c, s, TCSETS, t)), SyscallOutcome::ok(0));

    let big = vec![b'z'; PTY_INPUT_CAP.saturating_add(100)];
    assert_eq!(write(&mut h, m, &big), SyscallOutcome::ok(i64::try_from(PTY_INPUT_CAP).unwrap_or(0)));
    assert_eq!(write(&mut h, m, b"z"), SyscallOutcome::err(Errno::Eagain));
    assert_eq!(revents(&h, m), 0);
    assert_eq!(revents(&h, s), POLLIN | POLLOUT);
    assert_eq!(read(&mut h, s, 10).map(|b| b.len()), Ok(10));
    assert_eq!(revents(&h, m), POLLOUT);

    let out = vec![b'o'; 70_000];
    assert_eq!(write(&mut h, s, &out), SyscallOutcome::ok(65_536));
    assert_eq!(write(&mut h, s, b"o"), SyscallOutcome::err(Errno::Eagain));
    assert_eq!(revents(&h, s), POLLIN);
    assert_eq!(revents(&h, m), POLLIN | POLLOUT);
}

#[test]
fn a_blocked_slave_read_wakes_when_the_master_writes() {
    let mut h = SyscallHarness::new();
    let (m, s, n) = openpty(&mut h, 0);
    let buf = h.alloc(64);
    let idx = u32::try_from(n).unwrap_or(0);
    let mut fed = false;
    let out = h.run_fn_with_wakeup(
        |c| sys_read(c, s, buf, 64),
        |k, _| {
            if !fed {
                fed = true;
                assert_eq!(k.pty_write(idx, true, b"line\n"), Ok(5));
            }
        },
    );
    assert_eq!(out, SyscallOutcome::ok(5));
    assert_eq!(h.mem.read_bytes(buf, 5), Ok(b"line\n".to_vec()));
    assert_eq!(read(&mut h, m, 64), Ok(b"line\r\n".to_vec()));
}

#[test]
fn closing_the_slave_makes_master_reads_fail_after_the_data() {
    let mut h = SyscallHarness::new();
    let (m, s, _) = openpty(&mut h, O_NONBLOCK);
    let s2 = ok_fd(h.call(|c| sys_dup(c, s, 0, false)));
    assert_eq!(write(&mut h, s, b"bye"), SyscallOutcome::ok(3));
    assert_eq!(h.call(|c| sys_close(c, s)), SyscallOutcome::ok(0));
    // A duplicate keeps the slave open.
    assert_eq!(revents(&h, m) & POLLHUP, 0);
    assert_eq!(h.call(|c| sys_close(c, s2)), SyscallOutcome::ok(0));
    assert_eq!(revents(&h, m) & (POLLIN | POLLHUP), POLLIN | POLLHUP);
    assert_eq!(read(&mut h, m, 64), Ok(b"bye".to_vec()));
    assert_eq!(read(&mut h, m, 64), Err(SyscallOutcome::err(Errno::Eio)));
    assert_eq!(write(&mut h, m, b"x"), SyscallOutcome::err(Errno::Eio));
    // The pair lives on with its master; the slave can be opened again.
    let s3 = ok_fd(open(&mut h, "/dev/pts/1", O_RDWR | O_NOCTTY));
    assert_eq!(revents(&h, m) & POLLHUP, 0);
    assert_eq!(h.call(|c| sys_close(c, s3)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, m)), SyscallOutcome::ok(0));
    assert!(h.kernel.ptys.is_empty());
}

#[test]
fn tiocgptpeer_opens_the_slave_and_respects_the_lock() {
    let mut h = SyscallHarness::new();
    let m = ok_fd(open(&mut h, "/dev/ptmx", O_RDWR | O_NOCTTY));
    let peer_flags = u64::try_from(O_RDWR | O_NOCTTY).unwrap_or(0);
    assert_eq!(h.call(|c| sys_ioctl(c, m, TIOCGPTPEER, peer_flags)), SyscallOutcome::err(Errno::Eio));
    assert_eq!(ioctl_set(&mut h, m, TIOCSPTLCK, 0), SyscallOutcome::ok(0));
    let s = ok_fd(h.call(|c| sys_ioctl(c, m, TIOCGPTPEER, peer_flags)));
    let kind = h.kernel.active_proc().ok().and_then(|p| p.fds.get(&s).copied()).and_then(|e| h.kernel.open_files.get(&e.ofd_id)).map(|o| o.kind.clone());
    assert!(matches!(kind, Some(OpenFileKind::PtySlave(1))));
    assert_eq!(h.call(|c| sys_ioctl(c, s, TIOCGPTPEER, peer_flags)), SyscallOutcome::err(Errno::Enotty));
}
