//! Pseudo-terminals and sessions: the controlling terminal, `/dev/tty`, signals to the
//! foreground group, window size, and hangup.

#![allow(clippy::panic)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    O_NOCTTY, O_NONBLOCK, O_RDWR, POLLERR, POLLHUP, POLLIN, POLLOUT, TIOCGPGRP, TIOCGSID, TIOCGWINSZ, TIOCNOTTY, TIOCSCTTY,
    TIOCSPGRP, TIOCSWINSZ,
};
use wasmos_abi::wire::WinSize;

use super::pty_tests::{TIOCGPTN_SEXT, ioctl_get, ioctl_set, ok_fd, open, openpty, read, revents, write};
use crate::fd::OpenFileKind;
use crate::mem::GuestMemExt;
use crate::signal::{KSigAction, SIGCONT, SIGHUP, SIGINT, SIGWINCH, SigPending, sig_bit};
use crate::syscall::SyscallHarness;
use crate::syscall::io::{sys_close, sys_ioctl};
use crate::syscall::seam::SyscallOutcome;

/// Catches the job-control signals so they stay pending where a test can see them.
fn catch_signals(h: &mut SyscallHarness) {
    if let Ok(p) = h.kernel.active_proc_mut() {
        for sig in [SIGINT, SIGWINCH, SIGHUP, SIGCONT] {
            let _ = p.sig_actions.set(sig, KSigAction { handler: 4, ..KSigAction::default() });
        }
    }
}

/// Pending signals of the test process, cleared.
fn take_pending(h: &mut SyscallHarness) -> u64 {
    h.kernel
        .active_proc_mut()
        .map(|p| std::mem::take(&mut p.sig_pending))
        .map_or(0, |p: SigPending| p.mask())
}

fn kind_of(h: &SyscallHarness, fd: i32) -> Option<OpenFileKind> {
    let ofd = h.kernel.active_proc().ok()?.fds.get(&fd)?.ofd_id;
    h.kernel.open_files.get(&ofd).map(|o| o.kind.clone())
}

/// Opens a pair whose slave the test process (pid 1, leader of session 1) takes as its
/// controlling terminal, as a shell started by node-pty does.
fn pty_as_ctty(h: &mut SyscallHarness) -> (i32, i32) {
    let m = ok_fd(open(h, "/dev/ptmx", O_RDWR | O_NOCTTY | O_NONBLOCK));
    assert_eq!(ioctl_set(h, m, wasmos_abi::linux::TIOCSPTLCK, 0), SyscallOutcome::ok(0));
    let n = ioctl_get(h, m, TIOCGPTN_SEXT).unwrap_or(-1);
    let s = ok_fd(open(h, &format!("/dev/pts/{n}"), O_RDWR | O_NONBLOCK));
    (m, s)
}

#[test]
fn a_session_leader_opening_a_slave_without_noctty_gets_its_controlling_terminal() {
    let mut h = SyscallHarness::new();
    let (_m0, s0, _) = openpty(&mut h, 0);
    // `O_NOCTTY` (openpty) leaves the session without one.
    assert_eq!(ioctl_get(&mut h, s0, TIOCGSID), Err(SyscallOutcome::err(Errno::Enotty)));
    assert_eq!(ioctl_get(&mut h, s0, TIOCGPGRP), Err(SyscallOutcome::err(Errno::Enotty)));

    let (m, s) = pty_as_ctty(&mut h);
    assert_eq!(h.kernel.ptys.ctty_of(1), Some(2));
    assert_eq!(ioctl_get(&mut h, s, TIOCGSID), Ok(1));
    assert_eq!(ioctl_get(&mut h, s, TIOCGPGRP), Ok(1));
    assert_eq!(ioctl_get(&mut h, m, TIOCGPGRP), Ok(1));
    // The other pair is not the controlling terminal.
    assert_eq!(ioctl_get(&mut h, s0, TIOCGSID), Err(SyscallOutcome::err(Errno::Enotty)));

    // `/dev/tty` is the controlling terminal.
    let t = ok_fd(open(&mut h, "/dev/tty", O_RDWR));
    assert!(matches!(kind_of(&h, t), Some(OpenFileKind::PtySlave(2))));

    // A session that has one does not take another, even without `O_NOCTTY`.
    let s0b = ok_fd(open(&mut h, "/dev/pts/1", O_RDWR));
    assert_eq!(ioctl_get(&mut h, s0b, TIOCGSID), Err(SyscallOutcome::err(Errno::Enotty)));
    assert_eq!(h.call(|c| sys_ioctl(c, s0b, TIOCSCTTY, 0)), SyscallOutcome::err(Errno::Eperm));

    // `TIOCSPGRP` names a group of the session.
    assert_eq!(ioctl_set(&mut h, s, TIOCSPGRP, 77), SyscallOutcome::err(Errno::Eperm));
    assert_eq!(ioctl_set(&mut h, s, TIOCSPGRP, 1), SyscallOutcome::ok(0));
    assert_eq!(ioctl_set(&mut h, s0, TIOCSPGRP, 1), SyscallOutcome::err(Errno::Enotty));
}

#[test]
fn tiocnotty_and_tiocsctty_move_the_controlling_terminal() {
    let mut h = SyscallHarness::new();
    catch_signals(&mut h);
    let (_m, s) = pty_as_ctty(&mut h);
    let _ = take_pending(&mut h);
    assert_eq!(h.call(|c| sys_ioctl(c, s, TIOCNOTTY, 0)), SyscallOutcome::ok(0));
    assert_eq!(take_pending(&mut h), sig_bit(SIGHUP) | sig_bit(SIGCONT));
    assert_eq!(h.kernel.ptys.ctty_of(1), None);
    assert_eq!(h.call(|c| sys_ioctl(c, s, TIOCNOTTY, 0)), SyscallOutcome::err(Errno::Enotty));
    // Without one, `/dev/tty` falls back to the console.
    let t = ok_fd(open(&mut h, "/dev/tty", O_RDWR));
    assert!(matches!(kind_of(&h, t), Some(OpenFileKind::Tty)));

    assert_eq!(h.call(|c| sys_ioctl(c, s, TIOCSCTTY, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.kernel.ptys.ctty_of(1), Some(1));
    assert_eq!(h.call(|c| sys_ioctl(c, s, TIOCSCTTY, 0)), SyscallOutcome::ok(0));

    // Another session's terminal is taken only with `arg == 1`.
    if let Some(p) = h.kernel.ptys.get_mut(1) {
        p.term.session_sid = 40;
    }
    assert_eq!(h.call(|c| sys_ioctl(c, s, TIOCSCTTY, 0)), SyscallOutcome::err(Errno::Eperm));
    assert_eq!(h.call(|c| sys_ioctl(c, s, TIOCSCTTY, 1)), SyscallOutcome::ok(0));
    assert_eq!(h.kernel.ptys.ctty_of(1), Some(1));

    // A process that does not lead its session cannot take one.
    assert_eq!(h.call(|c| sys_ioctl(c, s, TIOCNOTTY, 0)), SyscallOutcome::ok(0));
    if let Ok(p) = h.kernel.active_proc_mut() {
        p.sid = 99;
    }
    assert_eq!(h.call(|c| sys_ioctl(c, s, TIOCSCTTY, 0)), SyscallOutcome::err(Errno::Eperm));
}

#[test]
fn isig_characters_and_window_size_signal_the_foreground_group() {
    let mut h = SyscallHarness::new();
    catch_signals(&mut h);
    let (m, s) = pty_as_ctty(&mut h);
    assert_eq!(write(&mut h, m, b"sleep 9\x03"), SyscallOutcome::ok(8));
    assert_eq!(take_pending(&mut h), sig_bit(SIGINT));
    assert_eq!(read(&mut h, m, 64), Ok(b"sleep 9^C\r\n".to_vec()));
    assert_eq!(read(&mut h, s, 64), Err(SyscallOutcome::err(Errno::Eagain)));

    let ws = WinSize { rows: 50, cols: 132, xpixel: 0, ypixel: 0 };
    let p = h.alloc(16);
    assert_eq!(h.mem.write_struct(p, &ws), Ok(()));
    assert_eq!(h.call(|c| sys_ioctl(c, m, TIOCSWINSZ, p)), SyscallOutcome::ok(0));
    assert_eq!(take_pending(&mut h), sig_bit(SIGWINCH));
    // Same size again: no signal.
    assert_eq!(h.call(|c| sys_ioctl(c, s, TIOCSWINSZ, p)), SyscallOutcome::ok(0));
    assert_eq!(take_pending(&mut h), 0);
    let q = h.alloc(16);
    assert_eq!(h.call(|c| sys_ioctl(c, s, TIOCGWINSZ, q)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_struct::<WinSize>(q), Ok(ws));

    // Without a controlling terminal there is no foreground group to signal.
    let (m2, _s2, _) = openpty(&mut h, O_NONBLOCK);
    assert_eq!(write(&mut h, m2, b"\x03"), SyscallOutcome::ok(1));
    assert_eq!(h.call(|c| sys_ioctl(c, m2, TIOCSWINSZ, p)), SyscallOutcome::ok(0));
    assert_eq!(take_pending(&mut h), 0);
}

#[test]
fn closing_the_master_hangs_up_the_slave_and_signals_the_session_leader() {
    let mut h = SyscallHarness::new();
    catch_signals(&mut h);
    let (m, s) = pty_as_ctty(&mut h);
    assert_eq!(write(&mut h, m, b"unread"), SyscallOutcome::ok(6));
    let _ = take_pending(&mut h);
    assert_eq!(h.call(|c| sys_close(c, m)), SyscallOutcome::ok(0));
    assert_eq!(take_pending(&mut h), sig_bit(SIGHUP) | sig_bit(SIGCONT));
    assert_eq!(h.kernel.ptys.ctty_of(1), None);

    assert_eq!(revents(&h, s), POLLIN | POLLOUT | POLLERR | POLLHUP);
    assert_eq!(read(&mut h, s, 64), Ok(Vec::new()));
    assert_eq!(write(&mut h, s, b"x"), SyscallOutcome::err(Errno::Eio));
    assert_eq!(ioctl_get(&mut h, s, TIOCGWINSZ), Err(SyscallOutcome::err(Errno::Eio)));
    assert_eq!(ioctl_set(&mut h, s, TIOCSPGRP, 1), SyscallOutcome::err(Errno::Enotty));
    // The node is gone, so the slave cannot be opened again.
    assert_eq!(open(&mut h, "/dev/pts/1", O_RDWR), SyscallOutcome::err(Errno::Enoent));
    assert!(h.kernel.ptys.get(1).is_some());
    assert_eq!(h.call(|c| sys_close(c, s)), SyscallOutcome::ok(0));
    assert!(h.kernel.ptys.is_empty());
    assert_eq!(ok_fd(open(&mut h, "/dev/ptmx", O_RDWR)), m);
}

#[test]
fn a_session_leader_exiting_hangs_up_its_foreground_group() {
    let mut h = SyscallHarness::new();
    catch_signals(&mut h);
    let (_m, _s) = pty_as_ctty(&mut h);
    let _ = take_pending(&mut h);
    h.kernel.pty_disassociate_session(1, true);
    assert_eq!(take_pending(&mut h), sig_bit(SIGHUP));
    assert_eq!(h.kernel.ptys.ctty_of(1), None);

    // A spawned child in a new session takes the slave its file actions opened.
    assert!(h.kernel.pty_acquire_ctty(1, 1, 1));
    assert!(!h.kernel.pty_acquire_ctty(1, 1, 1));
    assert_eq!(h.kernel.ptys.ctty_of(1), Some(1));
}

#[test]
fn ptmx_and_slave_descriptors_are_ordinary_open_file_descriptions() {
    let mut h = SyscallHarness::new();
    let (m, s, _) = openpty(&mut h, O_NONBLOCK);
    // What `fork` and `posix_spawn` do to the table: another reference to each description.
    let (m_ofd, s_ofd) = {
        let fds = h.kernel.active_proc().map(|p| p.fds.clone()).unwrap_or_default();
        (fds.get(&m).map(|e| e.ofd_id).unwrap_or(0), fds.get(&s).map(|e| e.ofd_id).unwrap_or(0))
    };
    assert_eq!(h.kernel.retain_ofd(m_ofd), Ok(()));
    assert_eq!(h.kernel.retain_ofd(s_ofd), Ok(()));
    assert_eq!(h.call(|c| sys_close(c, m)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, s)), SyscallOutcome::ok(0));
    assert!(h.kernel.ptys.get(1).is_some_and(|p| !p.hung_up() && p.slave_refs == 1));
    h.kernel.release_ofd(s_ofd);
    h.kernel.release_ofd(m_ofd);
    assert!(h.kernel.ptys.is_empty());
}
