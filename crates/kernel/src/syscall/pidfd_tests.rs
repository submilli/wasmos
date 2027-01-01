//! Unit tests for `pidfd_open`, `pidfd_send_signal`, `pidfd_getfd`, `waitid(P_PIDFD)`,
//! `poll`/`epoll` readiness, `/proc` fd/fdinfo, and `CLONE_PIDFD` validation.

#![allow(clippy::panic)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AT_FDCWD, CLONE_PIDFD, EPOLL_CTL_ADD, EPOLLET, F_GETFD, F_GETFL, F_SETFL, FD_CLOEXEC,
    O_CLOEXEC, O_CREAT, O_NONBLOCK, O_RDONLY, O_RDWR, P_PIDFD, PIDFD_NONBLOCK, POLLIN,
    RLIMIT_NOFILE, S_IFMT, S_IFREG, WCONTINUED, WEXITED, WNOHANG, WNOWAIT, WSTOPPED,
};
use wasmos_abi::signal::{
    CLD_CONTINUED, CLD_EXITED, CLD_STOPPED, SI_QUEUE, SI_TKILL, SIGCHLD, SIGCONT, SIGSTOP,
    SIGUSR1, SigInfo,
};
use wasmos_abi::syscalls::nr;
use wasmos_abi::wire::{EpollEvent, KStat, PollFd};

use crate::mem::{GuestMem, GuestMemExt};
use crate::signal::sig_bit;
use crate::state::ThreadEntry;
use crate::state::tests::insert_test_proc_and_thread;
use crate::syscall::harness::SyscallHarness;
use crate::syscall::seam::SyscallOutcome;

fn arg(v: i32) -> u64 {
    u64::from_ne_bytes(i64::from(v).to_ne_bytes())
}

fn ok_fd(out: SyscallOutcome) -> i32 {
    match out {
        SyscallOutcome::Done(fd) if fd >= 0 => i32::try_from(fd).unwrap_or(-1),
        other => panic!("expected fd, got {other:?}"),
    }
}

fn spawn_test_child(h: &mut SyscallHarness, cpid: i32) {
    insert_test_proc_and_thread(&mut h.kernel, cpid, cpid, 0x2_0000);
    if let Some(c) = h.kernel.processes.get_mut(&cpid) {
        c.ppid = h.pid;
    }
}

fn read_proc(h: &mut SyscallHarness, path: &str) -> String {
    let p = h.alloc_cstr(path);
    let fd = ok_fd(h.step_nr(nr::OPENAT, &[arg(AT_FDCWD), p, arg(O_RDONLY | O_CLOEXEC), 0]));
    let buf = h.alloc(4096);
    let SyscallOutcome::Done(n) = h.step_nr(nr::READ, &[arg(fd), buf, 4096]) else {
        panic!("read {path} failed");
    };
    assert_eq!(h.step_nr(nr::CLOSE, &[arg(fd)]), SyscallOutcome::ok(0));
    let bytes = h.mem.read_bytes(buf, u64::try_from(n).unwrap_or(0)).unwrap_or_default();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[test]
fn pidfd_open_validates_pid_flags_rlimit_and_sets_cloexec_and_proc_metadata() {
    let mut h = SyscallHarness::new();
    assert_eq!(h.step_nr(nr::PIDFD_OPEN, &[0, 0]), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.step_nr(nr::PIDFD_OPEN, &[arg(-5), 0]), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.step_nr(nr::PIDFD_OPEN, &[1, 1]), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.step_nr(nr::PIDFD_OPEN, &[99, 0]), SyscallOutcome::err(Errno::Esrch));

    // Non-group-leader thread returns `EINVAL`.
    h.kernel.threads.insert(7, ThreadEntry::new(7, 1, 0x2_0000));
    if let Some(p) = h.kernel.processes.get_mut(&1) {
        p.threads.push(7);
    }
    assert_eq!(h.step_nr(nr::PIDFD_OPEN, &[7, 0]), SyscallOutcome::err(Errno::Einval));

    spawn_test_child(&mut h, 2);
    let fd = ok_fd(h.step_nr(nr::PIDFD_OPEN, &[2, arg(PIDFD_NONBLOCK)]));
    assert_eq!(h.step_nr(nr::FCNTL, &[arg(fd), arg(F_GETFD), 0]), SyscallOutcome::ok(i64::from(FD_CLOEXEC)));
    let SyscallOutcome::Done(fl) = h.step_nr(nr::FCNTL, &[arg(fd), arg(F_GETFL), 0]) else {
        panic!("F_GETFL failed");
    };
    assert_ne!(fl & i64::from(O_NONBLOCK), 0);

    // Unsupported stream I/O and valid `fstat` / `/proc/self/fd` / `/proc/self/fdinfo`.
    let buf = h.alloc(128);
    assert_eq!(h.step_nr(nr::READ, &[arg(fd), buf, 8]), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.step_nr(nr::WRITE, &[arg(fd), buf, 8]), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.step_nr(nr::LSEEK, &[arg(fd), 0, 0]), SyscallOutcome::err(Errno::Espipe));
    assert_eq!(h.step_nr(nr::FSTAT, &[arg(fd), buf]), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_struct::<KStat>(buf).map(|s| s.mode & S_IFMT), Ok(S_IFREG));

    let link_path = h.alloc_cstr(&format!("/proc/self/fd/{fd}"));
    let SyscallOutcome::Done(n) = h.step_nr(nr::READLINKAT, &[arg(AT_FDCWD), link_path, buf, 128]) else {
        panic!("readlinkat failed");
    };
    assert_eq!(h.mem.read_bytes(buf, u64::try_from(n).unwrap_or(0)), Ok(b"anon_inode:[pidfd]".to_vec()));
    let info = read_proc(&mut h, &format!("/proc/self/fdinfo/{fd}"));
    assert!(info.contains("Pid:\t2\nNSpid:\t2\n"), "{info}");

    // `RLIMIT_NOFILE` exhaustion returns `EMFILE` for `pidfd_open` and `CLONE_PIDFD`.
    if let Some(p) = h.kernel.processes.get_mut(&1) {
        p.rlimits = p.rlimits.with(RLIMIT_NOFILE, (4, 4));
    }
    assert_eq!(h.step_nr(nr::PIDFD_OPEN, &[2, 0]), SyscallOutcome::err(Errno::Emfile));
    let slot = h.alloc(8);
    assert_eq!(
        h.step_nr(nr::CLONE, &[CLONE_PIDFD | u64::from(SIGCHLD), 0, slot, 0, 0]),
        SyscallOutcome::err(Errno::Emfile)
    );
    assert_eq!(h.step_nr(nr::CLOSE, &[arg(fd)]), SyscallOutcome::ok(0));
}

#[test]
fn pidfd_becomes_readable_on_exit_for_ppoll_epoll_and_zombie_open() {
    let mut h = SyscallHarness::new();
    spawn_test_child(&mut h, 2);
    let pfd = ok_fd(h.step_nr(nr::PIDFD_OPEN, &[2, 0]));

    // Edge-triggered epoll on live pidfd is not ready yet.
    let ep = ok_fd(h.step_nr(nr::EPOLL_CREATE1, &[0]));
    let ev_in = h.alloc(16);
    let ev_out = h.alloc(16);
    assert_eq!(
        h.mem.write_struct(ev_in, &EpollEvent { events: POLLIN | EPOLLET, data: 0xbeef }),
        Ok(())
    );
    assert_eq!(h.step_nr(nr::EPOLL_CTL, &[arg(ep), arg(EPOLL_CTL_ADD), arg(pfd), ev_in]), SyscallOutcome::ok(0));
    assert_eq!(h.step_nr(nr::EPOLL_PWAIT, &[arg(ep), ev_out, 1, 0, 0, 8]), SyscallOutcome::ok(0));

    // Blocking `ppoll` wakes immediately when child 2 retires.
    let poll_ptr = h.alloc(16);
    let pollin_i16 = i16::try_from(POLLIN).unwrap_or(1);
    assert_eq!(h.mem.write_struct(poll_ptr, &PollFd { fd: pfd, events: pollin_i16, revents: 0 }), Ok(()));
    let out = h.run_fn_with_wakeup(
        |c| crate::syscall::poll::sys_ppoll(c, poll_ptr, 1, 0, 0, 8),
        |k, _m| {
            assert!(k.retire_process(2, 5 << 8));
        },
    );
    assert_eq!(out, SyscallOutcome::ok(1));
    assert_eq!(h.mem.read_struct::<PollFd>(poll_ptr).map(|p| p.revents), Ok(pollin_i16));

    // The epoll instance also recorded the edge wakeup.
    assert_eq!(h.step_nr(nr::EPOLL_PWAIT, &[arg(ep), ev_out, 1, 0, 0, 8]), SyscallOutcome::ok(1));
    assert_eq!(
        h.mem.read_struct::<EpollEvent>(ev_out).map(|e| (e.events, e.data)),
        Ok((POLLIN, 0xbeef))
    );

    // Opening a pidfd for an already-exited zombie succeeds and is immediately readable.
    let zfd = ok_fd(h.step_nr(nr::PIDFD_OPEN, &[2, 0]));
    assert_eq!(h.mem.write_struct(poll_ptr, &PollFd { fd: zfd, events: pollin_i16, revents: 0 }), Ok(()));
    let zero_ts = h.alloc(16);
    assert_eq!(h.step_nr(nr::PPOLL, &[poll_ptr, 1, zero_ts, 0, 8]), SyscallOutcome::ok(1));
    assert_eq!(h.mem.read_struct::<PollFd>(poll_ptr).map(|p| p.revents), Ok(pollin_i16));

    // Reaping child 2 leaves the pidfd readable and changes fdinfo `Pid:` to `-1`.
    let info_ptr = h.alloc(128);
    assert_eq!(h.step_nr(nr::WAITID, &[arg(P_PIDFD), arg(pfd), info_ptr, arg(WEXITED), 0]), SyscallOutcome::ok(0));
    assert_eq!(h.step_nr(nr::PPOLL, &[poll_ptr, 1, zero_ts, 0, 8]), SyscallOutcome::ok(1));
    let fdinfo = read_proc(&mut h, &format!("/proc/self/fdinfo/{pfd}"));
    assert!(fdinfo.contains("Pid:\t-1\n"), "{fdinfo}");
    assert_eq!(h.step_nr(nr::PIDFD_OPEN, &[2, 0]), SyscallOutcome::err(Errno::Esrch));
}

#[test]
fn pidfd_send_signal_validates_info_permissions_and_delivers_signals() {
    let mut h = SyscallHarness::new();
    spawn_test_child(&mut h, 2);
    let pfd = ok_fd(h.step_nr(nr::PIDFD_OPEN, &[2, 0]));
    let self_fd = ok_fd(h.step_nr(nr::PIDFD_OPEN, &[1, 0]));

    // Invalid flags, invalid fd, non-pidfd fd, invalid signal.
    assert_eq!(h.step_nr(nr::PIDFD_SEND_SIGNAL, &[arg(pfd), 0, 0, 1]), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.step_nr(nr::PIDFD_SEND_SIGNAL, &[99, 0, 0, 0]), SyscallOutcome::err(Errno::Ebadf));
    assert_eq!(h.step_nr(nr::PIDFD_SEND_SIGNAL, &[0, 0, 0, 0]), SyscallOutcome::err(Errno::Ebadf));
    assert_eq!(h.step_nr(nr::PIDFD_SEND_SIGNAL, &[arg(pfd), 65, 0, 0]), SyscallOutcome::err(Errno::Einval));

    // Signal 0 checks existence; default NULL info delivers `SI_USER`.
    assert_eq!(h.step_nr(nr::PIDFD_SEND_SIGNAL, &[arg(pfd), 0, 0, 0]), SyscallOutcome::ok(0));
    assert_eq!(h.step_nr(nr::PIDFD_SEND_SIGNAL, &[arg(pfd), i64::from(SIGUSR1) as u64, 0, 0]), SyscallOutcome::ok(0));
    let pending = h.kernel.processes.get(&2).map_or(0, |p| p.sig_pending.mask());
    assert_ne!(pending & sig_bit(SIGUSR1), 0);

    // Custom `siginfo_t`: mismatched `si_signo` -> `EINVAL`; spoofed `si_code >= 0` or `SI_TKILL`
    // to another process -> `EPERM` (allowed to self); `SI_QUEUE` -> succeeds.
    let info_ptr = h.alloc(128);
    let bad_sig = SigInfo { si_signo: 9, si_code: SI_QUEUE, ..SigInfo::default() };
    assert_eq!(h.mem.write_struct(info_ptr, &bad_sig), Ok(()));
    assert_eq!(
        h.step_nr(nr::PIDFD_SEND_SIGNAL, &[arg(pfd), i64::from(SIGUSR1) as u64, info_ptr, 0]),
        SyscallOutcome::err(Errno::Einval)
    );
    if let Some(t) = h.kernel.threads.get_mut(&1) {
        t.sig_blocked = sig_bit(SIGUSR1);
    }
    for code in [0, SI_TKILL] {
        let spoof = SigInfo { si_signo: i32::from(SIGUSR1), si_code: code, ..SigInfo::default() };
        assert_eq!(h.mem.write_struct(info_ptr, &spoof), Ok(()));
        assert_eq!(
            h.step_nr(nr::PIDFD_SEND_SIGNAL, &[arg(pfd), i64::from(SIGUSR1) as u64, info_ptr, 0]),
            SyscallOutcome::err(Errno::Eperm)
        );
        assert_eq!(
            h.step_nr(nr::PIDFD_SEND_SIGNAL, &[arg(self_fd), i64::from(SIGUSR1) as u64, info_ptr, 0]),
            SyscallOutcome::ok(0)
        );
    }
    let queued = SigInfo { si_signo: i32::from(SIGUSR1), si_code: SI_QUEUE, si_value: 0x1234, ..SigInfo::default() };
    assert_eq!(h.mem.write_struct(info_ptr, &queued), Ok(()));
    assert_eq!(
        h.step_nr(nr::PIDFD_SEND_SIGNAL, &[arg(pfd), i64::from(SIGUSR1) as u64, info_ptr, 0]),
        SyscallOutcome::ok(0)
    );
    assert_eq!(
        h.step_nr(nr::PIDFD_SEND_SIGNAL, &[arg(pfd), i64::from(SIGUSR1) as u64, 0x100, 0]),
        SyscallOutcome::err(Errno::Efault)
    );

    // Zombie still returns 0; after reap returns `ESRCH`.
    assert!(h.kernel.retire_process(2, 0));
    assert_eq!(h.step_nr(nr::PIDFD_SEND_SIGNAL, &[arg(pfd), 0, 0, 0]), SyscallOutcome::ok(0));
    h.kernel.zombies.remove(&2);
    assert_eq!(h.step_nr(nr::PIDFD_SEND_SIGNAL, &[arg(pfd), 0, 0, 0]), SyscallOutcome::err(Errno::Esrch));
}

#[test]
fn pidfd_getfd_duplicates_target_ofd_with_cloexec_and_reports_errors() {
    let mut h = SyscallHarness::new();
    spawn_test_child(&mut h, 2);
    let pfd = ok_fd(h.step_nr(nr::PIDFD_OPEN, &[2, 0]));

    // Child 2 opens a file and writes 5 bytes.
    h.pid = 2;
    h.tid = 2;
    let path = h.alloc_cstr("/tmp/shared_by_getfd");
    let cfd = ok_fd(h.step_nr(nr::OPENAT, &[arg(AT_FDCWD), path, arg(O_CREAT | O_RDWR), 0o644]));
    let data = h.alloc(8);
    assert_eq!(h.mem.write_bytes(data, b"hello"), Ok(()));
    assert_eq!(h.step_nr(nr::WRITE, &[arg(cfd), data, 5]), SyscallOutcome::ok(5));
    assert_eq!(h.step_nr(nr::LSEEK, &[arg(cfd), 0, 0]), SyscallOutcome::ok(0));

    // Parent 1 steals `cfd` via `pidfd_getfd`, gets `FD_CLOEXEC`, and shares the offset.
    h.pid = 1;
    h.tid = 1;
    assert_eq!(h.step_nr(nr::PIDFD_GETFD, &[arg(pfd), arg(cfd), 1]), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.step_nr(nr::PIDFD_GETFD, &[0, arg(cfd), 0]), SyscallOutcome::err(Errno::Ebadf));
    assert_eq!(h.step_nr(nr::PIDFD_GETFD, &[arg(pfd), 99, 0]), SyscallOutcome::err(Errno::Ebadf));

    let dup_fd = ok_fd(h.step_nr(nr::PIDFD_GETFD, &[arg(pfd), arg(cfd), 0]));
    assert_eq!(h.step_nr(nr::FCNTL, &[arg(dup_fd), arg(F_GETFD), 0]), SyscallOutcome::ok(i64::from(FD_CLOEXEC)));
    let buf = h.alloc(16);
    assert_eq!(h.step_nr(nr::READ, &[arg(dup_fd), buf, 2]), SyscallOutcome::ok(2));
    assert_eq!(h.mem.read_bytes(buf, 2), Ok(b"he".to_vec()));
    // Child's fd shares the same open file description, so reading from it continues at offset 2.
    h.pid = 2;
    h.tid = 2;
    assert_eq!(h.step_nr(nr::READ, &[arg(cfd), buf, 3]), SyscallOutcome::ok(3));
    assert_eq!(h.mem.read_bytes(buf, 3), Ok(b"llo".to_vec()));

    // After child exits: zombie -> `EBADF` (no open fds); reaped -> `ESRCH`.
    h.pid = 1;
    h.tid = 1;
    assert!(h.kernel.retire_process(2, 0));
    assert_eq!(h.step_nr(nr::PIDFD_GETFD, &[arg(pfd), arg(cfd), 0]), SyscallOutcome::err(Errno::Ebadf));
    h.kernel.zombies.remove(&2);
    assert_eq!(h.step_nr(nr::PIDFD_GETFD, &[arg(pfd), arg(cfd), 0]), SyscallOutcome::err(Errno::Esrch));
}

#[test]
fn waitid_p_pidfd_handles_nonblock_wnohang_stop_cont_exit_and_errors() {
    let mut h = SyscallHarness::new();
    let info_ptr = h.alloc(128);
    // Negative fd or non-pidfd -> `EINVAL`; closed fd -> `EBADF`.
    assert_eq!(h.step_nr(nr::WAITID, &[arg(P_PIDFD), arg(-1), info_ptr, arg(WEXITED), 0]), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.step_nr(nr::WAITID, &[arg(P_PIDFD), 0, info_ptr, arg(WEXITED), 0]), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.step_nr(nr::WAITID, &[arg(P_PIDFD), 99, info_ptr, arg(WEXITED), 0]), SyscallOutcome::err(Errno::Ebadf));

    // Pidfd of self (not a child) -> `ECHILD`.
    let self_fd = ok_fd(h.step_nr(nr::PIDFD_OPEN, &[1, 0]));
    assert_eq!(h.step_nr(nr::WAITID, &[arg(P_PIDFD), arg(self_fd), info_ptr, arg(WEXITED), 0]), SyscallOutcome::err(Errno::Echild));

    spawn_test_child(&mut h, 2);
    let nb_fd = ok_fd(h.step_nr(nr::PIDFD_OPEN, &[2, arg(PIDFD_NONBLOCK)]));
    // `PIDFD_NONBLOCK` without `WNOHANG` returns `EAGAIN`; with `WNOHANG` returns 0 + zeroed info.
    assert_eq!(h.step_nr(nr::WAITID, &[arg(P_PIDFD), arg(nb_fd), info_ptr, arg(WEXITED), 0]), SyscallOutcome::err(Errno::Eagain));
    assert_eq!(h.step_nr(nr::WAITID, &[arg(P_PIDFD), arg(nb_fd), info_ptr, arg(WEXITED | WNOHANG), 0]), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_struct::<SigInfo>(info_ptr).map(|s| (s.si_signo, s.si_pid)), Ok((0, 0)));

    // Stop and continue reporting through `P_PIDFD`.
    h.kernel.stop_process(2, SIGSTOP);
    assert_eq!(h.step_nr(nr::WAITID, &[arg(P_PIDFD), arg(nb_fd), info_ptr, arg(WSTOPPED), 0]), SyscallOutcome::ok(0));
    assert_eq!(
        h.mem.read_struct::<SigInfo>(info_ptr).map(|s| (s.si_signo, s.si_code, s.si_pid, s.si_status)),
        Ok((i32::from(SIGCHLD), CLD_STOPPED, 2, i32::from(SIGSTOP)))
    );
    h.kernel.send_signal_to_pid(2, SIGCONT);
    assert_eq!(h.step_nr(nr::WAITID, &[arg(P_PIDFD), arg(nb_fd), info_ptr, arg(WCONTINUED), 0]), SyscallOutcome::ok(0));
    assert_eq!(
        h.mem.read_struct::<SigInfo>(info_ptr).map(|s| (s.si_code, s.si_pid, s.si_status)),
        Ok((CLD_CONTINUED, 2, i32::from(SIGCONT)))
    );

    // Clearing `O_NONBLOCK` makes `waitid(P_PIDFD)` block until exit, then peek (`WNOWAIT`) and reap.
    assert_eq!(h.step_nr(nr::FCNTL, &[arg(nb_fd), arg(F_SETFL), 0]), SyscallOutcome::ok(0));
    let out = h.run_fn_with_wakeup(
        |c| crate::syscall::signal_ext::sys_waitid(c, P_PIDFD, nb_fd, info_ptr, WEXITED | WNOWAIT, 0),
        |k, _m| {
            assert!(k.retire_process(2, 19 << 8));
        },
    );
    assert_eq!(out, SyscallOutcome::ok(0));
    assert_eq!(
        h.mem.read_struct::<SigInfo>(info_ptr).map(|s| (s.si_code, s.si_pid, s.si_status)),
        Ok((CLD_EXITED, 2, 19))
    );
    assert!(h.kernel.zombies.contains_key(&2));
    assert_eq!(h.step_nr(nr::WAITID, &[arg(P_PIDFD), arg(nb_fd), info_ptr, arg(WEXITED), 0]), SyscallOutcome::ok(0));
    assert!(!h.kernel.zombies.contains_key(&2));
    assert_eq!(h.step_nr(nr::WAITID, &[arg(P_PIDFD), arg(nb_fd), info_ptr, arg(WEXITED), 0]), SyscallOutcome::err(Errno::Echild));
}
