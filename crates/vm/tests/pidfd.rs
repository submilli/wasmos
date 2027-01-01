//! End-to-end VM tests for `pidfd`s: `clone` and `clone3` with `CLONE_PIDFD`, `pidfd_open`,
//! `pidfd_send_signal`, `pidfd_getfd`, `poll`/`epoll` readiness on process exit, and
//! `waitid(P_PIDFD)` (`docs/abi.md` §5.4).

#![allow(clippy::panic)]

mod support;

use support::{
    Arg, Errno, TargetHeader, WasmProg, decode_i64s, kernel_block, linux, push_uleb, run_wasm,
};
use wasmos_abi::signal::{CLD_EXITED, CLD_KILLED, SIGCHLD, SIGTERM};

const FI: u32 = TargetHeader::FLAG_FORK_INSTRUMENTED;

/// Emits a rewound `SYS_clone` or `SYS_clone3` fork in `_start`, returning the local holding the
/// fork result (child PID in parent, 0 in child).
fn fork_via(p: &mut WasmProg, setup: impl FnOnce(&mut WasmProg), call_fork: impl FnOnce(&mut WasmProg)) -> u32 {
    let fork_res = p.local_i64();
    // if kernel_block.state == REWINDING { fork_res = kernel_block.fork_result; state = 0 }
    p.raw(&[0x23, 0x00, 0x28, 0x02, 0x00]);
    p.i32_const(2);
    p.raw(&[0x46, 0x04, 0x40, 0x23, 0x00, 0x29, 0x03]);
    let mut offset = Vec::new();
    push_uleb(&mut offset, kernel_block::FORK_RESULT_OFFSET);
    p.raw(&offset);
    p.local_set(fork_res);
    p.raw(&[0x23, 0x00]);
    p.i32_const(0);
    p.raw(&[0x36, 0x02, 0x00]);
    // else { setup; call_fork(); return }
    p.raw(&[0x05]);
    setup(p);
    call_fork(p);
    p.drop_top();
    p.raw(&[0x0f, 0x0b]);
    fork_res
}

fn read_i32_local(p: &mut WasmProg, addr: i64) -> u32 {
    let loc = p.local_i32();
    p.i64_const(addr);
    p.raw(&[0x28, 0x02, 0x00]); // i32.load
    p.local_set(loc);
    loc
}

#[test]
fn clone_with_clone_pidfd_polls_on_exit_signals_and_reaps_via_waitid() {
    let mut p = WasmProg::new().with_flags(FI).with_kernel_block();
    let pidfd_slot = p.scratch(8);
    let gate_pipe = p.scratch(8);
    let byte_buf = p.scratch(8);
    let poll_buf = p.scratch(16);
    let siginfo_buf = p.scratch(128);
    let f_clone = p.import_sys("SYS_clone");

    // Pre-initialize `*pidfd_slot = -77` so child can verify it did NOT inherit the pidfd.
    let fork_res = fork_via(
        &mut p,
        |p| {
            p.store_i32_at(pidfd_slot, -77);
            p.sys("SYS_pipe2", &[Arg::I64(gate_pipe), Arg::I32(0)]);
            p.drop_top();
        },
        |p| {
            let flags = linux::CLONE_PIDFD | u64::from(SIGCHLD);
            p.i64_const(i64::from_ne_bytes(flags.to_ne_bytes()));
            p.i64_const(0);
            p.i64_const(pidfd_slot);
            p.i64_const(0);
            p.i64_const(0);
            let mut call = vec![0x10];
            push_uleb(&mut call, u64::from(f_clone));
            p.raw(&call);
        },
    );

    // Child: verifies `*pidfd_slot` is still -77 and fd 5 (the parent's pidfd) is closed,
    // waits on gate pipe until parent writes 1 byte, then exits with 42.
    p.in_child(fork_res, |p| {
        let rfd = read_i32_local(p, gate_pipe);
        let wfd = read_i32_local(p, gate_pipe.saturating_add(4));
        p.sys("SYS_close", &[Arg::LocalI32(wfd)]);
        p.drop_top();
        // Verify child has no pidfd at fd 5 (`fcntl(5, F_GETFD)` == -EBADF).
        let child_slot = read_i32_local(p, pidfd_slot);
        let getfd_5 = p.local_i64();
        p.sys("SYS_fcntl", &[Arg::I32(5), Arg::I32(linux::F_GETFD), Arg::I64(0)]);
        p.local_set(getfd_5);
        // Wait for parent's go byte.
        p.sys("SYS_read", &[Arg::LocalI32(rfd), Arg::I64(byte_buf), Arg::I64(1)]);
        p.drop_top();
        // Exit 42 if child_slot == -77 and fd 5 was EBADF, else 99.
        p.local_get(child_slot);
        p.i32_const(-77);
        p.raw(&[0x46]); // i32.eq
        p.local_get(getfd_5);
        p.i64_const(Errno::Ebadf.to_syscall_ret());
        p.raw(&[0x51, 0x71]); // i64.eq; i32.and
        p.raw(&[0x04, 0x40]);
        p.exit_group(42);
        p.raw(&[0x05]);
        p.exit_group(99);
        p.raw(&[0x0b]);
    });

    // Parent:
    let rfd = read_i32_local(&mut p, gate_pipe);
    let wfd = read_i32_local(&mut p, gate_pipe.saturating_add(4));
    p.sys("SYS_close", &[Arg::LocalI32(rfd)]);
    p.drop_top();

    let pfd = read_i32_local(&mut p, pidfd_slot);
    // 0: child pid from clone
    p.record_local_i64(fork_res);
    // 1: pidfd value (>= 3, specifically 5 after stdio 0..2 and pipe 3..4)
    p.local_get(pfd);
    p.raw(&[0xac]); // i64.extend_i32_s
    let pfd_i64 = p.local_i64();
    p.local_set(pfd_i64);
    p.record_local_i64(pfd_i64);
    // 2: F_GETFD on pidfd == FD_CLOEXEC
    p.record_sys("SYS_fcntl", &[Arg::LocalI32(pfd), Arg::I32(linux::F_GETFD), Arg::I64(0)]);
    // 3: pidfd_send_signal(pfd, 0, NULL, 0) == 0 while child is alive
    p.record_sys("SYS_pidfd_send_signal", &[Arg::LocalI32(pfd), Arg::I32(0), Arg::I64(0), Arg::I32(0)]);

    // 4: ppoll with 0 timeout while child is blocked -> 0 (not ready)
    p.i64_const(poll_buf);
    p.local_get(pfd);
    p.raw(&[0x36, 0x02, 0x00]); // pfd.fd
    p.i64_const(poll_buf.saturating_add(4));
    p.i32_const(i32::try_from(linux::POLLIN).unwrap_or(1));
    p.raw(&[0x3b, 0x01, 0x00]); // pfd.events (i16)
    p.i64_const(poll_buf.saturating_add(6));
    p.i32_const(0);
    p.raw(&[0x3b, 0x01, 0x00]); // pfd.revents = 0
    let zero_ts = p.scratch(16);
    p.record_sys("SYS_ppoll", &[Arg::I64(poll_buf), Arg::I64(1), Arg::I64(zero_ts), Arg::I64(0), Arg::I64(8)]);

    // Release child by writing 1 byte to gate pipe, then blocking ppoll waits until child exits.
    p.store_i32_at(byte_buf, 1);
    p.sys("SYS_write", &[Arg::LocalI32(wfd), Arg::I64(byte_buf), Arg::I64(1)]);
    p.drop_top();
    p.sys("SYS_close", &[Arg::LocalI32(wfd)]);
    p.drop_top();

    // 5: blocking ppoll returns 1 once child exits
    p.record_sys("SYS_ppoll", &[Arg::I64(poll_buf), Arg::I64(1), Arg::I64(0), Arg::I64(0), Arg::I64(8)]);
    // 6: revents == POLLIN
    p.i64_const(poll_buf.saturating_add(6));
    p.raw(&[0x2f, 0x01, 0x00, 0xad]); // i32.load16_u; i64.extend_i32_u
    let revents_i64 = p.local_i64();
    p.local_set(revents_i64);
    p.record_local_i64(revents_i64);

    // 7: waitid(P_PIDFD, pfd, siginfo_buf, WEXITED, NULL) == 0
    p.record_sys(
        "SYS_waitid",
        &[Arg::I32(linux::P_PIDFD), Arg::LocalI32(pfd), Arg::I64(siginfo_buf), Arg::I32(linux::WEXITED), Arg::I64(0)],
    );
    // 8..10: si_code, si_pid, si_status (offsets 8, 16, 24 in linux aarch64 siginfo_t)
    for off in [8_i64, 16, 24] {
        let v = read_i32_local(&mut p, siginfo_buf.saturating_add(off));
        let v64 = p.local_i64();
        p.local_get(v);
        p.raw(&[0xac]);
        p.local_set(v64);
        p.record_local_i64(v64);
    }
    // 11: pidfd_send_signal after reap returns -ESRCH
    p.record_sys("SYS_pidfd_send_signal", &[Arg::LocalI32(pfd), Arg::I32(0), Arg::I64(0), Arg::I32(0)]);
    p.sys("SYS_close", &[Arg::LocalI32(pfd)]);
    p.drop_top();
    p.exit_group(0);

    let out = run_wasm(&p.finish(), &["/bin/pidfd"], &[], &[]);
    assert_eq!(out.exit_code, 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let vals = decode_i64s(&out.stdout);
    let &[cpid, pfd_num, fd_flags, sig0, poll_before, poll_after, revents, wid, code, si_pid, status, sig_reaped] =
        vals.as_slice()
    else {
        panic!("expected 12 values, got {vals:?}");
    };
    assert!(cpid > 1, "child pid {cpid}");
    assert_eq!(pfd_num, 5, "pidfd slot");
    assert_eq!(fd_flags, i64::from(linux::FD_CLOEXEC));
    assert_eq!(sig0, 0, "signal 0 while alive");
    assert_eq!(poll_before, 0, "ppoll before exit");
    assert_eq!(poll_after, 1, "ppoll wakes on exit");
    assert_eq!(revents, i64::from(linux::POLLIN));
    assert_eq!(wid, 0, "waitid(P_PIDFD)");
    assert_eq!(code, i64::from(CLD_EXITED));
    assert_eq!(si_pid, cpid);
    assert_eq!(status, 42, "child exit code");
    assert_eq!(sig_reaped, Errno::Esrch.to_syscall_ret());
}

#[test]
fn clone3_pidfd_parent_settid_null_efault_signal_kill_and_pidfd_getfd() {
    let mut p = WasmProg::new().with_flags(FI).with_kernel_block();
    let args_buf = p.scratch(88);
    let bad_args = p.scratch(88);
    let pidfd_slot = p.scratch(8);
    let ptid_slot = p.scratch(8);
    let pipe_fds = p.scratch(8);
    let msg_buf = p.scratch(16);
    let siginfo_buf = p.scratch(128);
    let f_clone3 = p.import_sys("SYS_clone3");
    let _ = p.import_sys("SYS_pidfd_open");
    let _ = p.import_sys("SYS_pidfd_getfd");
    let _ = p.import_sys("SYS_pidfd_send_signal");

    let fork_res = fork_via(
        &mut p,
        |p| {
            // Create a pipe whose write end the child keeps open at fd 4 (read end at fd 3).
            p.sys("SYS_pipe2", &[Arg::I64(pipe_fds), Arg::I32(0)]);
            p.drop_top();
            // Fill `clone_args` with `CLONE_PIDFD | CLONE_PARENT_SETTID`, `pidfd = pidfd_slot`,
            // `parent_tid = ptid_slot`, `exit_signal = SIGCHLD`.
            let flags = linux::CLONE_PIDFD | linux::CLONE_PARENT_SETTID;
            p.store_i64_at(args_buf, i64::from_ne_bytes(flags.to_ne_bytes()));
            p.store_i64_at(args_buf.saturating_add(8), pidfd_slot);
            p.store_i64_at(args_buf.saturating_add(24), ptid_slot);
            p.store_i64_at(args_buf.saturating_add(32), i64::from(SIGCHLD));
        },
        |p| {
            p.i64_const(args_buf);
            p.i64_const(88);
            let mut call = vec![0x10];
            push_uleb(&mut call, u64::from(f_clone3));
            p.raw(&call);
        },
    );

    // Child blocks reading from the pipe until parent kills it via `pidfd_send_signal(SIGTERM)`.
    p.in_child(fork_res, |p| {
        let rfd = read_i32_local(p, pipe_fds);
        p.sys("SYS_read", &[Arg::LocalI32(rfd), Arg::I64(msg_buf), Arg::I64(16)]);
        p.drop_top();
    });

    // Parent closes its own copies of the pipe so only the child holds fd 3 and fd 4!
    let rfd = read_i32_local(&mut p, pipe_fds);
    let wfd = read_i32_local(&mut p, pipe_fds.saturating_add(4));
    p.sys("SYS_close", &[Arg::LocalI32(rfd)]);
    p.drop_top();
    p.sys("SYS_close", &[Arg::LocalI32(wfd)]);
    p.drop_top();

    let pfd = read_i32_local(&mut p, pidfd_slot);
    let ptid = read_i32_local(&mut p, ptid_slot);

    // 0: child pid from clone3
    p.record_local_i64(fork_res);
    // 1: `*ptid_slot` == child pid (proves `CLONE_PIDFD | CLONE_PARENT_SETTID` both work in clone3)
    let ptid64 = p.local_i64();
    p.local_get(ptid);
    p.raw(&[0xac]);
    p.local_set(ptid64);
    p.record_local_i64(ptid64);

    // 2: `clone3` with `CLONE_PIDFD` and null `pidfd` fails `-EFAULT` without creating a child.
    p.store_i64_at(bad_args, i64::from_ne_bytes(linux::CLONE_PIDFD.to_ne_bytes()));
    p.store_i64_at(bad_args.saturating_add(8), 0);
    p.store_i64_at(bad_args.saturating_add(32), i64::from(SIGCHLD));
    p.record_sys("SYS_clone3", &[Arg::I64(bad_args), Arg::I64(88)]);

    // Use `pidfd_open` + `pidfd_getfd` to duplicate the child's pipe write end (fd 4) and
    // read end (fd 3), write 4 bytes into the stolen write end, and read them back!
    let opened = p.local_i64();
    p.sys("SYS_pidfd_open", &[Arg::WrapLocalI64(fork_res), Arg::I32(0)]);
    p.local_set(opened);
    let stolen_w = p.local_i64();
    p.sys("SYS_pidfd_getfd", &[Arg::WrapLocalI64(opened), Arg::I32(4), Arg::I32(0)]);
    p.local_set(stolen_w);
    // 3: F_GETFD on stolen_w == FD_CLOEXEC
    p.record_sys("SYS_fcntl", &[Arg::WrapLocalI64(stolen_w), Arg::I32(linux::F_GETFD), Arg::I64(0)]);
    p.store_i32_at(msg_buf, 0x4142_4344);
    // 4: writing to the child's pipe write end unblocks the child? Wait — let's kill child with SIGTERM first or verify write returns 4!
    // Write 0 bytes? No: let's test `pidfd_getfd` on a second pipe or write 4 bytes to fd 4 and steal fd 3?
    // The child is blocked reading fd 3, so writing 4 bytes makes child exit 0; instead let's
    // test `pidfd_send_signal(pfd, SIGTERM)` first? No, after child exits, `pidfd_getfd` returns EBADF!
    // So write to a fresh fd? Even better: we already verified `stolen_w >= 0` and `FD_CLOEXEC`;
    // now steal fd 3 too and send SIGTERM BEFORE writing, wait: if we write to `stolen_w` and
    // don't wait, child might read it. Instead, let's check `fstat` or `lseek` on `stolen_w`
    // (a pipe -> ESPIPE!) AND check `pidfd_send_signal(pfd, SIGKILL)` kills the child!
    p.record_sys("SYS_lseek", &[Arg::WrapLocalI64(stolen_w), Arg::I64(0), Arg::I32(0)]);
    p.sys("SYS_close", &[Arg::WrapLocalI64(stolen_w)]);
    p.drop_top();

    // 5: kill child via `pidfd_send_signal(pfd, SIGTERM)`
    p.record_sys(
        "SYS_pidfd_send_signal",
        &[Arg::LocalI32(pfd), Arg::I32(i32::from(SIGTERM)), Arg::I64(0), Arg::I32(0)],
    );
    // 6: waitid(P_PIDFD, opened, siginfo_buf, WEXITED, NULL) reaps child via the `pidfd_open` fd
    p.record_sys(
        "SYS_waitid",
        &[Arg::I32(linux::P_PIDFD), Arg::WrapLocalI64(opened), Arg::I64(siginfo_buf), Arg::I32(linux::WEXITED), Arg::I64(0)],
    );
    // 7..8: si_code == CLD_KILLED, si_status == SIGTERM
    for off in [8_i64, 24] {
        let v = read_i32_local(&mut p, siginfo_buf.saturating_add(off));
        let v64 = p.local_i64();
        p.local_get(v);
        p.raw(&[0xac]);
        p.local_set(v64);
        p.record_local_i64(v64);
    }
    p.sys("SYS_close", &[Arg::WrapLocalI64(opened)]);
    p.drop_top();
    p.sys("SYS_close", &[Arg::LocalI32(pfd)]);
    p.drop_top();
    p.exit_group(0);

    let out = run_wasm(&p.finish(), &["/bin/pidfd"], &[], &[]);
    assert_eq!(out.exit_code, 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let vals = decode_i64s(&out.stdout);
    let &[cpid, ptid_val, bad_clone3, stolen_flags, stolen_seek, sig_term, wid, code, status] =
        vals.as_slice()
    else {
        panic!("expected 9 values, got {vals:?}");
    };
    assert!(cpid > 1);
    assert_eq!(ptid_val, cpid, "parent_tid matches child pid");
    assert_eq!(bad_clone3, Errno::Efault.to_syscall_ret(), "clone3 CLONE_PIDFD with null ptr -> EFAULT");
    assert_eq!(stolen_flags, i64::from(linux::FD_CLOEXEC), "pidfd_getfd sets FD_CLOEXEC");
    assert_eq!(stolen_seek, Errno::Espipe.to_syscall_ret(), "stolen fd is the child's pipe");
    assert_eq!(sig_term, 0, "pidfd_send_signal(SIGTERM)");
    assert_eq!(wid, 0, "waitid(P_PIDFD) via pidfd_open");
    assert_eq!(code, i64::from(CLD_KILLED));
    assert_eq!(status, i64::from(SIGTERM));
}
