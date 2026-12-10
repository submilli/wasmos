//! Deterministic async unit tests for off-thread bind-mount syscalls.

#![allow(clippy::panic)]

use std::sync::Arc;

use wasmos_abi::linux::{AT_FDCWD, O_CREAT, O_RDONLY, O_RDWR};
use wasmos_abi::wire::KStat;

use super::{HostOp, HostProbe};
use crate::mem::{GuestMem, GuestMemExt};
use crate::signal::{KSigAction, SIGUSR1};
use crate::syscall::fs::{
    sys_getdents64, sys_mkdirat, sys_newfstatat, sys_openat, sys_renameat, sys_unlinkat,
};
use crate::syscall::io::{sys_close, sys_read, sys_write};
use crate::syscall::{SyscallHarness, SyscallOutcome};

/// A host directory with `hello.txt` and `sub/`, probed.
fn host() -> Arc<HostProbe> {
    let probe = HostProbe::new();
    assert_eq!(probe.fs().write("hello.txt", b"hello-async"), Ok(()));
    assert_eq!(probe.fs().mkdir_all("sub"), Ok(()));
    probe
}

async fn run_async_syscall(
    h: &mut SyscallHarness,
    mut f: impl FnMut(&mut crate::syscall::SyscallCtx<'_>) -> SyscallOutcome,
) -> SyscallOutcome {
    crate::syscall::seam::begin_syscall(&mut h.kernel, h.tid);
    loop {
        let out = {
            let mut ctx = crate::syscall::SyscallCtx::new(
                &mut h.kernel,
                h.pid,
                h.tid,
                h.sp,
                &mut h.mem,
            );
            crate::syscall::seam::run_handler_step(&mut ctx, &mut f)
        };
        if out != SyscallOutcome::Block {
            return out;
        }
        let notify = Arc::clone(h.kernel.fs_async.wake_queue().notify_handle());
        h.kernel.flush_net_wakes();
        if !h.kernel.is_thread_runnable(h.tid) {
            notify.notified().await;
            h.kernel.flush_net_wakes();
        }
    }
}

#[tokio::test]
async fn bind_mount_syscalls_block_off_thread_survive_spurious_signal_and_close_is_zero_io() {
    let host = host();
    let mut h = SyscallHarness::new();
    h.kernel.vfs.add_bind_dir("/mnt", host.root(), false);

    // 1. Open bind file asynchronously -> returns Block then fd 3.
    let path_p = h.alloc_cstr("/mnt/hello.txt");
    let SyscallOutcome::Done(fd_i64) =
        run_async_syscall(&mut h, |c| sys_openat(c, AT_FDCWD, path_p, O_RDONLY, 0)).await
    else {
        panic!("expected open fd");
    };
    let fd = i32::try_from(fd_i64).unwrap_or(-1);
    assert!(fd >= 3);

    // 2. Arm read gate + caught SIGUSR1 handler; verify read blocks, spurious signal re-entry
    //    does NOT duplicate the host read, and releasing gate completes read cleanly.
    let gate = host.hold(|op, _| op.is_read());
    let _ = h.kernel.active_proc_mut().map(|p| {
        let _ = p.sig_actions.set(
            SIGUSR1,
            KSigAction {
                handler: 0x4000,
                flags: 0,
                restorer: 0,
                mask: 0,
            },
        );
    });
    let rbuf = h.alloc(32);
    crate::syscall::seam::begin_syscall(&mut h.kernel, h.tid);
    let step1 = {
        let mut ctx = crate::syscall::SyscallCtx::new(&mut h.kernel, h.pid, h.tid, h.sp, &mut h.mem);
        crate::syscall::seam::run_handler_step(&mut ctx, |c| sys_read(c, fd, rbuf, 16))
    };
    assert_eq!(step1, SyscallOutcome::Block);
    assert!(h.kernel.fs_async.has_active_waiters(|tid| tid == h.tid));

    // Wait until the blocking pool thread reaches the host read.
    while !gate.entered() {
        tokio::task::yield_now().await;
    }

    // Spurious wakeup via SIGUSR1 while disk read is still in flight must stay Blocked and NOT
    // start a second host read.
    h.kernel.send_signal_to_tid(h.tid, SIGUSR1);
    let step2 = {
        let mut ctx = crate::syscall::SyscallCtx::new(&mut h.kernel, h.pid, h.tid, h.sp, &mut h.mem);
        crate::syscall::seam::run_handler_step(&mut ctx, |c| sys_read(c, fd, rbuf, 16))
    };
    assert_eq!(step2, SyscallOutcome::Block);
    assert_eq!(host.count(|op, _| op.is_read()), 1);

    // Release gate and wait for completion wakeup via NetWakeQueue.
    let notify = Arc::clone(h.kernel.fs_async.wake_queue().notify_handle());
    gate.release();
    h.kernel.flush_net_wakes();
    while !h.kernel.is_thread_runnable(h.tid) {
        notify.notified().await;
        h.kernel.flush_net_wakes();
    }
    let step3 = {
        let mut ctx = crate::syscall::SyscallCtx::new(&mut h.kernel, h.pid, h.tid, h.sp, &mut h.mem);
        crate::syscall::seam::run_handler_step(&mut ctx, |c| sys_read(c, fd, rbuf, 16))
    };
    assert_eq!(step3, SyscallOutcome::ok(11));
    assert_eq!(h.mem.read_bytes(rbuf, 11), Ok(b"hello-async".to_vec()));
    assert!(!h.kernel.fs_async.has_active_waiters(|_| true));
    host.reset();
    assert_eq!(
        host.count(|op, path| matches!(op, HostOp::OpenFile(_)) && path == "hello.txt"),
        1,
        "the descriptor holds the file it opened: a read does not open it again"
    );

    // 3. close(fd) on a bind-mounted file asks nothing of the host.
    let calls_before_close = host.calls();
    assert_eq!(h.call(|c| sys_close(c, fd)), SyscallOutcome::ok(0));
    assert_eq!(host.calls(), calls_before_close, "close(fd) must not call the host");

    // 4. Write, stat, readdir, mkdir, rename, unlink, and bind-escape back to overlay.
    let new_p = h.alloc_cstr("/mnt/created.txt");
    let ren_p = h.alloc_cstr("/mnt/renamed.txt");
    let dir_p = h.alloc_cstr("/mnt/newdir");
    let mnt_p = h.alloc_cstr("/mnt");
    let wbuf = h.alloc(16);
    assert_eq!(h.mem.write_bytes(wbuf, b"payload"), Ok(()));
    let SyscallOutcome::Done(wfd_i64) =
        run_async_syscall(&mut h, |c| sys_openat(c, AT_FDCWD, new_p, O_CREAT | O_RDWR, 0o644)).await
    else {
        panic!("expected created fd");
    };
    let wfd = i32::try_from(wfd_i64).unwrap_or(-1);
    assert_eq!(
        run_async_syscall(&mut h, |c| sys_write(c, wfd, wbuf, 7)).await,
        SyscallOutcome::ok(7)
    );
    assert_eq!(h.call(|c| sys_close(c, wfd)), SyscallOutcome::ok(0));

    let st_buf = h.alloc(128);
    assert_eq!(
        run_async_syscall(&mut h, |c| sys_newfstatat(c, AT_FDCWD, new_p, st_buf, 0)).await,
        SyscallOutcome::ok(0)
    );
    assert_eq!(h.mem.read_struct::<KStat>(st_buf).map(|s| s.size), Ok(7));
    assert_eq!(
        run_async_syscall(&mut h, |c| sys_mkdirat(c, AT_FDCWD, dir_p, 0o755)).await,
        SyscallOutcome::ok(0)
    );
    assert_eq!(
        run_async_syscall(&mut h, |c| sys_renameat(c, AT_FDCWD, new_p, AT_FDCWD, ren_p)).await,
        SyscallOutcome::ok(0)
    );
    let SyscallOutcome::Done(dfd_i64) =
        run_async_syscall(&mut h, |c| sys_openat(c, AT_FDCWD, mnt_p, O_RDONLY, 0)).await
    else {
        panic!("expected dir fd");
    };
    let dfd = i32::try_from(dfd_i64).unwrap_or(-1);
    let dent_buf = h.alloc(512);
    assert!(matches!(
        run_async_syscall(&mut h, |c| sys_getdents64(c, dfd, dent_buf, 512)).await,
        SyscallOutcome::Done(n) if n > 0
    ));
    assert_eq!(h.call(|c| sys_close(c, dfd)), SyscallOutcome::ok(0));
    assert_eq!(host.fs().read("renamed.txt"), Some(b"payload".to_vec()));
    assert_eq!(host.fs().list(""), ["hello.txt", "newdir", "renamed.txt", "sub"]);
    assert_eq!(
        run_async_syscall(&mut h, |c| sys_unlinkat(c, AT_FDCWD, ren_p, 0)).await,
        SyscallOutcome::ok(0)
    );
    assert!(!host.fs().exists("renamed.txt"));

    // 5. Path escaping out of bind mount back into OverlayTmpFs (`/mnt/sub/../../overlay_etc/ok.txt`).
    assert_eq!(h.kernel.vfs.mkdir("/overlay_etc", 0o755), Ok(()));
    assert_eq!(
        h.kernel.vfs.ensure_file("/overlay_etc/ok.txt", 0o644, true, false),
        Ok(())
    );
    let esc_p = h.alloc_cstr("/mnt/sub/../../overlay_etc/ok.txt");
    assert_eq!(
        run_async_syscall(&mut h, |c| sys_newfstatat(c, AT_FDCWD, esc_p, st_buf, 0)).await,
        SyscallOutcome::ok(0)
    );
}
