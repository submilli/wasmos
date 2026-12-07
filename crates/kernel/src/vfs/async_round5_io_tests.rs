//! Regression tests for Round 5 `munmap`, `pwrite64`/`pwritev` `SIGSTOP`+`SIGCONT`,
//! `pinned_ofd` cleanup across FD/spawn actions, and `ftruncate` `O_RDONLY` (`EINVAL`).

#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AT_EMPTY_PATH, AT_FDCWD, F_SETLKW, F_WRLCK, MAP_FIXED, MAP_SHARED, O_DIRECTORY, O_RDONLY,
    O_RDWR, PROT_READ, PROT_WRITE, SEEK_END,
};
use wasmos_abi::spawn::{SPAWN_ACTION_FCHDIR, SpawnAction, SpawnArgs};
use wasmos_abi::wire::{Flock, IoVec, KStat};

use super::async_round2_tests::{
    Gate, Round2MockFs, add_sibling_thread, finish_tid, run_async_tid, step_tid,
};
use super::{BaseImage, Vfs};
use crate::mem::{GuestMem, GuestMemExt};
use crate::signal::{SIGCONT, SIGKILL, SIGSTOP};
use crate::syscall::SyscallHarness;
use crate::syscall::fs::{
    sys_faccessat, sys_fchdir, sys_fchmod, sys_fstat, sys_ftruncate, sys_newfstatat, sys_openat,
    sys_statx,
};
use crate::syscall::io::{sys_fcntl, sys_pwrite64, sys_pwritev};
use crate::syscall::mm::{sys_mmap, sys_msync, sys_munmap, take_bind_shared_mmap_teardown};
use crate::syscall::seam::{SyscallControl, SyscallOutcome, begin_syscall};
use crate::syscall::spawn_async::sys_spawn_async;

#[tokio::test]
async fn munmap_map_fixed_remunmap_race_does_not_free_second_unmapping_vma() {
    let mock = Round2MockFs::new();
    mock.put_file("/host/m1.bin", &vec![0x11_u8; 65_536]);
    mock.put_file("/host/m2.bin", &vec![0x22_u8; 65_536]);

    let mut h = SyscallHarness::new();
    add_sibling_thread(&mut h, 2);
    assert!(h.mem.grow_pages(8).is_ok());
    let budget = Arc::clone(&h.kernel.budget);
    h.kernel.vfs = Vfs::with_host_fs(&BaseImage::new(), budget, mock.clone());
    h.kernel
        .vfs
        .add_bind_mount("/mnt", PathBuf::from("/host"), false);

    let p1 = h.alloc_cstr("/mnt/m1.bin");
    let p2 = h.alloc_cstr("/mnt/m2.bin");
    let SyscallOutcome::Done(fd1) =
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, p1, O_RDWR, 0)).await
    else {
        panic!("open m1");
    };
    let SyscallOutcome::Done(fd2) =
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, p2, O_RDWR, 0)).await
    else {
        panic!("open m2");
    };
    let (fd1_i32, fd2_i32) = (i32::try_from(fd1).unwrap_or(-1), i32::try_from(fd2).unwrap_or(-1));

    let base = match run_async_tid(&mut h, 1, 1, |c| {
        sys_mmap(c, 0, 65_536, PROT_READ | PROT_WRITE, MAP_SHARED, fd1_i32, 0)
    })
    .await
    {
        SyscallOutcome::Done(a) => u64::try_from(a).unwrap_or(0),
        SyscallOutcome::Control(SyscallControl::GrowMemory { delta_pages }) => {
            assert!(h.mem.grow_pages(delta_pages).is_ok());
            let SyscallOutcome::Done(a) = run_async_tid(&mut h, 1, 1, |c| {
                sys_mmap(c, 0, 65_536, PROT_READ | PROT_WRITE, MAP_SHARED, fd1_i32, 0)
            })
            .await
            else {
                panic!("mmap after grow");
            };
            u64::try_from(a).unwrap_or(0)
        }
        other => panic!("unexpected mmap: {other:?}"),
    };
    assert!(base > 0);

    let g1 = Gate::new();
    if let Ok(mut wg) = mock.write_gate.lock() {
        *wg = Some(Arc::clone(&g1));
    }
    begin_syscall(&mut h.kernel, 1);
    assert_eq!(step_tid(&mut h, 1, 1, |c| sys_munmap(c, base, 65_536)), SyscallOutcome::Block);
    while !g1.entered.load(Ordering::Acquire) {
        tokio::task::yield_now().await;
    }

    if let Ok(mut wg) = mock.write_gate.lock() {
        *wg = None;
    }
    assert_eq!(
        run_async_tid(&mut h, 1, 2, |c| {
            sys_mmap(c, base, 65_536, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd2_i32, 0)
        })
        .await,
        SyscallOutcome::Done(i64::try_from(base).unwrap_or(0))
    );

    let g2 = Gate::new();
    if let Ok(mut wg) = mock.write_gate.lock() {
        *wg = Some(Arc::clone(&g2));
    }
    begin_syscall(&mut h.kernel, 2);
    assert_eq!(step_tid(&mut h, 1, 2, |c| sys_munmap(c, base, 65_536)), SyscallOutcome::Block);
    while !g2.entered.load(Ordering::Acquire) {
        tokio::task::yield_now().await;
    }

    g1.release();
    assert_eq!(
        finish_tid(&mut h, 1, 1, |c| sys_munmap(c, base, 65_536)).await,
        SyscallOutcome::ok(0)
    );
    let proc_entry = h.kernel.processes.get(&1);
    assert_eq!(proc_entry.and_then(|p| p.mm.unmapping_ranges().get(&base)).copied(), Some(65_536));
    assert_eq!(proc_entry.and_then(|p| p.mm.vma_at(base)), None);

    g2.release();
    assert_eq!(
        finish_tid(&mut h, 1, 2, |c| sys_munmap(c, base, 65_536)).await,
        SyscallOutcome::ok(0)
    );
    assert_eq!(h.kernel.processes.get(&1).and_then(|p| p.mm.unmapping_ranges().get(&base)), None);
}

#[tokio::test]
async fn pwrite64_and_pwritev_preserve_partial_progress_across_sigstop_sigcont() {
    let mock = Round2MockFs::new();
    mock.put_file("/host/pw.bin", b"");
    mock.put_file("/host/pv.bin", b"");

    let mut h = SyscallHarness::new();
    assert!(h.mem.grow_pages(4).is_ok());
    let budget = Arc::clone(&h.kernel.budget);
    h.kernel.vfs = Vfs::with_host_fs(&BaseImage::new(), budget, mock.clone());
    h.kernel
        .vfs
        .add_bind_mount("/mnt", PathBuf::from("/host"), false);

    let p_pw = h.alloc_cstr("/mnt/pw.bin");
    let p_pv = h.alloc_cstr("/mnt/pv.bin");
    let SyscallOutcome::Done(fd_pw) =
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, p_pw, O_RDWR, 0)).await
    else {
        panic!("open pw");
    };
    let SyscallOutcome::Done(fd_pv) =
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, p_pv, O_RDWR, 0)).await
    else {
        panic!("open pv");
    };
    let (fd_pw_i, fd_pv_i) = (i32::try_from(fd_pw).unwrap_or(-1), i32::try_from(fd_pv).unwrap_or(-1));

    let mut payload = vec![0xAA_u8; 65_536];
    payload.extend(vec![0xBB_u8; 32_768]);
    let buf_ptr = h.alloc(98_304);
    assert_eq!(h.mem.write_bytes(buf_ptr, &payload), Ok(()));

    begin_syscall(&mut h.kernel, 1);
    assert_eq!(
        step_tid(&mut h, 1, 1, |c| sys_pwrite64(c, fd_pw_i, buf_ptr, 98_304, 0)),
        SyscallOutcome::Block
    );
    while h
        .kernel
        .fs_async
        .peek_op(1)
        .and_then(|(_, s)| s.lock().ok().map(|g| g.is_some()))
        != Some(true)
    {
        tokio::task::yield_now().await;
    }
    h.kernel.send_signal_to_pid(1, SIGSTOP);
    assert_eq!(
        step_tid(&mut h, 1, 1, |c| sys_pwrite64(c, fd_pw_i, buf_ptr, 98_304, 0)),
        SyscallOutcome::Block
    );
    assert_eq!(h.kernel.processes.get(&1).map(|p| p.stopped), Some(true));
    h.kernel.send_signal_to_pid(1, SIGCONT);
    assert_eq!(
        finish_tid(&mut h, 1, 1, |c| sys_pwrite64(c, fd_pw_i, buf_ptr, 98_304, 0)).await,
        SyscallOutcome::ok(98_304)
    );
    assert_eq!(mock.get_file("/host/pw.bin").as_deref(), Some(payload.as_slice()));

    let iov0 = IoVec { iov_base: buf_ptr, iov_len: 65_536 };
    let iov1 = IoVec { iov_base: buf_ptr.saturating_add(65_536), iov_len: 32_768 };
    let iov_arr = h.alloc(32);
    assert_eq!(h.mem.write_struct(iov_arr, &iov0), Ok(()));
    assert_eq!(h.mem.write_struct(iov_arr.saturating_add(16), &iov1), Ok(()));

    begin_syscall(&mut h.kernel, 1);
    assert_eq!(
        step_tid(&mut h, 1, 1, |c| sys_pwritev(c, fd_pv_i, iov_arr, 2, 0)),
        SyscallOutcome::Block
    );
    while h
        .kernel
        .fs_async
        .peek_op(1)
        .and_then(|(_, s)| s.lock().ok().map(|g| g.is_some()))
        != Some(true)
    {
        tokio::task::yield_now().await;
    }
    h.kernel.send_signal_to_pid(1, SIGSTOP);
    assert_eq!(
        step_tid(&mut h, 1, 1, |c| sys_pwritev(c, fd_pv_i, iov_arr, 2, 0)),
        SyscallOutcome::Block
    );
    h.kernel.send_signal_to_pid(1, SIGCONT);
    assert_eq!(
        finish_tid(&mut h, 1, 1, |c| sys_pwritev(c, fd_pv_i, iov_arr, 2, 0)).await,
        SyscallOutcome::ok(98_304)
    );
    assert_eq!(mock.get_file("/host/pv.bin").as_deref(), Some(payload.as_slice()));
}

#[tokio::test]
async fn fd_ops_multi_fchdir_spawn_release_pinned_ofds_and_ftruncate_rejects_rdonly() {
    let mock = Round2MockFs::new();
    mock.put_file("/host/f.txt", b"ABCDEF");
    if let Ok(mut d) = mock.dirs.lock() {
        d.insert(PathBuf::from("/host/d1"));
        d.insert(PathBuf::from("/host/d2"));
    }

    let mut base = BaseImage::new();
    base.insert_file("/bin/noop", 0o755, b"\0asm\x01\0\0\0".to_vec());

    let mut h = SyscallHarness::new();
    let budget = Arc::clone(&h.kernel.budget);
    h.kernel.vfs = Vfs::with_host_fs(&base, budget, mock.clone());
    h.kernel
        .vfs
        .add_bind_mount("/mnt", PathBuf::from("/host"), false);

    let pf = h.alloc_cstr("/mnt/f.txt");
    let pd1 = h.alloc_cstr("/mnt/d1");
    let pd2 = h.alloc_cstr("/mnt/d2");
    let empty_s = h.alloc_cstr("");
    let st_buf = h.alloc(u64::try_from(KStat::BYTES).unwrap_or(128));
    let stx_buf = h.alloc(256);

    let SyscallOutcome::Done(ro_fd) =
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, pf, O_RDONLY, 0)).await
    else {
        panic!("open ro");
    };
    let ro_i = i32::try_from(ro_fd).unwrap_or(-1);
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_ftruncate(c, ro_i, 2)).await,
        SyscallOutcome::err(Errno::Einval)
    );
    assert_eq!(mock.get_file("/host/f.txt").as_deref(), Some(b"ABCDEF".as_slice()));

    assert_eq!(run_async_tid(&mut h, 1, 1, |c| sys_fstat(c, ro_i, st_buf)).await, SyscallOutcome::ok(0));
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_newfstatat(c, ro_i, empty_s, st_buf, AT_EMPTY_PATH)).await,
        SyscallOutcome::ok(0)
    );
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_statx(c, ro_i, empty_s, AT_EMPTY_PATH, stx_buf)).await,
        SyscallOutcome::ok(0)
    );
    assert_eq!(run_async_tid(&mut h, 1, 1, |c| sys_faccessat(c, AT_FDCWD, pf, 0, 0)).await, SyscallOutcome::ok(0));
    assert_eq!(run_async_tid(&mut h, 1, 1, |c| sys_fchmod(c, ro_i, 0o644)).await, SyscallOutcome::ok(0));
    assert_eq!(h.kernel.fs_async.pinned_ofd(1), None);

    let SyscallOutcome::Done(d1_fd) =
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, pd1, O_RDONLY | O_DIRECTORY, 0)).await
    else {
        panic!("open d1");
    };
    let SyscallOutcome::Done(d2_fd) =
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, pd2, O_RDONLY | O_DIRECTORY, 0)).await
    else {
        panic!("open d2");
    };
    let (d1_i, d2_i) = (i32::try_from(d1_fd).unwrap_or(-1), i32::try_from(d2_fd).unwrap_or(-1));
    assert_eq!(run_async_tid(&mut h, 1, 1, |c| sys_fchdir(c, d1_i)).await, SyscallOutcome::ok(0));
    assert_eq!(h.kernel.fs_async.pinned_ofd(1), None);

    let exe_p = h.alloc_cstr("/bin/noop");
    let a1 = SpawnAction { op: SPAWN_ACTION_FCHDIR, fd: d1_i, newfd: 0, oflag: 0, mode: 0, path: 0 };
    let a2 = SpawnAction { op: SPAWN_ACTION_FCHDIR, fd: d2_i, newfd: 0, oflag: 0, mode: 0, path: 0 };
    let act_stride = u64::try_from(SpawnAction::BYTES).unwrap_or(32);
    let act_ptr = h.alloc(act_stride.saturating_mul(2));
    assert_eq!(h.mem.write_struct(act_ptr, &a1), Ok(()));
    assert_eq!(h.mem.write_struct(act_ptr.saturating_add(act_stride), &a2), Ok(()));
    let sargs = SpawnArgs {
        actions: act_ptr,
        actions_len: 2,
        ..SpawnArgs::default()
    };
    let sargs_ptr = h.alloc(64);
    assert_eq!(h.mem.write_bytes(sargs_ptr, &sargs.encode()), Ok(()));

    let spawn_out = run_async_tid(&mut h, 1, 1, |c| sys_spawn_async(c, exe_p, 0, 0, sargs_ptr)).await;
    let SyscallOutcome::Control(SyscallControl::Spawn(mut req)) = spawn_out else {
        panic!("expected Spawn control: {spawn_out:?}");
    };
    assert_eq!(h.kernel.fs_async.pinned_ofd(1), None);
    assert_eq!(req.cwd.as_str(), "/mnt/d2");
    h.kernel.release_fd_table(std::mem::take(&mut req.fds));
}

#[tokio::test]
async fn sigkill_during_multichunk_munmap_preserves_remaining_chunks_and_waits_inflight() {
    let total_len: u64 = 2 << 20;
    let mock = Round2MockFs::new();
    mock.put_file("/host/big.bin", &vec![0_u8; usize::try_from(total_len).unwrap_or(0)]);

    let mut h = SyscallHarness::new();
    assert!(h.mem.grow_pages(48).is_ok());
    let budget = Arc::clone(&h.kernel.budget);
    h.kernel.vfs = Vfs::with_host_fs(&BaseImage::new(), budget, mock.clone());
    h.kernel
        .vfs
        .add_bind_mount("/mnt", PathBuf::from("/host"), false);

    let p = h.alloc_cstr("/mnt/big.bin");
    let SyscallOutcome::Done(fd) =
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, p, O_RDWR, 0)).await
    else {
        panic!("open big.bin");
    };
    let fd_i = i32::try_from(fd).unwrap_or(-1);
    let SyscallOutcome::Done(base_i64) = run_async_tid(&mut h, 1, 1, |c| {
        sys_mmap(c, 0, total_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd_i, 0)
    })
    .await
    else {
        panic!("mmap big.bin");
    };
    let base = u64::try_from(base_i64).unwrap_or(0);
    assert!(base > 0);
    // Dirty chunk 1 (offset 0) and chunk 2 (offset 1 MiB).
    assert_eq!(h.mem.write_bytes(base, b"CHUNK1!!"), Ok(()));
    assert_eq!(h.mem.write_bytes(base.saturating_add(1 << 20), b"CHUNK2!!"), Ok(()));

    let gate = Gate::new();
    if let Ok(mut wg) = mock.write_gate.lock() {
        *wg = Some(Arc::clone(&gate));
    }
    begin_syscall(&mut h.kernel, 1);
    assert_eq!(step_tid(&mut h, 1, 1, |c| sys_munmap(c, base, total_len)), SyscallOutcome::Block);
    while !gate.entered.load(Ordering::Acquire) {
        tokio::task::yield_now().await;
    }

    // Deliver `SIGKILL` while chunk 1 is still blocked on `HostFs` and chunk 2 is un-popped.
    h.kernel.send_signal_to_pid(1, SIGKILL);
    assert_eq!(
        step_tid(&mut h, 1, 1, |c| sys_munmap(c, base, total_len)),
        SyscallOutcome::Control(SyscallControl::TerminateSignal { sig: SIGKILL })
    );

    // Teardown plan must capture BOTH the un-popped chunk 2 span AND chunk 1's in-flight signal!
    let Some(plan) = take_bind_shared_mmap_teardown(&mut h.kernel, &mut h.mem, 1) else {
        panic!("expected teardown plan for interrupted multichunk munmap");
    };
    assert_eq!(plan.spans.len(), 1);
    assert_eq!(plan.inflight_waits.len(), 1);

    // Clear write_gate for chunk 2 while releasing chunk 1 concurrently from another task.
    if let Ok(mut wg) = mock.write_gate.lock() {
        *wg = None;
    }
    let gate_rel = Arc::clone(&gate);
    let mem_copy = h.mem.as_slice().to_vec();
    let teardown_task = tokio::task::spawn_blocking(move || {
        plan.execute_on_slice(&mem_copy);
    });
    tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    assert!(!teardown_task.is_finished(), "teardown must wait for in-flight chunk 1");
    gate_rel.release();
    assert!(teardown_task.await.is_ok());

    let disk = mock.get_file("/host/big.bin").unwrap_or_default();
    assert_eq!(disk.get(..8), Some(b"CHUNK1!!".as_slice()));
    assert_eq!(disk.get((1 << 20)..((1 << 20) + 8)), Some(b"CHUNK2!!".as_slice()));
}

#[tokio::test]
async fn fcntl_setlkw_seek_end_clears_pinned_ofd_and_flock_snap_before_lock_wait() {
    let mock = Round2MockFs::new();
    mock.put_file("/host/lock.txt", b"0123456789");

    let mut h = SyscallHarness::new();
    let budget = Arc::clone(&h.kernel.budget);
    h.kernel.vfs = Vfs::with_host_fs(&BaseImage::new(), budget, mock);
    h.kernel
        .vfs
        .add_bind_mount("/mnt", PathBuf::from("/host"), false);

    let p = h.alloc_cstr("/mnt/lock.txt");
    let SyscallOutcome::Done(fd) =
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, p, O_RDWR, 0)).await
    else {
        panic!("open lock.txt");
    };
    let fd_i = i32::try_from(fd).unwrap_or(-1);
    let ofd_id = h.kernel.active_proc().ok().and_then(|p| p.fds.get(&fd_i)).map_or(0, |e| e.ofd_id);
    let Some((key, _)) = crate::fd::locks::resolve_ofd_lock_key(&h.kernel, ofd_id) else {
        panic!("resolve_ofd_lock_key");
    };
    assert_eq!(h.kernel.vfs.set_lock(key, 99, F_WRLCK, 0, u64::MAX), Ok(false));

    let fl_ptr = h.alloc(64);
    let fl = Flock { l_type: F_WRLCK, l_whence: SEEK_END, l_start: -4, l_len: 4, l_pid: 0 };
    assert_eq!(h.mem.write_struct(fl_ptr, &fl), Ok(()));

    begin_syscall(&mut h.kernel, 1);
    assert_eq!(step_tid(&mut h, 1, 1, |c| sys_fcntl(c, fd_i, F_SETLKW, fl_ptr)), SyscallOutcome::Block);
    while h.kernel.fs_async.has_pending(1) {
        if step_tid(&mut h, 1, 1, |c| sys_fcntl(c, fd_i, F_SETLKW, fl_ptr)) == SyscallOutcome::Block {
            if !h.kernel.fs_async.has_pending(1) {
                break;
            }
            tokio::task::yield_now().await;
        }
    }
    assert_eq!(h.kernel.fs_async.pinned_ofd(1), None);
    assert_eq!(h.kernel.fs_async.flock_snap(1), None);
    let _ = h.kernel.vfs.release_locks_for_key(key, 99);
    assert_eq!(step_tid(&mut h, 1, 1, |c| sys_fcntl(c, fd_i, F_SETLKW, fl_ptr)), SyscallOutcome::ok(0));
    assert_eq!(h.kernel.fs_async.pinned_ofd(1), None);
}

#[tokio::test]
async fn teardown_waits_for_inflight_msync_before_flushing_newer_map_shared_bytes() {
    let mock = Round2MockFs::new();
    mock.put_file("/host/sync.bin", &vec![b'.'; 4096]);

    let mut h = SyscallHarness::new();
    add_sibling_thread(&mut h, 2);
    assert!(h.mem.grow_pages(4).is_ok());
    let budget = Arc::clone(&h.kernel.budget);
    h.kernel.vfs = Vfs::with_host_fs(&BaseImage::new(), budget, mock.clone());
    h.kernel
        .vfs
        .add_bind_mount("/mnt", PathBuf::from("/host"), false);

    let p = h.alloc_cstr("/mnt/sync.bin");
    let SyscallOutcome::Done(fd) =
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, p, O_RDWR, 0)).await
    else {
        panic!("open sync.bin");
    };
    let fd_i = i32::try_from(fd).unwrap_or(-1);
    let SyscallOutcome::Done(base_i64) = run_async_tid(&mut h, 1, 1, |c| {
        sys_mmap(c, 0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd_i, 0)
    })
    .await
    else {
        panic!("mmap sync.bin");
    };
    let base = u64::try_from(base_i64).unwrap_or(0);
    assert_eq!(h.mem.write_bytes(base, b"OLD_DATA"), Ok(()));

    let gate = Gate::new();
    if let Ok(mut wg) = mock.write_gate.lock() {
        *wg = Some(Arc::clone(&gate));
    }
    begin_syscall(&mut h.kernel, 1);
    assert_eq!(step_tid(&mut h, 1, 1, |c| sys_msync(c, base, 4096, wasmos_abi::linux::MS_SYNC)), SyscallOutcome::Block);
    while !gate.entered.load(Ordering::Acquire) {
        tokio::task::yield_now().await;
    }

    // Sibling thread updates the mapping to `NEW_DATA` and tears down while `msync` holds `OLD_DATA`.
    assert_eq!(h.mem.write_bytes(base, b"NEW_DATA"), Ok(()));
    let Some(plan) = take_bind_shared_mmap_teardown(&mut h.kernel, &mut h.mem, 1) else {
        panic!("expected teardown plan");
    };
    assert_eq!(plan.inflight_waits.len(), 1);
    if let Ok(mut wg) = mock.write_gate.lock() {
        *wg = None;
    }
    let mem_copy = h.mem.as_slice().to_vec();
    let teardown = tokio::task::spawn_blocking(move || plan.execute_on_slice(&mem_copy));
    tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    assert!(!teardown.is_finished(), "teardown must wait for in-flight msync before writing NEW_DATA");
    gate.release();
    assert!(teardown.await.is_ok());

    let disk = mock.get_file("/host/sync.bin").unwrap_or_default();
    assert_eq!(disk.get(..8), Some(b"NEW_DATA".as_slice()));
}
