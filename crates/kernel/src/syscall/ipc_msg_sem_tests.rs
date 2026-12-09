//! Engine-free tests of System V message queues and semaphores, with waits across two processes
//! (`docs/abi.md` §17.3, §17.4; `docs/arch-plan.md` M6-10).

#![allow(clippy::panic)]

use std::time::Duration;

use wasmos_abi::linux::{
    GETALL, GETNCNT, GETPID, GETVAL, GETZCNT, IPC_CREAT, IPC_EXCL, IPC_NOWAIT, IPC_PRIVATE,
    IPC_RMID, IPC_SET, IPC_STAT, MSG_COPY, MSG_EXCEPT, MSG_INFO, MSG_NOERROR, MSGMNB, SEM_INFO,
    SEM_UNDO, SEMVMX, SETALL, SETVAL,
};
use wasmos_abi::syscalls::nr;
use wasmos_abi::wire::{MsgInfo, MsqidDs, SemBuf, SemInfo, SemidDs, Timespec};
use wasmos_abi::Errno;

use super::ipc::{sys_msgget, sys_semget};
use super::ipc_msg::{sys_msgctl, sys_msgrcv, sys_msgsnd};
use super::ipc_sem::{sys_semctl, sys_semtimedop};
use super::ipc_shm_tests::{id_of, ok, two_procs};
use super::seam::{SyscallBlockState, SyscallCtx, SyscallOutcome, begin_syscall, run_handler_step};
use super::SyscallHarness;
use crate::mem::{GuestMem, GuestMemExt, VecGuestMem};
use crate::state::ThreadState;

/// One seam step as pid 2 (thread 20); `fresh` starts a new call.
fn step2(
    h: &mut SyscallHarness,
    mem2: &mut VecGuestMem,
    fresh: bool,
    f: impl FnOnce(&mut SyscallCtx<'_>) -> SyscallOutcome,
) -> SyscallOutcome {
    if fresh {
        begin_syscall(&mut h.kernel, 20);
    }
    let mut ctx = SyscallCtx::new(&mut h.kernel, 2, 20, SyscallHarness::DEFAULT_SP, mem2);
    run_handler_step(&mut ctx, f)
}

fn thread20(h: &SyscallHarness) -> (ThreadState, SyscallBlockState) {
    h.kernel
        .threads
        .get(&20)
        .map(|t| (t.state, t.block_state))
        .unwrap_or_else(|| panic!("thread 20"))
}

fn put_msg(mem: &mut dyn GuestMem, at: u64, mtype: i64, text: &[u8]) {
    assert_eq!(mem.write_i64(at, mtype), Ok(()));
    assert_eq!(mem.write_bytes(at.saturating_add(8), text), Ok(()));
}

fn put_ops(mem: &mut dyn GuestMem, at: u64, ops: &[SemBuf]) -> u64 {
    for (i, op) in ops.iter().enumerate() {
        let off = u64::try_from(i.saturating_mul(SemBuf::BYTES)).unwrap_or(0);
        assert_eq!(mem.write_struct(at.saturating_add(off), op), Ok(()));
    }
    u64::try_from(ops.len()).unwrap_or(0)
}

const fn sop(num: u16, op: i16, flg: i16) -> SemBuf {
    SemBuf { num, op, flg }
}

#[test]
fn message_queue_sends_selects_and_reports_like_linux() {
    let mut h = SyscallHarness::new();
    let now = i64::try_from(h.kernel.clock.realtime().as_secs()).unwrap_or(0);
    let q = id_of(h.call(|c| sys_msgget(c, 0x6d, IPC_CREAT | IPC_EXCL | 0o666)));
    assert_eq!(h.call(|c| sys_msgget(c, 0x6d, IPC_CREAT | IPC_EXCL | 0o666)), SyscallOutcome::err(Errno::Eexist));
    assert_eq!(h.call(|c| sys_msgget(c, 0x6d, 0)), SyscallOutcome::ok(i64::from(q)));
    let ds_at = h.alloc(128);
    assert_eq!(h.call(|c| sys_msgctl(c, q, IPC_STAT, ds_at)), SyscallOutcome::ok(0));
    let ds: MsqidDs = h.mem.read_struct(ds_at).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!((ds.perm.mode & 0o777, ds.qnum, ds.lspid, ds.stime, ds.ctime, ds.qbytes), (0o666, 0, 0, 0, now, MSGMNB));

    let m = h.alloc(64);
    let base = h.kernel.budget.used();
    for (t, text) in [(2_i64, &b"second type"[..]), (1, b"test message"), (3, b"three")] {
        put_msg(&mut h.mem, m, t, text);
        let len = i64::try_from(text.len()).unwrap_or(0);
        assert_eq!(h.call(|c| sys_msgsnd(c, q, m, len, IPC_NOWAIT)), SyscallOutcome::ok(0));
    }
    assert!(h.kernel.budget.used() > base, "queued messages are charged");
    put_msg(&mut h.mem, m, 0, b"x");
    assert_eq!(h.call(|c| sys_msgsnd(c, q, m, 1, 0)), SyscallOutcome::err(Errno::Einval), "mtype < 1");
    assert_eq!(h.call(|c| sys_msgsnd(c, q, m, 8193, 0)), SyscallOutcome::err(Errno::Einval), "past MSGMAX");
    assert_eq!(h.call(|c| sys_msgctl(c, q, IPC_STAT, ds_at)), SyscallOutcome::ok(0));
    let ds: MsqidDs = h.mem.read_struct(ds_at).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!((ds.qnum, ds.cbytes, ds.lspid, ds.stime), (3, 28, 1, now));

    let r = h.alloc(64);
    assert_eq!(h.call(|c| sys_msgrcv(c, q, r, 0, 1, 0)), SyscallOutcome::err(Errno::E2big));
    assert_eq!(h.call(|c| sys_msgrcv(c, q, r, 20, 1, IPC_NOWAIT)), SyscallOutcome::ok(12));
    assert_eq!(h.mem.read_i64(r), Ok(1));
    assert_eq!(h.mem.read_bytes(r.saturating_add(8), 12).as_deref(), Ok(&b"test message"[..]));
    assert_eq!(h.call(|c| sys_msgrcv(c, q, r, 4, 2, MSG_NOERROR)), SyscallOutcome::ok(4), "truncated");
    assert_eq!(h.mem.read_bytes(r.saturating_add(8), 4).as_deref(), Ok(&b"seco"[..]));
    assert_eq!(h.call(|c| sys_msgrcv(c, q, r, 20, 0, IPC_NOWAIT | MSG_COPY)), SyscallOutcome::ok(5), "copy keeps it");
    assert_eq!(h.call(|c| sys_msgrcv(c, q, r, 20, 0, MSG_COPY)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_msgrcv(c, q, r, 20, 3, IPC_NOWAIT | MSG_EXCEPT)), SyscallOutcome::err(Errno::Enomsg));
    assert_eq!(h.call(|c| sys_msgrcv(c, q, r, 20, -5, IPC_NOWAIT)), SyscallOutcome::ok(5));
    assert_eq!(h.call(|c| sys_msgrcv(c, q, r, 20, 0, MSG_NOERROR | IPC_NOWAIT)), SyscallOutcome::err(Errno::Enomsg));
    assert_eq!(h.kernel.budget.used(), base, "received messages gave their charge back");

    let info_at = h.alloc(64);
    assert_eq!(h.call(|c| sys_msgctl(c, 0, MSG_INFO, info_at)), SyscallOutcome::ok(0));
    let info: MsgInfo = h.mem.read_struct(info_at).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!((info.msgpool, info.msgmap, info.msgmax), (1, 0, 8192));
    assert_eq!(h.step_nr(nr::MSGCTL, &[u64::try_from(q).unwrap_or(0), 0, 0]), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_msgsnd(c, q, m, 1, 0)), SyscallOutcome::err(Errno::Einval));
}

#[test]
fn message_queue_waits_block_across_processes_and_end_with_eidrm() {
    let (mut h, mut mem2) = two_procs();
    let q = id_of(h.call(|c| sys_msgget(c, IPC_PRIVATE, 0o600)));
    let r2 = 0x2_0000_u64;
    assert_eq!(mem2.protect_pages(0, 8 * 65_536, crate::mem::PagePerm::RW), Ok(()));

    // pid 2 waits for a message; pid 1's send wakes it and it takes the message.
    assert_eq!(step2(&mut h, &mut mem2, true, |c| sys_msgrcv(c, q, r2, 64, 0, 0)), SyscallOutcome::Block);
    assert_eq!(thread20(&h), (ThreadState::Blocked, SyscallBlockState::MsgWait { msqid: q }));
    let m = h.alloc(64);
    put_msg(&mut h.mem, m, 9, b"hello");
    assert_eq!(h.call(|c| sys_msgsnd(c, q, m, 5, 0)), SyscallOutcome::ok(0));
    assert_ne!(thread20(&h).0, ThreadState::Blocked);
    assert_eq!(step2(&mut h, &mut mem2, false, |c| sys_msgrcv(c, q, r2, 64, 0, 0)), SyscallOutcome::ok(5));
    assert_eq!(mem2.read_bytes(r2.saturating_add(8), 5).as_deref(), Ok(&b"hello"[..]));

    // A full queue blocks the sender until a receive makes room.
    let ds_at = h.alloc(128);
    assert_eq!(h.call(|c| sys_msgctl(c, q, IPC_STAT, ds_at)), SyscallOutcome::ok(0));
    let mut ds: MsqidDs = h.mem.read_struct(ds_at).unwrap_or_else(|e| panic!("{e:?}"));
    ds.qbytes = 8;
    assert_eq!(h.mem.write_struct(ds_at, &ds), Ok(()));
    assert_eq!(h.call(|c| sys_msgctl(c, q, IPC_SET, ds_at)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_msgsnd(c, q, m, 5, 0)), SyscallOutcome::ok(0));
    put_msg(&mut mem2, r2, 4, b"four");
    assert_eq!(step2(&mut h, &mut mem2, true, |c| sys_msgsnd(c, q, r2, 4, IPC_NOWAIT)), SyscallOutcome::err(Errno::Eagain));
    assert_eq!(step2(&mut h, &mut mem2, true, |c| sys_msgsnd(c, q, r2, 4, 0)), SyscallOutcome::Block);
    let r1 = h.alloc(64);
    assert_eq!(h.call(|c| sys_msgrcv(c, q, r1, 64, 0, 0)), SyscallOutcome::ok(5));
    assert_eq!(step2(&mut h, &mut mem2, false, |c| sys_msgsnd(c, q, r2, 4, 0)), SyscallOutcome::ok(0));

    // Removing the queue ends a wait with EIDRM.
    assert_eq!(h.call(|c| sys_msgrcv(c, q, r1, 64, 0, 0)), SyscallOutcome::ok(4));
    assert_eq!(step2(&mut h, &mut mem2, true, |c| sys_msgrcv(c, q, r2, 64, 0, 0)), SyscallOutcome::Block);
    assert_eq!(h.call(|c| sys_msgctl(c, q, IPC_RMID, 0)), SyscallOutcome::ok(0));
    assert_ne!(thread20(&h).0, ThreadState::Blocked);
    assert_eq!(step2(&mut h, &mut mem2, false, |c| sys_msgrcv(c, q, r2, 64, 0, 0)), SyscallOutcome::err(Errno::Eidrm));
}

#[test]
fn semaphores_set_get_and_report_like_linux() {
    let mut h = SyscallHarness::new();
    let now = i64::try_from(h.kernel.clock.realtime().as_secs()).unwrap_or(0);
    assert_eq!(h.call(|c| sys_semget(c, 0x73, 0, IPC_CREAT)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_semget(c, 0x73, -1, IPC_CREAT)), SyscallOutcome::err(Errno::Einval));
    let s = id_of(h.call(|c| sys_semget(c, 0x73, 5, IPC_CREAT | 0o666)));
    assert_eq!(h.call(|c| sys_semget(c, 0x73, 6, 0)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_semget(c, 0x73, 1, IPC_CREAT | IPC_EXCL)), SyscallOutcome::err(Errno::Eexist));

    let buf = h.alloc(128);
    assert_eq!(h.call(|c| sys_semctl(c, s, 0, IPC_STAT, buf)), SyscallOutcome::ok(0));
    let ds: SemidDs = h.mem.read_struct(buf).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!((ds.perm.mode & 0o777, ds.nsems, ds.otime, ds.ctime), (0o666, 5, 0, now));

    for (i, v) in [0_u16, 1, 0, 3, 0].iter().enumerate() {
        let at = buf.saturating_add(u64::try_from(i.saturating_mul(2)).unwrap_or(0));
        assert_eq!(h.mem.write_bytes(at, &v.to_le_bytes()), Ok(()));
    }
    assert_eq!(h.call(|c| sys_semctl(c, s, 0, SETALL, buf)), SyscallOutcome::ok(0));
    let out = h.alloc(16);
    assert_eq!(h.call(|c| sys_semctl(c, s, 0, GETALL, out)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_bytes(out, 10).as_deref(), Ok(&[0, 0, 1, 0, 0, 0, 3, 0, 0, 0][..]));
    assert_eq!(h.call(|c| sys_semctl(c, s, 3, GETVAL, 0)), SyscallOutcome::ok(3));
    assert_eq!(h.call(|c| sys_semctl(c, s, 5, GETVAL, 0)), SyscallOutcome::err(Errno::Einval));
    // `SETVAL` takes the `int` in the low half of the union.
    assert_eq!(h.call(|c| sys_semctl(c, s, 4, SETVAL, 0xdead_0000_0000_0007)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_semctl(c, s, 4, GETVAL, 0)), SyscallOutcome::ok(7));
    let too_big = u64::try_from(SEMVMX).unwrap_or(0).saturating_add(1);
    assert_eq!(h.call(|c| sys_semctl(c, s, 4, SETVAL, too_big)), SyscallOutcome::err(Errno::Erange));

    let ops = h.alloc(64);
    let n = put_ops(&mut h.mem, ops, &[sop(0, 1, 0)]);
    assert_eq!(h.call(|c| sys_semtimedop(c, s, ops, n, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_semctl(c, s, 0, GETPID, 0)), SyscallOutcome::ok(1));
    assert_eq!(h.call(|c| sys_semctl(c, s, 0, GETNCNT, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_semtimedop(c, s, ops, 0, 0)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_semtimedop(c, s, ops, 501, 0)), SyscallOutcome::err(Errno::E2big));
    let n = put_ops(&mut h.mem, ops, &[sop(5, 1, 0)]);
    assert_eq!(h.call(|c| sys_semtimedop(c, s, ops, n, 0)), SyscallOutcome::err(Errno::Efbig));
    let n = put_ops(&mut h.mem, ops, &[sop(0, -2, IPC_NOWAIT as i16)]);
    assert_eq!(h.call(|c| sys_semtimedop(c, s, ops, n, 0)), SyscallOutcome::err(Errno::Eagain));

    assert_eq!(h.call(|c| sys_semctl(c, 0, 0, SEM_INFO, buf)), SyscallOutcome::ok(0));
    let info: SemInfo = h.mem.read_struct(buf).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!((info.semusz, info.semaem, info.semvmx), (1, 5, SEMVMX));
    assert_eq!(h.step_nr(nr::SEMCTL, &[u64::try_from(s).unwrap_or(0), 0, 0, 0]), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_semctl(c, s, 0, GETVAL, 0)), SyscallOutcome::err(Errno::Einval));
}

#[test]
fn semop_waits_across_processes_times_out_and_undoes_at_exit() {
    let (mut h, mut mem2) = two_procs();
    assert_eq!(mem2.protect_pages(0, 8 * 65_536, crate::mem::PagePerm::RW), Ok(()));
    let s = id_of(h.call(|c| sys_semget(c, IPC_PRIVATE, 2, 0o600)));
    let ops2 = 0x2_0000_u64;
    let ops1 = h.alloc(64);

    // pid 2 waits to take semaphore 0; GETNCNT counts it; pid 1's increment wakes it.
    let n = put_ops(&mut mem2, ops2, &[sop(0, -1, 0)]);
    assert_eq!(step2(&mut h, &mut mem2, true, |c| sys_semtimedop(c, s, ops2, n, 0)), SyscallOutcome::Block);
    assert_eq!(h.call(|c| sys_semctl(c, s, 0, GETNCNT, 0)), SyscallOutcome::ok(1));
    assert_eq!(h.call(|c| sys_semctl(c, s, 0, GETZCNT, 0)), SyscallOutcome::ok(0));
    let n1 = put_ops(&mut h.mem, ops1, &[sop(0, 1, 0)]);
    assert_eq!(h.call(|c| sys_semtimedop(c, s, ops1, n1, 0)), SyscallOutcome::ok(0));
    assert_ne!(thread20(&h).0, ThreadState::Blocked);
    assert_eq!(step2(&mut h, &mut mem2, false, |c| sys_semtimedop(c, s, ops2, n, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_semctl(c, s, 0, GETVAL, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_semctl(c, s, 0, GETNCNT, 0)), SyscallOutcome::ok(0));

    // A timed wait for zero ends with EAGAIN once its time is up.
    let n1 = put_ops(&mut h.mem, ops1, &[sop(1, 1, 0)]);
    assert_eq!(h.call(|c| sys_semtimedop(c, s, ops1, n1, 0)), SyscallOutcome::ok(0));
    let n = put_ops(&mut mem2, ops2, &[sop(1, 0, 0)]);
    let ts = 0x3_0000_u64;
    assert_eq!(mem2.write_struct(ts, &Timespec { secs: 1, nsecs: 0 }), Ok(()));
    assert_eq!(step2(&mut h, &mut mem2, true, |c| sys_semtimedop(c, s, ops2, n, ts)), SyscallOutcome::Block);
    assert_eq!(h.call(|c| sys_semctl(c, s, 1, GETZCNT, 0)), SyscallOutcome::ok(1));
    h.fake_clock.advance(Duration::from_secs(2));
    let _ = h.kernel.wake_expired_timers(h.kernel.clock.now_instant());
    assert_eq!(step2(&mut h, &mut mem2, false, |c| sys_semtimedop(c, s, ops2, n, ts)), SyscallOutcome::err(Errno::Eagain));

    // SEM_UNDO: pid 2 takes semaphore 1 with undo and exits; the value comes back.
    let n = put_ops(&mut mem2, ops2, &[sop(1, -1, SEM_UNDO)]);
    assert_eq!(step2(&mut h, &mut mem2, true, |c| sys_semtimedop(c, s, ops2, n, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_semctl(c, s, 1, GETVAL, 0)), SyscallOutcome::ok(0));
    h.kernel.ipc_exit(2);
    assert_eq!(h.call(|c| sys_semctl(c, s, 1, GETVAL, 0)), SyscallOutcome::ok(1));
    assert_eq!(h.call(|c| sys_semctl(c, s, 1, GETPID, 0)), SyscallOutcome::ok(2));

    // Removing the set ends a wait with EIDRM.
    let n = put_ops(&mut mem2, ops2, &[sop(0, -1, 0)]);
    assert_eq!(step2(&mut h, &mut mem2, true, |c| sys_semtimedop(c, s, ops2, n, 0)), SyscallOutcome::Block);
    assert_eq!(h.call(|c| sys_semctl(c, s, 0, IPC_RMID, 0)), SyscallOutcome::ok(0));
    assert_eq!(step2(&mut h, &mut mem2, false, |c| sys_semtimedop(c, s, ops2, n, 0)), SyscallOutcome::err(Errno::Eidrm));
    assert_eq!(ok(h.call(|c| sys_semget(c, IPC_PRIVATE, 1, 0))), i64::from(s).saturating_add(32_768));
}
