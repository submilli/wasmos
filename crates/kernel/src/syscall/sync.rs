//! Engine-free `futex`, robust futex list, and CPU scheduler syscalls.
//!
//! All handlers are synchronous functions over [`SyscallCtx`] returning [`SyscallOutcome`],
//! using [`GuestMem::atomic_load_u32`] / [`GuestMem::atomic_cmpxchg_u32`] and `wasmos-abi` layouts.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    FUTEX_CLOCK_REALTIME, FUTEX_CMP_REQUEUE, FUTEX_PRIVATE_FLAG, FUTEX_REQUEUE, FUTEX_WAIT,
    FUTEX_WAIT_BITSET, FUTEX_WAKE, FUTEX_WAKE_BITSET, FUTEX_WAKE_OP,
};
use wasmos_abi::wire::Timespec;

use super::seam::{SyscallBlockState, SyscallControl, SyscallCtx, SyscallOutcome};
use super::time_sys::read_timespec_duration;
use crate::state::{FutexKey, FutexWaiter, WaitReason};

fn futex_wait(
    ctx: &mut SyscallCtx<'_>,
    key: FutexKey,
    cmd: u32,
    realtime: bool,
    val: u32,
    timeout_ptr: u64,
    val3: u32,
) -> SyscallOutcome {
    let uaddr = key.1;
    let deadline = match ctx.block_state() {
        SyscallBlockState::FutexWaiting { deadline } => deadline,
        _ => {
            let bitset = if cmd == FUTEX_WAIT { u32::MAX } else { val3 };
            if bitset == 0 || (realtime && cmd == FUTEX_WAIT) {
                return SyscallOutcome::err(Errno::Einval);
            }
            let cur = match ctx.mem.atomic_load_u32(uaddr) {
                Ok(v) => v,
                Err(e) => return SyscallOutcome::err(e),
            };
            if cur != val {
                return SyscallOutcome::err(Errno::Eagain);
            }
            let deadline = if timeout_ptr == 0 {
                None
            } else {
                let dur = match read_timespec_duration(ctx, timeout_ptr) {
                    Ok(d) => d,
                    Err(e) => return SyscallOutcome::err(e),
                };
                if cmd == FUTEX_WAIT {
                    Some(ctx.kernel.clock.deadline_after(dur))
                } else {
                    Some(ctx.kernel.clock.abs_deadline(realtime, dur))
                }
            };
            if deadline.is_some_and(|dl| ctx.kernel.clock.now_instant() >= dl) {
                return SyscallOutcome::err(Errno::Etimedout);
            }
            let my_tid = ctx.tid;
            ctx.kernel.futex_waiters.push_back(FutexWaiter {
                tid: my_tid,
                key,
                bitset,
            });
            ctx.set_block_state(SyscallBlockState::FutexWaiting { deadline });
            deadline
        }
    };

    let my_tid = ctx.tid;
    let wait_key_opt = ctx
        .kernel
        .futex_waiters
        .iter()
        .find(|w| w.tid == my_tid)
        .map(|w| w.key);
    let Some(wait_key) = wait_key_opt else {
        return SyscallOutcome::ok(0);
    };

    if let Some(sig_out) = ctx.check_signals_for_wait(false) {
        if sig_out != SyscallOutcome::Block {
            ctx.kernel.futex_waiters.retain(|w| w.tid != my_tid);
        }
        return sig_out;
    }
    if deadline.is_some_and(|dl| ctx.kernel.clock.now_instant() >= dl) {
        ctx.kernel.futex_waiters.retain(|w| w.tid != my_tid);
        return SyscallOutcome::err(Errno::Etimedout);
    }
    ctx.block_on(WaitReason::Futex { key: wait_key, deadline })
}

fn futex_wake_op(
    ctx: &mut SyscallCtx<'_>,
    key: FutexKey,
    mem_id: u64,
    val: u32,
    timeout_or_val2: u64,
    uaddr2: u64,
    val3: u32,
) -> Result<i64, Errno> {
    let old = ctx.mem.atomic_load_u32(uaddr2)?;
    let mut oparg = (val3 >> 12) & 0xfff;
    if ((val3 >> 28) & 8) != 0 {
        oparg = 1_u32.checked_shl(oparg).unwrap_or(0);
    }
    let new_val = match (val3 >> 28) & 7 {
        0 => oparg,
        1 => old.wrapping_add(oparg),
        2 => old | oparg,
        3 => old & !oparg,
        4 => old ^ oparg,
        _ => return Err(Errno::Enosys),
    };
    let _ = ctx.mem.atomic_cmpxchg_u32(uaddr2, old, new_val)?;
    let cmparg = val3 & 0xfff;
    let old_s = i32::from_ne_bytes(old.to_ne_bytes());
    let cmp_s = i32::from_ne_bytes(cmparg.to_ne_bytes());
    let hit = match (val3 >> 24) & 0xf {
        0 => old == cmparg,
        1 => old != cmparg,
        2 => old_s < cmp_s,
        3 => old_s <= cmp_s,
        4 => old_s > cmp_s,
        5 => old_s >= cmp_s,
        _ => return Err(Errno::Enosys),
    };
    let val2 = u32::try_from(timeout_or_val2 & 0xffff_ffff).unwrap_or(0);
    let target_key: FutexKey = (mem_id, uaddr2);
    let mut woken = ctx.kernel.futex_wake(key, u32::MAX, val);
    if hit {
        woken = woken.saturating_add(ctx.kernel.futex_wake(target_key, u32::MAX, val2));
    }
    Ok(i64::from(woken))
}

/// `SYS_futex(uaddr, op, val, timeout|val2, uaddr2, val3)`.
#[allow(clippy::too_many_arguments)]
pub fn sys_futex(
    ctx: &mut SyscallCtx<'_>,
    uaddr: u64,
    op_i32: i32,
    val_i32: i32,
    timeout_or_val2: u64,
    uaddr2: u64,
    val3_i32: i32,
) -> SyscallOutcome {
    if (uaddr & 3) != 0 {
        return SyscallOutcome::err(Errno::Einval);
    }
    let mem_id = match ctx.kernel.active_proc() {
        Ok(p) => p.mem_id,
        Err(e) => return SyscallOutcome::err(e),
    };
    let op = u32::from_ne_bytes(op_i32.to_ne_bytes());
    let val = u32::from_ne_bytes(val_i32.to_ne_bytes());
    let val3 = u32::from_ne_bytes(val3_i32.to_ne_bytes());
    let realtime = (op & FUTEX_CLOCK_REALTIME) != 0;
    let cmd = op & !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
    let key: FutexKey = (mem_id, uaddr);

    match cmd {
        FUTEX_WAIT | FUTEX_WAIT_BITSET => {
            futex_wait(ctx, key, cmd, realtime, val, timeout_or_val2, val3)
        }
        FUTEX_WAKE | FUTEX_WAKE_BITSET => {
            let bitset = if cmd == FUTEX_WAKE { u32::MAX } else { val3 };
            if bitset == 0 {
                return SyscallOutcome::err(Errno::Einval);
            }
            let woken = ctx.kernel.futex_wake(key, bitset, val);
            SyscallOutcome::ok(i64::from(woken))
        }
        FUTEX_REQUEUE | FUTEX_CMP_REQUEUE => {
            let res = (|| -> Result<i64, Errno> {
                if (uaddr2 & 3) != 0 {
                    return Err(Errno::Einval);
                }
                if cmd == FUTEX_CMP_REQUEUE && ctx.mem.atomic_load_u32(uaddr)? != val3 {
                    return Err(Errno::Eagain);
                }
                let max_requeue = u32::try_from(timeout_or_val2 & 0xffff_ffff).unwrap_or(0);
                let target_key: FutexKey = (mem_id, uaddr2);
                let woken = ctx.kernel.futex_wake(key, u32::MAX, val);
                let moved = ctx.kernel.futex_requeue(key, target_key, max_requeue);
                let ret = if cmd == FUTEX_CMP_REQUEUE {
                    woken.saturating_add(moved)
                } else {
                    woken
                };
                Ok(i64::from(ret))
            })();
            res.into()
        }
        FUTEX_WAKE_OP => futex_wake_op(ctx, key, mem_id, val, timeout_or_val2, uaddr2, val3).into(),
        _ => SyscallOutcome::err(Errno::Enosys),
    }
}

/// `SYS_set_robust_list(head, len)`.
pub fn sys_set_robust_list(ctx: &mut SyscallCtx<'_>, head: u64, len: u64) -> SyscallOutcome {
    if len != 24 {
        return SyscallOutcome::err(Errno::Einval);
    }
    ctx.kernel
        .active_thread_mut()
        .map(|t| {
            t.robust_list_head = head;
            0
        })
        .into()
}

/// `SYS_get_robust_list(pid, head_ptr, len_ptr)`.
pub fn sys_get_robust_list(
    ctx: &mut SyscallCtx<'_>,
    pid: i32,
    head_ptr: u64,
    len_ptr: u64,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if pid < 0 {
            return Err(Errno::Einval);
        }
        let target_tid = if pid == 0 { ctx.tid } else { pid };
        let head = ctx
            .kernel
            .threads
            .get(&target_tid)
            .map(|t| t.robust_list_head)
            .ok_or(Errno::Esrch)?;
        if head_ptr != 0 {
            ctx.mem.write_u64(head_ptr, head)?;
        }
        if len_ptr != 0 {
            ctx.mem.write_u64(len_ptr, 24)?;
        }
        Ok(0)
    })();
    res.into()
}

/// `SYS_sched_yield()`.
pub fn sys_sched_yield(_ctx: &mut SyscallCtx<'_>) -> SyscallOutcome {
    SyscallOutcome::Control(SyscallControl::Yield)
}

/// `SYS_sched_setparam` / `SYS_sched_setscheduler` / `SYS_sched_getscheduler` / `SYS_sched_setaffinity`.
pub fn sys_sched_noop(_ctx: &SyscallCtx<'_>) -> SyscallOutcome {
    SyscallOutcome::ok(0)
}

/// `SYS_sched_getparam(pid, param_ptr)`.
pub fn sys_sched_getparam(ctx: &mut SyscallCtx<'_>, pid: i32, param_ptr: u64) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if pid < 0 || param_ptr == 0 {
            return Err(Errno::Einval);
        }
        if pid > 0
            && !ctx.kernel.processes.contains_key(&pid)
            && !ctx.kernel.threads.contains_key(&pid)
        {
            return Err(Errno::Esrch);
        }
        ctx.mem.write_i32(param_ptr, 0)?;
        Ok(0)
    })();
    res.into()
}

/// `SYS_sched_getaffinity(pid, cpusetsize, mask_ptr)`.
pub fn sys_sched_getaffinity(
    ctx: &mut SyscallCtx<'_>,
    pid: i32,
    cpusetsize: u64,
    mask_ptr: u64,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if pid < 0 || cpusetsize < 8 {
            return Err(Errno::Einval);
        }
        if pid > 0
            && !ctx.kernel.processes.contains_key(&pid)
            && !ctx.kernel.threads.contains_key(&pid)
        {
            return Err(Errno::Esrch);
        }
        ctx.mem.write_u64(mask_ptr, 1)?;
        Ok(8)
    })();
    res.into()
}

/// `SYS_sched_rr_get_interval(tp_ptr)`.
pub fn sys_sched_rr_get_interval(ctx: &mut SyscallCtx<'_>, tp_ptr: u64) -> SyscallOutcome {
    ctx.write_opt_struct(tp_ptr, &Timespec { secs: 0, nsecs: 2_000_000 })
        .map(|()| 0)
        .into()
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use crate::mem::{GuestMem, GuestMemExt};
    use crate::state::tests::insert_test_proc_and_thread;
    use crate::syscall::SyscallHarness;

    fn i32_op(cmd: u32) -> i32 {
        i32::from_ne_bytes(cmd.to_ne_bytes())
    }

    #[test]
    fn futex_wait_mismatch_wake_and_fake_clock_timeout() {
        let mut h = SyscallHarness::new();
        let uaddr = h.alloc(16);
        assert_eq!(h.mem.write_u32(uaddr, 7), Ok(()));
        assert_eq!(
            h.call(|c| sys_futex(c, uaddr, i32_op(FUTEX_WAIT), 8, 0, 0, 0)),
            SyscallOutcome::err(Errno::Eagain)
        );

        let out = h.run_fn_with_wakeup(
            |c| sys_futex(c, uaddr, i32_op(FUTEX_WAIT), 7, 0, 0, 0),
            move |k, mem| {
                // Waker updates word before waking; re-entry must NOT fail with EAGAIN.
                assert_eq!(mem.write_u32(uaddr, 99), Ok(()));
                assert_eq!(k.futex_wake((1, uaddr), u32::MAX, 1), 1);
            },
        );
        assert_eq!(out, SyscallOutcome::ok(0));

        assert_eq!(h.mem.write_u32(uaddr, 7), Ok(()));
        let ts_ptr = h.alloc(16);
        assert_eq!(h.mem.write_struct(ts_ptr, &Timespec { secs: 0, nsecs: 25_000_000 }), Ok(()));
        let clk = Arc::clone(&h.fake_clock);
        let tmo_out = h.run_fn_with_wakeup(
            |c| sys_futex(c, uaddr, i32_op(FUTEX_WAIT), 7, ts_ptr, 0, 0),
            move |_k, _m| clk.advance(Duration::from_millis(30)),
        );
        assert_eq!(tmo_out, SyscallOutcome::err(Errno::Etimedout));
        assert!(h.kernel.futex_waiters.is_empty());
    }

    #[test]
    fn futex_cmp_requeue_and_wake_op_update_memory_and_waiters() {
        let mut h = SyscallHarness::new();
        insert_test_proc_and_thread(&mut h.kernel, 1, 2, 0x2_0000);
        insert_test_proc_and_thread(&mut h.kernel, 1, 3, 0x2_1000);

        let uaddr1 = h.alloc(16);
        let uaddr2 = h.alloc(16);
        assert_eq!(h.mem.write_u32(uaddr1, 42), Ok(()));
        assert_eq!(h.mem.write_u32(uaddr2, 5), Ok(()));
        h.kernel.futex_waiters.push_back(FutexWaiter { tid: 2, key: (1, uaddr1), bitset: u32::MAX });
        h.kernel.futex_waiters.push_back(FutexWaiter { tid: 3, key: (1, uaddr1), bitset: u32::MAX });

        assert_eq!(
            h.call(|c| sys_futex(c, uaddr1, i32_op(FUTEX_CMP_REQUEUE), 1, 1, uaddr2, 99)),
            SyscallOutcome::err(Errno::Eagain)
        );
        assert_eq!(
            h.call(|c| sys_futex(c, uaddr1, i32_op(FUTEX_CMP_REQUEUE), 1, 1, uaddr2, 42)),
            SyscallOutcome::ok(2)
        );
        assert!(h.kernel.run_queue.contains(&2));
        assert_eq!(
            h.kernel.futex_waiters.front().map(|w| (w.tid, w.key)),
            Some((3, (1, uaddr2)))
        );
        // `FUTEX_WAKE_OP`: add 1 to `*uaddr2` (`5 -> 6`), compare `old == 5` -> wakes tid 3.
        let op_enc = i32_op((1 << 28) | (1 << 12) | 5);
        assert_eq!(
            h.call(|c| sys_futex(c, uaddr1, i32_op(FUTEX_WAKE_OP), 0, 1, uaddr2, op_enc)),
            SyscallOutcome::ok(1)
        );
        assert_eq!(h.mem.read_u32(uaddr2), Ok(6));
        assert!(h.kernel.run_queue.contains(&3));
    }

    #[test]
    fn robust_list_and_sched_helpers_round_trip() {
        let mut h = SyscallHarness::new();
        let head_out = h.alloc(16);
        let len_out = h.alloc(16);
        let mask_out = h.alloc(16);
        let param_out = h.alloc(16);
        let rr_out = h.alloc(16);

        assert_eq!(h.call(|c| sys_set_robust_list(c, 0x4_0000, 16)), SyscallOutcome::err(Errno::Einval));
        assert_eq!(h.call(|c| sys_set_robust_list(c, 0x4_0000, 24)), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_get_robust_list(c, 0, head_out, len_out)), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_u64(head_out), Ok(0x4_0000));
        assert_eq!(h.mem.read_u64(len_out), Ok(24));

        assert_eq!(h.call(|c| sys_sched_getaffinity(c, 0, 8, mask_out)), SyscallOutcome::ok(8));
        assert_eq!(h.mem.read_u64(mask_out), Ok(1));
        assert_eq!(h.call(|c| sys_sched_getparam(c, 0, param_out)), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_i32(param_out), Ok(0));
        assert_eq!(h.call(|c| sys_sched_rr_get_interval(c, rr_out)), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_struct::<Timespec>(rr_out), Ok(Timespec { secs: 0, nsecs: 2_000_000 }));
        assert_eq!(h.call(sys_sched_yield), SyscallOutcome::Control(SyscallControl::Yield));
    }
}
