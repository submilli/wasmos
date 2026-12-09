//! Engine-free `futex`, robust futex list, and CPU scheduler syscalls (`docs/arch.md` §9.4; M5-02).
//!
//! All handlers are synchronous functions over [`SyscallCtx`] returning [`SyscallOutcome`],
//! using [`GuestMem::atomic_load_u32`] / [`GuestMem::atomic_cmpxchg_u32`] and `wasmos-abi` layouts.

#![forbid(unsafe_code)]

#[path = "futex_pi.rs"]
mod pi;
#[path = "sched_sys.rs"]
mod sched_sys;

pub use self::sched_sys::{
    sys_sched_getaffinity, sys_sched_getparam, sys_sched_noop, sys_sched_rr_get_interval,
    sys_sched_setaffinity, sys_sched_yield,
};

use std::time::{Duration, Instant};

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    FUTEX_CLOCK_REALTIME, FUTEX_CMD_MASK, FUTEX_CMP_REQUEUE, FUTEX_CMP_REQUEUE_PI, FUTEX_LOCK_PI,
    FUTEX_LOCK_PI2, FUTEX_OP_ADD, FUTEX_OP_ANDN, FUTEX_OP_CMP_EQ, FUTEX_OP_CMP_GE, FUTEX_OP_CMP_GT,
    FUTEX_OP_CMP_LE, FUTEX_OP_CMP_LT, FUTEX_OP_CMP_NE, FUTEX_OP_OPARG_SHIFT, FUTEX_OP_OR,
    FUTEX_OP_SET, FUTEX_OP_XOR, FUTEX_PRIVATE_FLAG, FUTEX_REQUEUE, FUTEX_TRYLOCK_PI,
    FUTEX_UNLOCK_PI, FUTEX_WAIT, FUTEX_WAIT_BITSET, FUTEX_WAIT_REQUEUE_PI, FUTEX_WAKE,
    FUTEX_WAKE_BITSET, FUTEX_WAKE_OP, ROBUST_LIST_HEAD_LEN,
};
use wasmos_abi::wire::Timespec;

use super::seam::{SyscallBlockState, SyscallCtx, SyscallOutcome};
use crate::state::FutexKey;

const MAX_WAKE_OP_RETRIES: usize = 32;

pub(super) fn read_futex_deadline(
    ctx: &SyscallCtx<'_>,
    cmd: u32,
    realtime: bool,
    timeout_ptr: u64,
) -> Result<Option<Instant>, Errno> {
    if timeout_ptr == 0 {
        return Ok(None);
    }
    let ts = ctx.read_struct::<Timespec>(timeout_ptr)?;
    if !(0..1_000_000_000).contains(&ts.nsecs) {
        return Err(Errno::Einval);
    }
    let nsecs = u32::try_from(ts.nsecs).unwrap_or(0);
    if cmd == FUTEX_WAIT {
        if ts.secs < 0 {
            return Err(Errno::Einval);
        }
        let secs = u64::try_from(ts.secs).unwrap_or(0);
        return Ok(Some(ctx.kernel.clock.deadline_after(Duration::new(secs, nsecs))));
    }
    if ts.secs < 0 {
        return Ok(Some(ctx.kernel.clock.now_instant()));
    }
    let secs = u64::try_from(ts.secs).unwrap_or(u64::MAX);
    let use_realtime = cmd == FUTEX_LOCK_PI || realtime;
    Ok(Some(
        ctx.kernel
            .clock
            .abs_deadline(use_realtime, Duration::new(secs, nsecs)),
    ))
}

#[allow(clippy::too_many_arguments)]
fn futex_wait(
    ctx: &mut SyscallCtx<'_>,
    uaddr: u64,
    is_private: bool,
    cmd: u32,
    realtime: bool,
    val: u32,
    timeout_ptr: u64,
    val3: u32,
) -> SyscallOutcome {
    if let SyscallBlockState::FutexWaiting {
        key: cur_key,
        bitset,
        deadline,
        expected_val,
        woken,
    } = ctx.block_state()
    {
        if woken {
            return SyscallOutcome::ok(0);
        }
        if let Some(sig_out) = ctx.check_signals_for_wait(false) {
            return sig_out;
        }
        // Anything that wakes the thread (a signal for the process, which another thread may
        // take) also takes it off the futex queue, and a `FUTEX_WAKE` issued before it blocks
        // again finds nobody. Compare against the expected word for `cur_key`: if it changed
        // (or `cur_key` is no longer mapped in this process), return as a spurious wakeup rather
        // than risking a lost wake.
        if let Some(exp) = expected_val {
            let Some(check_addr) = ctx.kernel.resolve_futex_key_to_addr(ctx.pid, cur_key, false) else {
                return SyscallOutcome::ok(0);
            };
            match ctx.mem.atomic_load_u32(check_addr) {
                Ok(cur) if cur != exp => return SyscallOutcome::ok(0),
                Ok(_) => {}
                Err(e) => return SyscallOutcome::err(e),
            }
        }
        if deadline.is_some_and(|dl| ctx.kernel.clock.now_instant() >= dl) {
            return SyscallOutcome::err(Errno::Etimedout);
        }
        if !ctx.kernel.futex_queues.can_enqueue_wait(cur_key, None) {
            return SyscallOutcome::err(Errno::Einval);
        }
        return ctx.block_on_futex(cur_key, bitset, deadline);
    }

    let key = match ctx.kernel.resolve_futex_key_for_proc(ctx.pid, uaddr, is_private) {
        Ok(k) => k,
        Err(e) => return SyscallOutcome::err(e),
    };
    let bitset = if cmd == FUTEX_WAIT { u32::MAX } else { val3 };
    if bitset == 0 || !ctx.kernel.futex_queues.can_enqueue_wait(key, None) {
        return SyscallOutcome::err(Errno::Einval);
    }
    let deadline = match read_futex_deadline(ctx, cmd, realtime, timeout_ptr) {
        Ok(d) => d,
        Err(e) => return SyscallOutcome::err(e),
    };
    let cur = match ctx.mem.atomic_load_u32(uaddr) {
        Ok(v) => v,
        Err(e) => return SyscallOutcome::err(e),
    };
    if cur != val {
        return SyscallOutcome::err(Errno::Eagain);
    }
    if deadline.is_some_and(|dl| ctx.kernel.clock.now_instant() >= dl) {
        return SyscallOutcome::err(Errno::Etimedout);
    }
    if let Some(sig_out) = ctx.check_signals_for_wait(false) {
        return sig_out;
    }
    ctx.set_block_state(SyscallBlockState::FutexWaiting {
        key,
        bitset,
        deadline,
        expected_val: Some(val),
        woken: false,
    });
    ctx.block_on_futex(key, bitset, deadline)
}

fn sign_extend_12(raw12: u32) -> i32 {
    let masked = raw12 & 0xfff;
    let ext = if (masked & 0x800) != 0 {
        masked | 0xffff_f000
    } else {
        masked
    };
    i32::from_ne_bytes(ext.to_ne_bytes())
}

fn has_pi_or_requeue_pi_conflict(ctx: &SyscallCtx<'_>, key: FutexKey) -> bool {
    ctx.kernel.futex_queues.has_pi_state(key)
        || ctx.kernel.futex_queues.requeue_pi_target(key).is_some()
}

fn futex_wake_op(
    ctx: &mut SyscallCtx<'_>,
    key: FutexKey,
    is_private: bool,
    val_i32: i32,
    timeout_or_val2: u64,
    uaddr2: u64,
    val3: u32,
) -> Result<i64, Errno> {
    if (uaddr2 & 3) != 0 {
        return Err(Errno::Einval);
    }
    let target_key = ctx.kernel.resolve_futex_key_for_proc(ctx.pid, uaddr2, is_private)?;
    if has_pi_or_requeue_pi_conflict(ctx, key) || has_pi_or_requeue_pi_conflict(ctx, target_key) {
        return Err(Errno::Einval);
    }
    let op_code = (val3 >> 28) & 7;
    let cmp_code = (val3 >> 24) & 0xf;
    if op_code > FUTEX_OP_XOR || cmp_code > FUTEX_OP_CMP_GE {
        return Err(Errno::Enosys);
    }
    let oparg_signed = sign_extend_12(val3 >> 12);
    let oparg = if ((val3 >> 28) & FUTEX_OP_OPARG_SHIFT) != 0 {
        if !(0..=31).contains(&oparg_signed) {
            return Err(Errno::Einval);
        }
        1_u32
            .checked_shl(u32::try_from(oparg_signed).unwrap_or(0))
            .unwrap_or(0)
    } else {
        u32::from_ne_bytes(oparg_signed.to_ne_bytes())
    };
    let cmp_s = sign_extend_12(val3);

    let mut updated_old = None;
    for _ in 0..MAX_WAKE_OP_RETRIES {
        let old = ctx.mem.atomic_load_u32(uaddr2)?;
        let new_val = match op_code {
            FUTEX_OP_SET => oparg,
            FUTEX_OP_ADD => old.wrapping_add(oparg),
            FUTEX_OP_OR => old | oparg,
            FUTEX_OP_ANDN => old & !oparg,
            FUTEX_OP_XOR => old ^ oparg,
            _ => return Err(Errno::Enosys),
        };
        if ctx.mem.atomic_cmpxchg_u32(uaddr2, old, new_val)?.is_ok() {
            updated_old = Some(old);
            break;
        }
    }
    let old = updated_old.ok_or(Errno::Eagain)?;
    let old_s = i32::from_ne_bytes(old.to_ne_bytes());
    let hit = match cmp_code {
        FUTEX_OP_CMP_EQ => old_s == cmp_s,
        FUTEX_OP_CMP_NE => old_s != cmp_s,
        FUTEX_OP_CMP_LT => old_s < cmp_s,
        FUTEX_OP_CMP_LE => old_s <= cmp_s,
        FUTEX_OP_CMP_GT => old_s > cmp_s,
        FUTEX_OP_CMP_GE => old_s >= cmp_s,
        _ => return Err(Errno::Enosys),
    };
    let val2_u32 = u32::try_from(timeout_or_val2 & 0xffff_ffff).unwrap_or(0);
    let val2_i32 = i32::from_ne_bytes(val2_u32.to_ne_bytes());
    let max_wake1 = u32::try_from(val_i32.max(0)).unwrap_or(0);
    let max_wake2 = u32::try_from(val2_i32.max(0)).unwrap_or(0);
    let mut woken = ctx.kernel.futex_wake(key, u32::MAX, max_wake1);
    if hit {
        woken = woken.saturating_add(ctx.kernel.futex_wake(target_key, u32::MAX, max_wake2));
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
    if let Err(e) = ctx.kernel.active_proc() {
        return SyscallOutcome::err(e);
    }
    let op = u32::from_ne_bytes(op_i32.to_ne_bytes());
    let val = u32::from_ne_bytes(val_i32.to_ne_bytes());
    let val3 = u32::from_ne_bytes(val3_i32.to_ne_bytes());
    let is_private = (op & FUTEX_PRIVATE_FLAG) != 0;
    let realtime = (op & FUTEX_CLOCK_REALTIME) != 0;
    let cmd = op & FUTEX_CMD_MASK;
    if realtime
        && !matches!(
            cmd,
            FUTEX_WAIT_BITSET | FUTEX_WAIT_REQUEUE_PI | FUTEX_LOCK_PI2
        )
    {
        return SyscallOutcome::err(Errno::Enosys);
    }

    match cmd {
        FUTEX_WAIT | FUTEX_WAIT_BITSET => {
            futex_wait(ctx, uaddr, is_private, cmd, realtime, val, timeout_or_val2, val3)
        }
        FUTEX_WAKE | FUTEX_WAKE_BITSET => {
            let key = match ctx.kernel.resolve_futex_key_for_proc(ctx.pid, uaddr, is_private) {
                Ok(k) => k,
                Err(e) => return SyscallOutcome::err(e),
            };
            let bitset = if cmd == FUTEX_WAKE { u32::MAX } else { val3 };
            if bitset == 0 || has_pi_or_requeue_pi_conflict(ctx, key) {
                return SyscallOutcome::err(Errno::Einval);
            }
            let max_wake = u32::try_from(val_i32.max(0)).unwrap_or(0);
            let woken = ctx.kernel.futex_wake(key, bitset, max_wake);
            SyscallOutcome::ok(i64::from(woken))
        }
        FUTEX_REQUEUE | FUTEX_CMP_REQUEUE => {
            let res = (|| -> Result<i64, Errno> {
                let val2_u32 = u32::try_from(timeout_or_val2 & 0xffff_ffff).unwrap_or(0);
                let val2_i32 = i32::from_ne_bytes(val2_u32.to_ne_bytes());
                if (uaddr2 & 3) != 0 || val_i32 < 0 || val2_i32 < 0 {
                    return Err(Errno::Einval);
                }
                let key = ctx.kernel.resolve_futex_key_for_proc(ctx.pid, uaddr, is_private)?;
                let target_key =
                    ctx.kernel.resolve_futex_key_for_proc(ctx.pid, uaddr2, is_private)?;
                if has_pi_or_requeue_pi_conflict(ctx, key)
                    || has_pi_or_requeue_pi_conflict(ctx, target_key)
                {
                    return Err(Errno::Einval);
                }
                if cmd == FUTEX_CMP_REQUEUE && ctx.mem.atomic_load_u32(uaddr)? != val3 {
                    return Err(Errno::Eagain);
                }
                let max_wake = u32::try_from(val_i32).unwrap_or(0);
                let max_requeue = u32::try_from(val2_i32).unwrap_or(0);
                let target_expected = ctx.mem.atomic_load_u32(uaddr2).ok();
                let woken = ctx.kernel.futex_wake(key, u32::MAX, max_wake);
                let moved = ctx.kernel.futex_requeue_with_val(
                    key,
                    target_key,
                    max_requeue,
                    target_expected,
                );
                let ret = if cmd == FUTEX_CMP_REQUEUE {
                    woken.saturating_add(moved)
                } else {
                    woken
                };
                Ok(i64::from(ret))
            })();
            res.into()
        }
        FUTEX_WAKE_OP => {
            let res = (|| -> Result<i64, Errno> {
                let key = ctx.kernel.resolve_futex_key_for_proc(ctx.pid, uaddr, is_private)?;
                futex_wake_op(ctx, key, is_private, val_i32, timeout_or_val2, uaddr2, val3)
            })();
            res.into()
        }
        FUTEX_LOCK_PI | FUTEX_LOCK_PI2 | FUTEX_TRYLOCK_PI => {
            pi::futex_lock_pi(ctx, uaddr, cmd, is_private, realtime, timeout_or_val2)
        }
        FUTEX_UNLOCK_PI => match ctx.kernel.resolve_futex_key_for_proc(ctx.pid, uaddr, is_private) {
            Ok(key) => pi::futex_unlock_pi(ctx, key, uaddr),
            Err(e) => SyscallOutcome::err(e),
        },
        FUTEX_WAIT_REQUEUE_PI => pi::futex_wait_requeue_pi(
            ctx,
            uaddr,
            is_private,
            realtime,
            val,
            timeout_or_val2,
            uaddr2,
        ),
        FUTEX_CMP_REQUEUE_PI => {
            let res = (|| -> Result<i64, Errno> {
                let key = ctx.kernel.resolve_futex_key_for_proc(ctx.pid, uaddr, is_private)?;
                pi::futex_cmp_requeue_pi(
                    ctx,
                    key,
                    uaddr,
                    is_private,
                    val_i32,
                    timeout_or_val2,
                    uaddr2,
                    val3,
                )
            })();
            res.into()
        }
        _ => SyscallOutcome::err(Errno::Enosys),
    }
}

/// `SYS_set_robust_list(head, len)`.
pub fn sys_set_robust_list(ctx: &mut SyscallCtx<'_>, head: u64, len: u64) -> SyscallOutcome {
    if len != ROBUST_LIST_HEAD_LEN {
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
            ctx.mem.write_u64(len_ptr, ROBUST_LIST_HEAD_LEN)?;
        }
        Ok(0)
    })();
    res.into()
}

#[cfg(test)]
#[path = "sync_tests.rs"]
mod tests;
#[cfg(test)]
#[path = "futex_pi_tests.rs"]
mod pi_tests;
#[cfg(test)]
#[path = "futex_shared_tests.rs"]
mod shared_tests;
