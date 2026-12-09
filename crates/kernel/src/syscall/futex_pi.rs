//! Priority-inheritance futex syscall handlers (`FUTEX_LOCK_PI`, `FUTEX_LOCK_PI2`,
//! `FUTEX_TRYLOCK_PI`, `FUTEX_UNLOCK_PI`, `FUTEX_WAIT_REQUEUE_PI`, `FUTEX_CMP_REQUEUE_PI`)
//! (`docs/arch-plan.md` M5-02).

#![forbid(unsafe_code)]

use std::time::Instant;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    FUTEX_OWNER_DIED, FUTEX_TID_MASK, FUTEX_TRYLOCK_PI, FUTEX_WAIT_REQUEUE_PI, FUTEX_WAITERS,
};

use super::read_futex_deadline;
use crate::state::FutexKey;
use crate::syscall::seam::{SyscallBlockState, SyscallCtx, SyscallOutcome};

const MAX_PI_CAS_RETRIES: usize = 32;

fn validate_pi_owner_tid(
    ctx: &SyscallCtx<'_>,
    owner_u32: u32,
    is_private: bool,
) -> Result<i32, Errno> {
    let owner_tid = i32::try_from(owner_u32).map_err(|_| Errno::Esrch)?;
    let Some(owner_entry) = ctx.kernel.threads.get(&owner_tid) else {
        return Err(Errno::Esrch);
    };
    if is_private && owner_entry.pid != ctx.pid {
        return Err(Errno::Einval);
    }
    Ok(owner_tid)
}

fn try_or_block_lock_pi(
    ctx: &mut SyscallCtx<'_>,
    key: FutexKey,
    uaddr: u64,
    is_private: bool,
    trylock_only: bool,
    deadline: Option<Instant>,
) -> SyscallOutcome {
    if ctx.kernel.futex_queues.has_non_pi_waiters(key) {
        return SyscallOutcome::err(Errno::Einval);
    }
    if let Err(e) = ctx.mem.check_access(uaddr, 4, true) {
        return SyscallOutcome::err(e);
    }
    let caller_u32 = u32::from_ne_bytes(ctx.tid.to_ne_bytes()) & FUTEX_TID_MASK;

    for _ in 0..MAX_PI_CAS_RETRIES {
        let uval = match ctx.mem.atomic_load_u32(uaddr) {
            Ok(v) => v,
            Err(e) => return SyscallOutcome::err(e),
        };
        let cur_owner_u32 = uval & FUTEX_TID_MASK;
        if cur_owner_u32 == caller_u32 {
            return SyscallOutcome::err(Errno::Edeadlk);
        }
        if cur_owner_u32 == 0 {
            if let Some(existing_owner) = ctx.kernel.futex_queues.pi_owner(key) {
                if existing_owner != ctx.tid && ctx.kernel.threads.contains_key(&existing_owner) {
                    return SyscallOutcome::err(Errno::Einval);
                }
            }
            let has_waiters = ctx.kernel.futex_queues.pi_waiter_count(key) > 0;
            let waiters_bit = if has_waiters { FUTEX_WAITERS } else { 0 };
            let newval = (uval & FUTEX_OWNER_DIED) | caller_u32 | waiters_bit;
            match ctx.mem.atomic_cmpxchg_u32(uaddr, uval, newval) {
                Ok(Ok(_)) => {
                    if has_waiters {
                        ctx.kernel.futex_queues.reparent_pi_owner(key, ctx.tid);
                    }
                    return SyscallOutcome::ok(0);
                }
                Ok(Err(_)) => continue,
                Err(e) => return SyscallOutcome::err(e),
            }
        }

        let owner_tid = match validate_pi_owner_tid(ctx, cur_owner_u32, is_private) {
            Ok(tid) => tid,
            Err(e) => return SyscallOutcome::err(e),
        };
        if let Some(existing_owner) = ctx.kernel.futex_queues.pi_owner(key) {
            if existing_owner != owner_tid {
                return SyscallOutcome::err(Errno::Einval);
            }
        }
        if trylock_only {
            return SyscallOutcome::err(Errno::Eagain);
        }
        if deadline.is_some_and(|dl| ctx.kernel.clock.now_instant() >= dl) {
            return SyscallOutcome::err(Errno::Etimedout);
        }
        if let Some(sig_out) = ctx.check_signals_for_wait(false) {
            return sig_out;
        }
        if (uval & FUTEX_WAITERS) == 0 {
            match ctx.mem.atomic_cmpxchg_u32(uaddr, uval, uval | FUTEX_WAITERS) {
                Ok(Ok(_)) => {}
                Ok(Err(_)) => continue,
                Err(e) => return SyscallOutcome::err(e),
            }
        }
        ctx.set_block_state(SyscallBlockState::FutexPiWaiting {
            key,
            deadline,
            acquired: false,
        });
        ctx.kernel
            .block_thread_futex_pi(ctx.tid, key, owner_tid, deadline);
        return SyscallOutcome::Block;
    }
    SyscallOutcome::err(Errno::Eagain)
}

pub(super) fn futex_lock_pi(
    ctx: &mut SyscallCtx<'_>,
    uaddr: u64,
    cmd: u32,
    is_private: bool,
    realtime: bool,
    timeout_ptr: u64,
) -> SyscallOutcome {
    if let SyscallBlockState::FutexPiWaiting {
        key: cur_key,
        deadline,
        acquired,
    } = ctx.block_state()
    {
        if acquired {
            return SyscallOutcome::ok(0);
        }
        if let Some(sig_out) = ctx.check_signals_for_wait(false) {
            return sig_out;
        }
        if deadline.is_some_and(|dl| ctx.kernel.clock.now_instant() >= dl) {
            return SyscallOutcome::err(Errno::Etimedout);
        }
        let Some(cur_addr) = ctx.kernel.resolve_futex_key_to_addr(ctx.pid, cur_key, true) else {
            return SyscallOutcome::err(Errno::Efault);
        };
        return try_or_block_lock_pi(ctx, cur_key, cur_addr, is_private, false, deadline);
    }

    let key = match ctx.kernel.resolve_futex_key_for_proc(ctx.pid, uaddr, is_private) {
        Ok(k) => k,
        Err(e) => return SyscallOutcome::err(e),
    };
    let trylock_only = cmd == FUTEX_TRYLOCK_PI;
    let deadline = if trylock_only {
        None
    } else {
        match read_futex_deadline(ctx, cmd, realtime, timeout_ptr) {
            Ok(d) => d,
            Err(e) => return SyscallOutcome::err(e),
        }
    };
    try_or_block_lock_pi(ctx, key, uaddr, is_private, trylock_only, deadline)
}

pub(super) fn futex_unlock_pi(
    ctx: &mut SyscallCtx<'_>,
    key: FutexKey,
    uaddr: u64,
) -> SyscallOutcome {
    if ctx.kernel.futex_queues.has_non_pi_waiters(key) {
        return SyscallOutcome::err(Errno::Einval);
    }
    if let Err(e) = ctx.mem.check_access(uaddr, 4, true) {
        return SyscallOutcome::err(e);
    }
    let caller_u32 = u32::from_ne_bytes(ctx.tid.to_ne_bytes()) & FUTEX_TID_MASK;

    for _ in 0..MAX_PI_CAS_RETRIES {
        let uval = match ctx.mem.atomic_load_u32(uaddr) {
            Ok(v) => v,
            Err(e) => return SyscallOutcome::err(e),
        };
        if (uval & FUTEX_TID_MASK) != caller_u32 {
            return SyscallOutcome::err(Errno::Eperm);
        }
        if let Some(existing_owner) = ctx.kernel.futex_queues.pi_owner(key) {
            if existing_owner != ctx.tid {
                return SyscallOutcome::err(Errno::Einval);
            }
        }
        if let Some((next_tid, has_more)) = ctx.kernel.futex_queues.peek_pi_waiter(key) {
            let next_u32 = u32::from_ne_bytes(next_tid.to_ne_bytes()) & FUTEX_TID_MASK;
            let waiters_bit = if has_more { FUTEX_WAITERS } else { 0 };
            let newval = (uval & FUTEX_OWNER_DIED) | next_u32 | waiters_bit;
            match ctx.mem.atomic_cmpxchg_u32(uaddr, uval, newval) {
                Ok(Ok(_)) => {
                    let _ = ctx.kernel.futex_queues.transfer_pi_to_front(key);
                    ctx.kernel.wake_pi_waiter_acquired(next_tid, key);
                    return SyscallOutcome::ok(0);
                }
                Ok(Err(_)) => continue,
                Err(e) => return SyscallOutcome::err(e),
            }
        }

        match ctx.mem.atomic_cmpxchg_u32(uaddr, uval, 0) {
            Ok(Ok(_)) => {
                ctx.kernel.futex_queues.clear_pi_state(key);
                return SyscallOutcome::ok(0);
            }
            Ok(Err(_)) => continue,
            Err(e) => return SyscallOutcome::err(e),
        }
    }
    SyscallOutcome::err(Errno::Eagain)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn futex_wait_requeue_pi(
    ctx: &mut SyscallCtx<'_>,
    uaddr1: u64,
    is_private: bool,
    realtime: bool,
    val: u32,
    timeout_ptr: u64,
    uaddr2: u64,
) -> SyscallOutcome {
    match ctx.block_state() {
        SyscallBlockState::FutexPiWaiting {
            key: pi_key,
            deadline,
            acquired,
        } => {
            if acquired {
                return SyscallOutcome::ok(0);
            }
            if let Some(sig_out) = ctx.check_signals_for_wait(false) {
                return sig_out;
            }
            if deadline.is_some_and(|dl| ctx.kernel.clock.now_instant() >= dl) {
                return SyscallOutcome::err(Errno::Etimedout);
            }
            let Some(pi_addr) = ctx.kernel.resolve_futex_key_to_addr(ctx.pid, pi_key, true) else {
                return SyscallOutcome::err(Errno::Efault);
            };
            return try_or_block_lock_pi(ctx, pi_key, pi_addr, is_private, false, deadline);
        }
        SyscallBlockState::FutexWaiting {
            key: cur_key,
            deadline,
            woken,
            ..
        } => {
            if woken {
                return SyscallOutcome::ok(0);
            }
            if let Some(sig_out) = ctx.check_signals_for_wait(false) {
                return sig_out;
            }
            if deadline.is_some_and(|dl| ctx.kernel.clock.now_instant() >= dl) {
                return SyscallOutcome::err(Errno::Etimedout);
            }
            let key2 = match ctx.kernel.resolve_futex_key_for_proc(ctx.pid, uaddr2, is_private) {
                Ok(k) => k,
                Err(e) => return SyscallOutcome::err(e),
            };
            if !ctx
                .kernel
                .futex_queues
                .can_enqueue_wait(cur_key, Some(key2))
                || ctx.kernel.futex_queues.has_non_pi_waiters(key2)
            {
                return SyscallOutcome::err(Errno::Einval);
            }
            ctx.kernel
                .block_thread_futex_requeue_pi(ctx.tid, cur_key, key2, deadline);
            return SyscallOutcome::Block;
        }
        _ => {}
    }

    if (uaddr2 & 3) != 0 || uaddr1 == uaddr2 {
        return SyscallOutcome::err(Errno::Einval);
    }
    let key1 = match ctx.kernel.resolve_futex_key_for_proc(ctx.pid, uaddr1, is_private) {
        Ok(k) => k,
        Err(e) => return SyscallOutcome::err(e),
    };
    let key2 = match ctx.kernel.resolve_futex_key_for_proc(ctx.pid, uaddr2, is_private) {
        Ok(k) => k,
        Err(e) => return SyscallOutcome::err(e),
    };
    if key1 == key2 {
        return SyscallOutcome::err(Errno::Einval);
    }
    if !ctx.kernel.futex_queues.can_enqueue_wait(key1, Some(key2))
        || ctx.kernel.futex_queues.has_non_pi_waiters(key2)
    {
        return SyscallOutcome::err(Errno::Einval);
    }
    if let Err(e) = ctx.mem.check_access(uaddr2, 4, true) {
        return SyscallOutcome::err(e);
    }
    let deadline = match read_futex_deadline(ctx, FUTEX_WAIT_REQUEUE_PI, realtime, timeout_ptr) {
        Ok(d) => d,
        Err(e) => return SyscallOutcome::err(e),
    };
    let cur = match ctx.mem.atomic_load_u32(uaddr1) {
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
        key: key1,
        bitset: u32::MAX,
        deadline,
        expected_val: None,
        woken: false,
    });
    ctx.kernel
        .block_thread_futex_requeue_pi(ctx.tid, key1, key2, deadline);
    SyscallOutcome::Block
}

#[allow(clippy::too_many_arguments)]
pub(super) fn futex_cmp_requeue_pi(
    ctx: &mut SyscallCtx<'_>,
    key1: FutexKey,
    uaddr1: u64,
    is_private: bool,
    val_i32: i32,
    timeout_or_val2: u64,
    uaddr2: u64,
    val3: u32,
) -> Result<i64, Errno> {
    let val2_u32 = u32::try_from(timeout_or_val2 & 0xffff_ffff).unwrap_or(0);
    let val2_i32 = i32::from_ne_bytes(val2_u32.to_ne_bytes());
    if val_i32 != 1 || val2_i32 < 0 || (uaddr2 & 3) != 0 || uaddr1 == uaddr2 {
        return Err(Errno::Einval);
    }
    let key2 = ctx.kernel.resolve_futex_key_for_proc(ctx.pid, uaddr2, is_private)?;
    if key1 == key2 {
        return Err(Errno::Einval);
    }
    if ctx.kernel.futex_queues.has_pi_state(key1)
        || ctx.kernel.futex_queues.has_non_pi_waiters(key2)
    {
        return Err(Errno::Einval);
    }
    if ctx.kernel.futex_queues.has_non_pi_waiters(key1)
        && ctx.kernel.futex_queues.requeue_pi_target(key1) != Some(key2)
    {
        return Err(Errno::Einval);
    }
    let _ = ctx.mem.check_access(uaddr2, 4, true)?;
    if ctx.mem.atomic_load_u32(uaddr1)? != val3 {
        return Err(Errno::Eagain);
    }
    let avail = ctx.kernel.futex_queues.key_waiter_count(key1);
    if avail == 0 {
        return Ok(0);
    }
    let max_requeue = u32::try_from(val2_i32).unwrap_or(0);
    let max_total = max_requeue.saturating_add(1);

    for _ in 0..MAX_PI_CAS_RETRIES {
        let uval2 = ctx.mem.atomic_load_u32(uaddr2)?;
        let owner_u32 = uval2 & FUTEX_TID_MASK;
        if owner_u32 == 0 {
            let Some(first_tid) = ctx.kernel.futex_queues.front_tid(key1) else {
                return Ok(0);
            };
            let first_u32 = u32::from_ne_bytes(first_tid.to_ne_bytes()) & FUTEX_TID_MASK;
            let will_have_pi_waiters =
                (avail > 1 && max_requeue > 0) || ctx.kernel.futex_queues.pi_waiter_count(key2) > 0;
            let waiters_bit = if will_have_pi_waiters { FUTEX_WAITERS } else { 0 };
            let newval = (uval2 & FUTEX_OWNER_DIED) | first_u32 | waiters_bit;
            if ctx.mem.atomic_cmpxchg_u32(uaddr2, uval2, newval)?.is_err() {
                continue;
            }
            let popped = ctx.kernel.futex_queues.pop_requeue_pi_waiters(key1, max_total);
            let mut iter = popped.into_iter();
            let Some(woken_tid) = iter.next() else {
                return Ok(0);
            };
            ctx.kernel.wake_pi_waiter_acquired(woken_tid, key2);
            if ctx.kernel.futex_queues.pi_waiter_count(key2) > 0 {
                ctx.kernel.futex_queues.reparent_pi_owner(key2, woken_tid);
            }
            let mut count = 1_i64;
            for moved_tid in iter {
                ctx.kernel.requeue_waiter_to_pi(moved_tid, key2, woken_tid);
                count = count.saturating_add(1);
            }
            return Ok(count);
        }

        let owner_tid = validate_pi_owner_tid(ctx, owner_u32, is_private)?;
        if let Some(existing_owner) = ctx.kernel.futex_queues.pi_owner(key2) {
            if existing_owner != owner_tid {
                return Err(Errno::Einval);
            }
        }
        if (uval2 & FUTEX_WAITERS) == 0
            && ctx
                .mem
                .atomic_cmpxchg_u32(uaddr2, uval2, uval2 | FUTEX_WAITERS)?
                .is_err()
        {
            continue;
        }
        let popped = ctx.kernel.futex_queues.pop_requeue_pi_waiters(key1, max_total);
        let count = i64::try_from(popped.len()).unwrap_or(i64::MAX);
        for moved_tid in popped {
            ctx.kernel.requeue_waiter_to_pi(moved_tid, key2, owner_tid);
        }
        return Ok(count);
    }
    Err(Errno::Eagain)
}
