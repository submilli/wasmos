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
use crate::state::FutexKey;

fn futex_wait(
    ctx: &mut SyscallCtx<'_>,
    key: FutexKey,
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
        woken,
    } = ctx.block_state()
    {
        if woken {
            return SyscallOutcome::ok(0);
        }
        // Anything that wakes the thread (a signal for the process, which another thread may
        // take) also takes it off the futex queue, and a `FUTEX_WAKE` issued before it
        // blocks again finds nobody. So the word is compared again, as at the start: if it
        // changed, the wake may have been missed, and this returns as a spurious wakeup,
        // which callers of `FUTEX_WAIT` handle.
        match ctx.mem.atomic_load_u32(cur_key.1) {
            Ok(cur) if cur != val => return SyscallOutcome::ok(0),
            Ok(_) => {}
            Err(e) => return SyscallOutcome::err(e),
        }
        if let Some(sig_out) = ctx.check_signals_for_wait(false) {
            return sig_out;
        }
        if deadline.is_some_and(|dl| ctx.kernel.clock.now_instant() >= dl) {
            return SyscallOutcome::err(Errno::Etimedout);
        }
        return ctx.block_on_futex(cur_key, bitset, deadline);
    }

    let uaddr = key.1;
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
    if let Some(sig_out) = ctx.check_signals_for_wait(false) {
        return sig_out;
    }
    ctx.set_block_state(SyscallBlockState::FutexWaiting {
        key,
        bitset,
        deadline,
        woken: false,
    });
    ctx.block_on_futex(key, bitset, deadline)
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

/// `SYS_sched_setparam` / `SYS_sched_setscheduler` / `SYS_sched_getscheduler` / priority bounds.
pub fn sys_sched_noop(_ctx: &SyscallCtx<'_>) -> SyscallOutcome {
    SyscallOutcome::ok(0)
}

fn cpu_mask_word(nr_cpus: usize, word_idx: usize) -> u64 {
    let base = word_idx.saturating_mul(64);
    let rem = nr_cpus.saturating_sub(base);
    if rem >= 64 {
        u64::MAX
    } else if rem == 0 {
        0
    } else {
        1_u64
            .checked_shl(u32::try_from(rem).unwrap_or(0))
            .unwrap_or(0)
            .saturating_sub(1)
    }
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

/// `SYS_sched_setaffinity(pid, cpusetsize, mask_ptr)`.
pub fn sys_sched_setaffinity(
    ctx: &mut SyscallCtx<'_>,
    pid: i32,
    cpusetsize: u64,
    mask_ptr: u64,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if pid < 0 {
            return Err(Errno::Einval);
        }
        if pid > 0
            && !ctx.kernel.processes.contains_key(&pid)
            && !ctx.kernel.threads.contains_key(&pid)
        {
            return Err(Errno::Esrch);
        }
        if mask_ptr == 0 {
            return Err(Errno::Efault);
        }
        if cpusetsize == 0 {
            return Err(Errno::Einval);
        }
        let nr_cpus = ctx.kernel.vcpu_count.max(1);
        let max_relevant_bytes = u64::try_from(nr_cpus.div_ceil(8)).unwrap_or(u64::MAX);
        let to_read = cpusetsize.min(max_relevant_bytes);
        let bytes = ctx.mem.read_bytes(mask_ptr, to_read)?;
        let has_online = bytes.iter().enumerate().any(|(byte_idx, &b)| {
            let base_bit = byte_idx.saturating_mul(8);
            let rem = nr_cpus.saturating_sub(base_bit);
            let valid_bits = if rem >= 8 {
                u8::MAX
            } else {
                1_u8.checked_shl(u32::try_from(rem).unwrap_or(0))
                    .unwrap_or(0)
                    .saturating_sub(1)
            };
            (b & valid_bits) != 0
        });
        if !has_online {
            return Err(Errno::Einval);
        }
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
        let nr_cpus = ctx.kernel.vcpu_count.max(1);
        let word_count = nr_cpus.div_ceil(64);
        let required_bytes = word_count.saturating_mul(8);
        let required_u64 = u64::try_from(required_bytes).map_err(|_| Errno::Einval)?;
        if pid < 0 || cpusetsize < required_u64 || (cpusetsize & 7) != 0 {
            return Err(Errno::Einval);
        }
        if mask_ptr == 0 {
            return Err(Errno::Efault);
        }
        if pid > 0
            && !ctx.kernel.processes.contains_key(&pid)
            && !ctx.kernel.threads.contains_key(&pid)
        {
            return Err(Errno::Esrch);
        }
        let mut buf = Vec::with_capacity(required_bytes);
        for word_idx in 0..word_count {
            buf.extend_from_slice(&cpu_mask_word(nr_cpus, word_idx).to_le_bytes());
        }
        ctx.mem.write_bytes(mask_ptr, &buf)?;
        i64::try_from(required_bytes).map_err(|_| Errno::Einval)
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
#[path = "sync_tests.rs"]
mod tests;
