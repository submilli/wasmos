//! Engine-free `futex`, robust futex list, CPU scheduler, and `getcpu` syscalls.

use std::time::Duration;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    FUTEX_CLOCK_REALTIME, FUTEX_CMP_REQUEUE, FUTEX_PRIVATE_FLAG, FUTEX_REQUEUE, FUTEX_WAIT,
    FUTEX_WAIT_BITSET, FUTEX_WAKE, FUTEX_WAKE_BITSET, FUTEX_WAKE_OP,
};

use super::{SuspendError, SyscallEnv, check_and_deliver_signals};
use crate::state::{FutexKey, FutexWaiter, WaitReason};

fn read_timespec_duration(env: &dyn SyscallEnv, ts_ptr: u64) -> Result<Duration, Errno> {
    let _ = env.validate_range(ts_ptr, 16)?;
    let secs = env.read_i64(ts_ptr)?;
    let nsecs = env.read_i64(ts_ptr.saturating_add(8))?;
    if secs < 0 || !(0..1_000_000_000).contains(&nsecs) {
        return Err(Errno::Einval);
    }
    Ok(Duration::new(
        u64::try_from(secs).unwrap_or(0),
        u32::try_from(nsecs).unwrap_or(0),
    ))
}

/// `SYS_futex(uaddr, op, val, timeout|val2, uaddr2, val3)`.
#[allow(clippy::too_many_lines)]
pub fn sys_futex(
    env: &mut dyn SyscallEnv,
    uaddr: u64,
    op_i32: i32,
    val_i32: i32,
    timeout_or_val2: u64,
    uaddr2: u64,
    val3_i32: i32,
) -> Result<Result<i64, Errno>, SuspendError> {
    if (uaddr & 3) != 0 {
        return Ok(Err(Errno::Einval));
    }
    let mem_id = match env.kernel().active_proc() {
        Ok(p) => p.mem_id,
        Err(e) => return Ok(Err(e)),
    };
    let op = u32::from_ne_bytes(op_i32.to_ne_bytes());
    let val = u32::from_ne_bytes(val_i32.to_ne_bytes());
    let val3 = u32::from_ne_bytes(val3_i32.to_ne_bytes());
    let realtime = (op & FUTEX_CLOCK_REALTIME) != 0;
    let cmd = op & !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
    let key: FutexKey = (mem_id, uaddr);

    match cmd {
        FUTEX_WAIT | FUTEX_WAIT_BITSET => {
            let bitset = if cmd == FUTEX_WAIT { u32::MAX } else { val3 };
            if bitset == 0 || (realtime && cmd == FUTEX_WAIT) {
                return Ok(Err(Errno::Einval));
            }
            let cur = match env.read_u32(uaddr) {
                Ok(v) => v,
                Err(e) => return Ok(Err(e)),
            };
            if cur != val {
                return Ok(Err(Errno::Eagain));
            }
            let deadline = if timeout_or_val2 == 0 {
                None
            } else {
                let dur = match read_timespec_duration(env, timeout_or_val2) {
                    Ok(d) => d,
                    Err(e) => return Ok(Err(e)),
                };
                let clk = &env.kernel().clock;
                if cmd == FUTEX_WAIT {
                    Some(clk.deadline_after(dur))
                } else {
                    Some(clk.abs_deadline(realtime, dur))
                }
            };
            if let Some(dl) = deadline {
                if env.kernel().clock.now_instant() >= dl {
                    return Ok(Err(Errno::Etimedout));
                }
            }

            let my_tid = env.kernel().current_tid;
            env.kernel_mut().futex_waiters.push_back(FutexWaiter {
                tid: my_tid,
                key,
                bitset,
            });

            loop {
                let cur_key = env
                    .kernel()
                    .futex_waiters
                    .iter()
                    .find(|w| w.tid == my_tid)
                    .map(|w| w.key);
                let Some(wait_key) = cur_key else {
                    return Ok(Ok(0));
                };
                if check_and_deliver_signals(env, true, true)? {
                    env.kernel_mut().futex_waiters.retain(|w| w.tid != my_tid);
                    return Ok(Err(Errno::Eintr));
                }
                if deadline.is_some_and(|dl| env.kernel().clock.now_instant() >= dl) {
                    env.kernel_mut().futex_waiters.retain(|w| w.tid != my_tid);
                    return Ok(Err(Errno::Etimedout));
                }
                env.kernel_mut().set_active_wait(WaitReason::Futex {
                    key: wait_key,
                    deadline,
                });
                if let Err(err) = env.suspend() {
                    env.kernel_mut().futex_waiters.retain(|w| w.tid != my_tid);
                    return Err(err);
                }
            }
        }
        FUTEX_WAKE | FUTEX_WAKE_BITSET => {
            let bitset = if cmd == FUTEX_WAKE { u32::MAX } else { val3 };
            if bitset == 0 {
                return Ok(Err(Errno::Einval));
            }
            let woken = env.kernel_mut().futex_wake(key, bitset, val);
            Ok(Ok(i64::from(woken)))
        }
        FUTEX_REQUEUE | FUTEX_CMP_REQUEUE => {
            if (uaddr2 & 3) != 0 {
                return Ok(Err(Errno::Einval));
            }
            if cmd == FUTEX_CMP_REQUEUE {
                let cur = match env.read_u32(uaddr) {
                    Ok(v) => v,
                    Err(e) => return Ok(Err(e)),
                };
                if cur != val3 {
                    return Ok(Err(Errno::Eagain));
                }
            }
            let max_requeue = u32::try_from(timeout_or_val2 & 0xffff_ffff).unwrap_or(0);
            let target_key: FutexKey = (mem_id, uaddr2);
            let woken = env.kernel_mut().futex_wake(key, u32::MAX, val);
            let moved = env
                .kernel_mut()
                .futex_requeue(key, target_key, max_requeue);
            let ret = if cmd == FUTEX_CMP_REQUEUE {
                woken.saturating_add(moved)
            } else {
                woken
            };
            Ok(Ok(i64::from(ret)))
        }
        FUTEX_WAKE_OP => {
            if (uaddr2 & 3) != 0 {
                return Ok(Err(Errno::Einval));
            }
            let old = match env.read_u32(uaddr2) {
                Ok(v) => v,
                Err(e) => return Ok(Err(e)),
            };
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
                _ => return Ok(Err(Errno::Enosys)),
            };
            if let Err(e) = env.write_u32(uaddr2, new_val) {
                return Ok(Err(e));
            }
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
                _ => return Ok(Err(Errno::Enosys)),
            };
            let val2 = u32::try_from(timeout_or_val2 & 0xffff_ffff).unwrap_or(0);
            let target_key: FutexKey = (mem_id, uaddr2);
            let mut woken = env.kernel_mut().futex_wake(key, u32::MAX, val);
            if hit {
                woken = woken.saturating_add(env.kernel_mut().futex_wake(
                    target_key,
                    u32::MAX,
                    val2,
                ));
            }
            Ok(Ok(i64::from(woken)))
        }
        _ => Ok(Err(Errno::Enosys)),
    }
}

/// `SYS_set_robust_list(head, len)`.
pub fn sys_set_robust_list(env: &mut dyn SyscallEnv, head: u64, len: u64) -> Result<i64, Errno> {
    if len != 24 {
        return Err(Errno::Einval);
    }
    env.kernel_mut().active_thread_mut()?.robust_list_head = head;
    Ok(0)
}

/// `SYS_get_robust_list(pid, head_ptr, len_ptr)`.
pub fn sys_get_robust_list(
    env: &mut dyn SyscallEnv,
    pid: i32,
    head_ptr: u64,
    len_ptr: u64,
) -> Result<i64, Errno> {
    if pid < 0 {
        return Err(Errno::Einval);
    }
    let target_tid = if pid == 0 {
        env.kernel().current_tid
    } else {
        pid
    };
    let head = env
        .kernel()
        .threads
        .get(&target_tid)
        .map(|t| t.robust_list_head)
        .ok_or(Errno::Esrch)?;
    if head_ptr != 0 {
        env.write_u64(head_ptr, head)?;
    }
    if len_ptr != 0 {
        env.write_u64(len_ptr, 24)?;
    }
    Ok(0)
}

/// `SYS_sched_yield()`.
pub fn sys_sched_yield(env: &mut dyn SyscallEnv) -> Result<Result<i64, Errno>, SuspendError> {
    env.suspend()?;
    Ok(Ok(0))
}

/// `SYS_sched_setparam` / `SYS_sched_setscheduler` / `SYS_sched_getscheduler` / `SYS_sched_setaffinity`.
pub fn sys_sched_noop(_env: &mut dyn SyscallEnv) -> Result<i64, Errno> {
    Ok(0)
}

/// `SYS_sched_getparam(pid, param_ptr)`.
pub fn sys_sched_getparam(
    env: &mut dyn SyscallEnv,
    pid: i32,
    param_ptr: u64,
) -> Result<i64, Errno> {
    if pid < 0 || param_ptr == 0 {
        return Err(Errno::Einval);
    }
    if pid > 0
        && !env.kernel().processes.contains_key(&pid)
        && !env.kernel().threads.contains_key(&pid)
    {
        return Err(Errno::Esrch);
    }
    env.write_i32(param_ptr, 0)?;
    Ok(0)
}

/// `SYS_sched_getaffinity(pid, cpusetsize, mask_ptr)`.
pub fn sys_sched_getaffinity(
    env: &mut dyn SyscallEnv,
    pid: i32,
    cpusetsize: u64,
    mask_ptr: u64,
) -> Result<i64, Errno> {
    if pid < 0 || cpusetsize < 8 {
        return Err(Errno::Einval);
    }
    if pid > 0
        && !env.kernel().processes.contains_key(&pid)
        && !env.kernel().threads.contains_key(&pid)
    {
        return Err(Errno::Esrch);
    }
    env.write_u64(mask_ptr, 1)?;
    Ok(8)
}

/// `SYS_sched_rr_get_interval(tp_ptr)`.
pub fn sys_sched_rr_get_interval(env: &mut dyn SyscallEnv, tp_ptr: u64) -> Result<i64, Errno> {
    if tp_ptr != 0 {
        let mut ts = [0_u8; 16];
        if let Some(s) = ts.get_mut(8..16) {
            s.copy_from_slice(&2_000_000_i64.to_le_bytes());
        }
        env.write_bytes(tp_ptr, &ts)?;
    }
    Ok(0)
}

/// `SYS_getcpu(cpu_ptr, node_ptr)`.
pub fn sys_getcpu(env: &mut dyn SyscallEnv, cpu_ptr: u64, node_ptr: u64) -> Result<i64, Errno> {
    if cpu_ptr != 0 {
        env.write_u32(cpu_ptr, 0)?;
    }
    if node_ptr != 0 {
        env.write_u32(node_ptr, 0)?;
    }
    Ok(0)
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;
    use crate::mem::GuestMemory;
    use crate::state::tests::insert_test_proc_and_thread;
    use crate::syscall::TestSyscallEnv;

    fn i32_op(cmd: u32) -> i32 {
        i32::from_ne_bytes(cmd.to_ne_bytes())
    }

    #[test]
    fn futex_wait_mismatch_wake_and_fake_clock_timeout() {
        let mut env = TestSyscallEnv::new();
        let uaddr = 0x2000_u64;
        assert_eq!(env.mem.write_u32(uaddr, 7), Ok(()));
        assert_eq!(
            sys_futex(&mut env, uaddr, i32_op(FUTEX_WAIT), 8, 0, 0, 0),
            Ok(Err(Errno::Eagain))
        );

        // Explicit wake during suspend returns `Ok(0)`.
        env.set_on_suspend(move |k, _mem| {
            assert_eq!(k.futex_wake((1, uaddr), u32::MAX, 1), 1);
            Ok(())
        });
        assert_eq!(
            sys_futex(&mut env, uaddr, i32_op(FUTEX_WAIT), 7, 0, 0, 0),
            Ok(Ok(0))
        );

        // Timeout driven strictly via `FakeClock` without `Instant::now()`.
        let ts_ptr = 0x2010_u64;
        assert_eq!(env.mem.write_i64(ts_ptr, 0), Ok(()));
        assert_eq!(env.mem.write_i64(ts_ptr.saturating_add(8), 25_000_000), Ok(()));
        let clk = std::sync::Arc::clone(&env.fake_clock);
        env.set_on_suspend(move |_k, _mem| {
            clk.advance(Duration::from_millis(30));
            Ok(())
        });
        assert_eq!(
            sys_futex(&mut env, uaddr, i32_op(FUTEX_WAIT), 7, ts_ptr, 0, 0),
            Ok(Err(Errno::Etimedout))
        );
        assert!(env.kernel.futex_waiters.is_empty());
    }

    #[test]
    fn futex_cmp_requeue_wakes_and_requeues_waiters() {
        let mut env = TestSyscallEnv::new();
        insert_test_proc_and_thread(&mut env.kernel, 1, 2, 0x2_0000);
        insert_test_proc_and_thread(&mut env.kernel, 1, 3, 0x2_1000);

        let (uaddr1, uaddr2) = (0x3000_u64, 0x3008_u64);
        assert_eq!(env.mem.write_u32(uaddr1, 42), Ok(()));
        env.kernel.futex_waiters.push_back(FutexWaiter { tid: 2, key: (1, uaddr1), bitset: u32::MAX });
        env.kernel.futex_waiters.push_back(FutexWaiter { tid: 3, key: (1, uaddr1), bitset: u32::MAX });

        assert_eq!(
            sys_futex(&mut env, uaddr1, i32_op(FUTEX_CMP_REQUEUE), 1, 1, uaddr2, 99),
            Ok(Err(Errno::Eagain))
        );
        assert_eq!(
            sys_futex(&mut env, uaddr1, i32_op(FUTEX_CMP_REQUEUE), 1, 1, uaddr2, 42),
            Ok(Ok(2))
        );
        assert!(env.kernel.run_queue.contains(&2));
        assert_eq!(
            env.kernel.futex_waiters.front().map(|w| (w.tid, w.key)),
            Some((3, (1, uaddr2)))
        );
        assert_eq!(
            sys_futex(&mut env, uaddr2, i32_op(FUTEX_WAKE), 1, 0, 0, 0),
            Ok(Ok(1))
        );
        assert!(env.kernel.run_queue.contains(&3));
    }

    #[test]
    fn robust_list_and_sched_helpers_round_trip() {
        let mut env = TestSyscallEnv::new();
        assert_eq!(sys_set_robust_list(&mut env, 0x4000, 16), Err(Errno::Einval));
        assert_eq!(sys_set_robust_list(&mut env, 0x4000, 24), Ok(0));
        assert_eq!(sys_get_robust_list(&mut env, 0, 0x4100, 0x4108), Ok(0));
        assert_eq!(env.mem.read_u64(0x4100), Ok(0x4000));
        assert_eq!(env.mem.read_u64(0x4108), Ok(24));

        assert_eq!(sys_sched_getaffinity(&mut env, 0, 8, 0x4200), Ok(8));
        assert_eq!(env.mem.read_u64(0x4200), Ok(1));
        assert_eq!(sys_getcpu(&mut env, 0x4210, 0x4214), Ok(0));
        assert_eq!(env.mem.read_u32(0x4210), Ok(0));
    }
}
