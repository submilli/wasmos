//! Engine-free time, sleep, resource-limit, entropy, and system-info syscall handlers.
//!
//! Upholds `docs/arch.md` §5.2, Invariant I4 (zero engine types), and Invariant I12
//! (all time & entropy flow exclusively through `KernelState::clock` and `KernelState::entropy`).

#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use wasmos_abi::linux::{GRND_INSECURE, GRND_NONBLOCK, GRND_RANDOM, TIMER_ABSTIME};
use wasmos_abi::wire::{RUsage, Rlimit64, SysInfo, Timespec, Timeval, Tms, UtsName};
use wasmos_abi::{Errno, SYS_RISCV_FLUSH_ICACHE_LOCAL};

use super::{SuspendError, SyscallEnv, check_and_deliver_signals};
use crate::state::WaitReason;

/// Reads and validates a 16-byte Linux `struct timespec` from non-null `ts_ptr`.
pub fn read_timespec_duration(env: &dyn SyscallEnv, ts_ptr: u64) -> Result<Duration, Errno> {
    if ts_ptr == 0 {
        return Err(Errno::Efault);
    }
    let raw = env.read_bytes(ts_ptr, Timespec::BYTES as u64)?;
    Timespec::decode(&raw)?.to_duration()
}

fn sleep_until(
    env: &mut dyn SyscallEnv,
    deadline: Instant,
) -> Result<Result<i64, Errno>, SuspendError> {
    while env.kernel().clock.now_instant() < deadline {
        if check_and_deliver_signals(env, true, true)? {
            return Ok(Err(Errno::Eintr));
        }
        env.kernel_mut().set_active_wait(WaitReason::Sleep(deadline));
        env.suspend()?;
    }
    Ok(Ok(0))
}

pub fn sys_sysinfo(env: &mut dyn SyscallEnv, info_ptr: u64) -> Result<i64, Errno> {
    let info = {
        let k = env.kernel();
        let uptime = i64::try_from(k.clock.monotonic_elapsed().as_secs()).unwrap_or(0);
        let total = k.budget.limit();
        let free = total.saturating_sub(k.budget.used());
        let procs = u16::try_from(k.processes.len()).unwrap_or(1);
        SysInfo::new(uptime, total, free, procs)
    };
    env.write_bytes(info_ptr, &info.encode())?;
    Ok(0)
}

pub fn sys_uname(env: &mut dyn SyscallEnv, buf_ptr: u64) -> Result<i64, Errno> {
    let uts = UtsName::wasmos_default();
    env.write_bytes(buf_ptr, &uts.encode())?;
    Ok(0)
}

pub fn sys_clock_gettime(
    env: &mut dyn SyscallEnv,
    clk_id: i32,
    tp_ptr: u64,
) -> Result<i64, Errno> {
    if tp_ptr == 0 {
        return Ok(0);
    }
    let dur = {
        let clk = &env.kernel().clock;
        if clk_id == 0 {
            clk.realtime()
        } else {
            clk.monotonic_elapsed()
        }
    };
    let ts = Timespec::from_duration(dur);
    env.write_bytes(tp_ptr, &ts.encode())?;
    Ok(0)
}

pub fn sys_clock_getres(env: &mut dyn SyscallEnv, res_ptr: u64) -> Result<i64, Errno> {
    if res_ptr == 0 {
        return Ok(0);
    }
    let ts = Timespec { secs: 0, nsecs: 1 };
    env.write_bytes(res_ptr, &ts.encode())?;
    Ok(0)
}

pub fn sys_gettimeofday(env: &mut dyn SyscallEnv, tv_ptr: u64) -> Result<i64, Errno> {
    if tv_ptr == 0 {
        return Ok(0);
    }
    let dur = env.kernel().clock.realtime();
    let tv = Timeval::from_duration(dur);
    env.write_bytes(tv_ptr, &tv.encode())?;
    Ok(0)
}

pub fn sys_nanosleep(
    env: &mut dyn SyscallEnv,
    req_ptr: u64,
) -> Result<Result<i64, Errno>, SuspendError> {
    let dur = match read_timespec_duration(env, req_ptr) {
        Ok(d) => d,
        Err(e) => return Ok(Err(e)),
    };
    let deadline = env.kernel().clock.deadline_after(dur);
    sleep_until(env, deadline)
}

pub fn sys_clock_nanosleep(
    env: &mut dyn SyscallEnv,
    clk_id: i32,
    flags: i32,
    req_ptr: u64,
) -> Result<Result<i64, Errno>, SuspendError> {
    if (flags & TIMER_ABSTIME) == 0 {
        return sys_nanosleep(env, req_ptr);
    }
    let target = match read_timespec_duration(env, req_ptr) {
        Ok(d) => d,
        Err(e) => return Ok(Err(e)),
    };
    let deadline = env.kernel().clock.abs_deadline(clk_id == 0, target);
    sleep_until(env, deadline)
}

pub fn sys_getresugid(
    env: &mut dyn SyscallEnv,
    r_ptr: u64,
    e_ptr: u64,
    s_ptr: u64,
) -> Result<i64, Errno> {
    for ptr in [r_ptr, e_ptr, s_ptr] {
        if ptr != 0 {
            env.write_u32(ptr, 0)?;
        }
    }
    Ok(0)
}

pub fn sys_times(env: &mut dyn SyscallEnv, tms_ptr: u64) -> Result<i64, Errno> {
    let elapsed_ms = env.kernel().clock.monotonic_elapsed().as_millis();
    let ticks = i64::try_from(elapsed_ms.checked_div(10).unwrap_or(0)).unwrap_or(0);
    if tms_ptr != 0 {
        let tms = Tms {
            utime: ticks,
            ..Tms::default()
        };
        env.write_bytes(tms_ptr, &tms.encode())?;
    }
    Ok(ticks.saturating_add(100_000))
}

pub fn sys_prlimit64(
    env: &mut dyn SyscallEnv,
    resource: i32,
    old_ptr: u64,
) -> Result<i64, Errno> {
    if old_ptr == 0 {
        return Ok(0);
    }
    let mem_lim = env.kernel().budget.limit();
    // Standard Linux `RLIMIT_*`: 3 = STACK, 5 = DATA, 7 = NOFILE, 9 = AS; others = RLIM_INFINITY.
    let (cur, max) = match resource {
        3 => (8 << 20, 16 << 20),
        7 => (1024, 1024),
        5 | 9 => (mem_lim, mem_lim),
        _ => (u64::MAX, u64::MAX),
    };
    let rlim = Rlimit64 { cur, max };
    env.write_bytes(old_ptr, &rlim.encode())?;
    Ok(0)
}

pub fn sys_getrusage(env: &mut dyn SyscallEnv, usage_ptr: u64) -> Result<i64, Errno> {
    if usage_ptr == 0 {
        return Ok(0);
    }
    let elapsed = env.kernel().clock.monotonic_elapsed();
    let rusage = RUsage::from_elapsed(elapsed);
    env.write_bytes(usage_ptr, &rusage.encode())?;
    Ok(0)
}

pub fn sys_setitimer(env: &mut dyn SyscallEnv, ovalue_ptr: u64) -> Result<i64, Errno> {
    if ovalue_ptr != 0 {
        env.write_bytes(ovalue_ptr, &[0_u8; 32])?;
    }
    Ok(0)
}

pub fn sys_getcpu(
    env: &mut dyn SyscallEnv,
    cpu_ptr: u64,
    node_ptr: u64,
) -> Result<i64, Errno> {
    if cpu_ptr != 0 {
        env.write_u32(cpu_ptr, 0)?;
    }
    if node_ptr != 0 {
        env.write_u32(node_ptr, 0)?;
    }
    Ok(0)
}

pub fn sys_getrandom(
    env: &mut dyn SyscallEnv,
    buf_ptr: u64,
    len: u64,
    flags_raw: i32,
) -> Result<i64, Errno> {
    let flags = u32::from_ne_bytes(flags_raw.to_ne_bytes());
    if (flags & !(GRND_NONBLOCK | GRND_RANDOM | GRND_INSECURE)) != 0 {
        return Err(Errno::Einval);
    }
    if (flags & (GRND_RANDOM | GRND_INSECURE)) == (GRND_RANDOM | GRND_INSECURE) {
        return Err(Errno::Einval);
    }
    let capped = usize::try_from(len.min(65_536)).map_err(|_| Errno::Efault)?;
    let capped_u64 = u64::try_from(capped).map_err(|_| Errno::Efault)?;
    let _ = env.validate_range(buf_ptr, capped_u64)?;
    let out = env.kernel().generate_random_bytes(capped)?;
    env.write_bytes(buf_ptr, &out)?;
    Ok(i64::try_from(capped).unwrap_or(0))
}

pub fn sys_riscv_hwprobe(
    _env: &dyn SyscallEnv,
    _pairs_ptr: u64,
    _pair_count: u64,
    _cpusetsize: u64,
    _cpus_ptr: u64,
    _flags: i32,
) -> Result<i64, Errno> {
    Err(Errno::Enosys)
}

pub fn sys_riscv_flush_icache(
    _env: &dyn SyscallEnv,
    _start: u64,
    _end: u64,
    flags: u64,
) -> Result<i64, Errno> {
    if flags == 0 || flags == SYS_RISCV_FLUSH_ICACHE_LOCAL {
        Ok(0)
    } else {
        Err(Errno::Einval)
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::clock::Clock;
    use crate::mem::GuestMemory;
    use crate::signal::{KSigAction, SIGUSR1};
    use crate::syscall::TestSyscallEnv;

    #[test]
    fn clocks_sysinfo_uname_times_rusage_and_rlimit_use_fake_clock_and_wire_codecs() {
        let mut env = TestSyscallEnv::new();
        env.fake_clock
            .advance(Duration::new(42, 250_000_000));

        assert_eq!(sys_clock_gettime(&mut env, 0, 0), Ok(0));
        assert_eq!(sys_clock_gettime(&mut env, 0, 0x2000), Ok(0));
        let rt = Timespec::decode(&env.read_bytes(0x2000, 16).unwrap_or_default());
        assert_eq!(rt, Ok(Timespec { secs: 1_700_000_042, nsecs: 250_000_000 }));

        assert_eq!(sys_clock_gettime(&mut env, 1, 0x2020), Ok(0));
        let mono = Timespec::decode(&env.read_bytes(0x2020, 16).unwrap_or_default());
        assert_eq!(mono, Ok(Timespec { secs: 42, nsecs: 250_000_000 }));

        assert_eq!(sys_clock_getres(&mut env, 0x2040), Ok(0));
        assert_eq!(
            Timespec::decode(&env.read_bytes(0x2040, 16).unwrap_or_default()),
            Ok(Timespec { secs: 0, nsecs: 1 })
        );

        assert_eq!(sys_gettimeofday(&mut env, 0x2060), Ok(0));
        assert_eq!(
            Timeval::decode(&env.read_bytes(0x2060, 16).unwrap_or_default()),
            Ok(Timeval { secs: 1_700_000_042, usecs: 250_000 })
        );

        assert_eq!(sys_sysinfo(&mut env, 0x2100), Ok(0));
        let info = SysInfo::decode(&env.read_bytes(0x2100, SysInfo::BYTES as u64).unwrap_or_default());
        assert_eq!(info.map(|i| (i.uptime, i.procs, i.totalram)), Ok((42, 1, 32 << 20)));

        assert_eq!(sys_uname(&mut env, 0x2200), Ok(0));
        let uts_raw = env.read_bytes(0x2200, UtsName::BYTES as u64).unwrap_or_default();
        assert_eq!(UtsName::decode(&uts_raw), Ok(UtsName::wasmos_default()));

        assert_eq!(sys_times(&mut env, 0x2400), Ok(104_225));
        let tms = Tms::decode(&env.read_bytes(0x2400, Tms::BYTES as u64).unwrap_or_default());
        assert_eq!(tms.map(|t| t.utime), Ok(4_225));

        assert_eq!(sys_getrusage(&mut env, 0x2500), Ok(0));
        let ru = RUsage::decode(&env.read_bytes(0x2500, RUsage::BYTES as u64).unwrap_or_default());
        assert_eq!(ru.map(|r| r.utime), Ok(Timeval { secs: 42, usecs: 250_000 }));

        assert_eq!(sys_prlimit64(&mut env, 7, 0x2600), Ok(0));
        assert_eq!(
            Rlimit64::decode(&env.read_bytes(0x2600, 16).unwrap_or_default()),
            Ok(Rlimit64 { cur: 1024, max: 1024 })
        );
        assert_eq!(sys_prlimit64(&mut env, 9, 0x2600), Ok(0));
        assert_eq!(
            Rlimit64::decode(&env.read_bytes(0x2600, 16).unwrap_or_default()),
            Ok(Rlimit64 { cur: 32 << 20, max: 32 << 20 })
        );
    }

    #[test]
    fn nanosleep_and_clock_nanosleep_advance_fake_clock_on_suspend_and_interrupt_on_signal() {
        let mut env = TestSyscallEnv::new();
        assert_eq!(sys_nanosleep(&mut env, 0), Ok(Err(Errno::Efault)));

        let bad_ts = Timespec { secs: -1, nsecs: 0 };
        assert_eq!(env.write_bytes(0x3000, &bad_ts.encode()), Ok(()));
        assert_eq!(sys_nanosleep(&mut env, 0x3000), Ok(Err(Errno::Einval)));

        let req = Timespec { secs: 0, nsecs: 60_000_000 };
        assert_eq!(env.write_bytes(0x3000, &req.encode()), Ok(()));
        let suspends = Arc::new(AtomicUsize::new(0));
        let suspends_hook = Arc::clone(&suspends);
        let clk = Arc::clone(&env.fake_clock);
        env.set_on_suspend(move |kernel, _mem| {
            let _ = suspends_hook.fetch_add(1, Ordering::SeqCst);
            assert!(matches!(
                kernel.active_thread().ok().and_then(|t| t.wait_reason),
                Some(WaitReason::Sleep(_))
            ));
            if let Ok(t) = kernel.active_thread_mut() {
                t.wait_reason = None;
            }
            clk.advance(Duration::from_millis(25));
            Ok(())
        });

        assert_eq!(sys_nanosleep(&mut env, 0x3000), Ok(Ok(0)));
        assert_eq!(suspends.load(Ordering::SeqCst), 3);
        assert_eq!(env.fake_clock.monotonic_elapsed(), Duration::from_millis(75));

        // `TIMER_ABSTIME` monotonic target at 120ms requires two more 25ms steps (`75 -> 125ms`).
        let abs_req = Timespec { secs: 0, nsecs: 120_000_000 };
        assert_eq!(env.write_bytes(0x3020, &abs_req.encode()), Ok(()));
        assert_eq!(
            sys_clock_nanosleep(&mut env, 1, TIMER_ABSTIME, 0x3020),
            Ok(Ok(0))
        );
        assert_eq!(suspends.load(Ordering::SeqCst), 5);

        // Caught unmasked signal delivered during sleep returns `EINTR`.
        if let Ok(p) = env.kernel.active_proc_mut() {
            let _ = p.sig_actions.set(
                SIGUSR1,
                KSigAction { handler: 4, flags: 0, restorer: 0, mask: 0 },
            );
        }
        let long_req = Timespec { secs: 5, nsecs: 0 };
        assert_eq!(env.write_bytes(0x3040, &long_req.encode()), Ok(()));
        env.set_on_suspend(|kernel, _mem| {
            kernel.send_signal_to_pid(1, SIGUSR1);
            Ok(())
        });
        assert_eq!(sys_nanosleep(&mut env, 0x3040), Ok(Err(Errno::Eintr)));
    }

    #[test]
    fn getrandom_ids_itimer_and_riscv_icache_validate_inputs() {
        let mut env = TestSyscallEnv::new();
        assert_eq!(sys_getrandom(&mut env, 0x4000, 32, 0), Ok(32));
        let rnd = env.read_bytes(0x4000, 32).unwrap_or_default();
        assert_eq!(rnd.len(), 32);
        assert!(rnd.iter().any(|&b| b != 0));

        let both = i32::try_from(GRND_RANDOM | GRND_INSECURE).unwrap_or(0);
        assert_eq!(sys_getrandom(&mut env, 0x4000, 16, both), Err(Errno::Einval));
        assert_eq!(sys_getrandom(&mut env, 0x4000, 16, 0x100), Err(Errno::Einval));
        assert_eq!(sys_getrandom(&mut env, u64::MAX, 16, 0), Err(Errno::Efault));

        assert_eq!(env.write_u32(0x4100, 99), Ok(()));
        assert_eq!(sys_getresugid(&mut env, 0x4100, 0x4104, 0), Ok(0));
        assert_eq!(env.read_u32(0x4100), Ok(0));
        assert_eq!(sys_setitimer(&mut env, 0x4120), Ok(0));
        assert_eq!(sys_getcpu(&mut env, 0x4140, 0x4144), Ok(0));
        assert_eq!(sys_riscv_hwprobe(&env, 0, 0, 0, 0, 0), Err(Errno::Enosys));
        assert_eq!(sys_riscv_flush_icache(&env, 0, 0, 0), Ok(0));
        assert_eq!(sys_riscv_flush_icache(&env, 0, 0, SYS_RISCV_FLUSH_ICACHE_LOCAL), Ok(0));
        assert_eq!(sys_riscv_flush_icache(&env, 0, 0, 2), Err(Errno::Einval));
    }
}
