//! Engine-free time, sleep, resource-limit, entropy, and system-info syscall handlers (`M1-02`).
//!
//! Reference area ported end-to-end onto [`SyscallCtx`], [`GuestMem`] typed/bounded accessors,
//! and [`SyscallOutcome`] (`Done` / `Block` / `Control`) per `docs/arch.md` §5.2 & §5.3,
//! upholding Invariants I4 (no engine types), I5 (no suspension while holding kernel state),
//! I6 (copy-in/copy-out only), and I12 (time and entropy via providers).

#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use wasmos_abi::linux::{
    CLOCK_BOOTTIME, CLOCK_BOOTTIME_ALARM, CLOCK_MONOTONIC, CLOCK_MONOTONIC_COARSE,
    CLOCK_MONOTONIC_RAW, CLOCK_PROCESS_CPUTIME_ID, CLOCK_REALTIME, CLOCK_REALTIME_ALARM,
    CLOCK_REALTIME_COARSE, CLOCK_TAI, CLOCK_THREAD_CPUTIME_ID, GRND_INSECURE, GRND_NONBLOCK,
    GRND_RANDOM, RLIMIT_NOFILE, RLIMIT_NPROC, RLIMIT_SIGPENDING,
    RLIMIT_STACK, TIMER_ABSTIME,
};
use wasmos_abi::wire::{Rlimit64, SysInfo, Timespec, Timeval, UtsName};
use wasmos_abi::Errno;

use super::seam::{SyscallBlockState, SyscallCtx, SyscallOutcome};
use crate::cputime::{duration_to_u64_ns, ns_to_clock_ticks};
use crate::fd::MAX_FD_TABLE_SIZE;

/// Reads and validates a 16-byte Linux `struct timespec` from non-null `ts_ptr` via [`GuestMem`].
pub fn read_timespec_duration(ctx: &SyscallCtx<'_>, ts_ptr: u64) -> Result<Duration, Errno> {
    ctx.read_struct::<Timespec>(ts_ptr)?.to_duration()
}

fn sleep_until(
    ctx: &mut SyscallCtx<'_>,
    compute_deadline: impl FnOnce(&SyscallCtx<'_>) -> Result<Instant, Errno>,
) -> SyscallOutcome {
    let deadline = match ctx.block_state() {
        SyscallBlockState::Deadline(Some(dl)) => dl,
        _ => match compute_deadline(ctx) {
            Ok(dl) => {
                ctx.set_block_state(SyscallBlockState::Deadline(Some(dl)));
                dl
            }
            Err(e) => return SyscallOutcome::err(e),
        },
    };
    if ctx.kernel.clock.now_instant() >= deadline {
        return SyscallOutcome::ok(0);
    }
    if let Some(sig_out) = ctx.check_signals_for_wait(false) {
        return sig_out;
    }
    ctx.block_until_deadline(deadline)
}

pub fn sys_sysinfo(ctx: &mut SyscallCtx<'_>, info_ptr: u64) -> SyscallOutcome {
    let info = {
        let k = &*ctx.kernel;
        let uptime = i64::try_from(k.clock.monotonic_elapsed().as_secs()).unwrap_or(0);
        let total = k.budget.limit();
        let free = total.saturating_sub(k.budget.used());
        let procs = u16::try_from(k.processes.len()).unwrap_or(1);
        SysInfo::new(uptime, total, free, procs)
    };
    ctx.write_struct(info_ptr, &info).map(|()| 0).into()
}

pub fn sys_uname(ctx: &mut SyscallCtx<'_>, buf_ptr: u64) -> SyscallOutcome {
    let uts = UtsName::wasmos_default();
    ctx.write_struct(buf_ptr, &uts).map(|()| 0).into()
}

pub fn sys_clock_gettime(ctx: &mut SyscallCtx<'_>, clk_id: i32, tp_ptr: u64) -> SyscallOutcome {
    let dur = match ctx.kernel.read_clock(ctx.pid, ctx.tid, clk_id) {
        Ok(d) => d,
        Err(e) => return SyscallOutcome::err(e),
    };
    let ts = Timespec::from_duration(dur);
    ctx.write_struct(tp_ptr, &ts).map(|()| 0).into()
}

pub fn sys_clock_getres(ctx: &mut SyscallCtx<'_>, clk_id: i32, res_ptr: u64) -> SyscallOutcome {
    if let Err(e) = ctx.kernel.validate_clock(ctx.pid, ctx.tid, clk_id) {
        return SyscallOutcome::err(e);
    }
    let ts = Timespec { secs: 0, nsecs: 1 };
    ctx.write_opt_struct(res_ptr, &ts).map(|()| 0).into()
}

pub fn sys_gettimeofday(ctx: &mut SyscallCtx<'_>, tv_ptr: u64) -> SyscallOutcome {
    if tv_ptr == 0 {
        return SyscallOutcome::ok(0);
    }
    let tv = Timeval::from_duration(ctx.kernel.clock.realtime());
    ctx.write_struct(tv_ptr, &tv).map(|()| 0).into()
}

pub fn sys_nanosleep(ctx: &mut SyscallCtx<'_>, req_ptr: u64) -> SyscallOutcome {
    sleep_until(ctx, |c| {
        let dur = read_timespec_duration(c, req_ptr)?;
        Ok(c.kernel.clock.deadline_after(dur))
    })
}

pub fn sys_clock_nanosleep(
    ctx: &mut SyscallCtx<'_>,
    clk_id: i32,
    flags: i32,
    req_ptr: u64,
) -> SyscallOutcome {
    if (flags & !TIMER_ABSTIME) != 0 {
        return SyscallOutcome::err(Errno::Einval);
    }
    let realtime = match clk_id {
        CLOCK_REALTIME | CLOCK_TAI => true,
        CLOCK_MONOTONIC | CLOCK_BOOTTIME => false,
        CLOCK_THREAD_CPUTIME_ID => return SyscallOutcome::err(Errno::Einval),
        CLOCK_PROCESS_CPUTIME_ID
        | CLOCK_MONOTONIC_RAW
        | CLOCK_REALTIME_COARSE
        | CLOCK_MONOTONIC_COARSE
        | CLOCK_REALTIME_ALARM
        | CLOCK_BOOTTIME_ALARM => return SyscallOutcome::err(Errno::Eopnotsupp),
        id if id < 0 => match ctx.kernel.validate_clock(ctx.pid, ctx.tid, id) {
            Ok(()) => return SyscallOutcome::err(Errno::Eopnotsupp),
            Err(e) => return SyscallOutcome::err(e),
        },
        _ => return SyscallOutcome::err(Errno::Einval),
    };
    if (flags & TIMER_ABSTIME) == 0 {
        return sys_nanosleep(ctx, req_ptr);
    }
    sleep_until(ctx, |c| {
        let target = read_timespec_duration(c, req_ptr)?;
        Ok(c.kernel.clock.abs_deadline(realtime, target))
    })
}

pub fn sys_times(ctx: &mut SyscallCtx<'_>, tms_ptr: u64) -> SyscallOutcome {
    let tms = match ctx.kernel.process_tms(ctx.pid) {
        Ok(t) => t,
        Err(e) => return SyscallOutcome::err(e),
    };
    let uptime_ticks = ns_to_clock_ticks(duration_to_u64_ns(ctx.kernel.clock.monotonic_elapsed()));
    ctx.write_opt_struct(tms_ptr, &tms)
        .map(|()| uptime_ticks.saturating_add(100_000))
        .into()
}

pub fn sys_prlimit64(
    ctx: &mut SyscallCtx<'_>,
    pid: i32,
    resource: i32,
    new_ptr: u64,
    old_ptr: u64,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if pid < 0 || !(0..16).contains(&resource) {
            return Err(Errno::Einval);
        }
        let target_pid = if pid == 0 { ctx.kernel.current_pid } else { pid };
        let new_lim = if new_ptr != 0 {
            let lim = ctx.read_struct::<Rlimit64>(new_ptr)?;
            if lim.cur > lim.max {
                return Err(Errno::Einval);
            }
            // Linux refuses a descriptor limit above `fs.nr_open`.
            if resource == RLIMIT_NOFILE && lim.max > u64::try_from(MAX_FD_TABLE_SIZE).unwrap_or(0) {
                return Err(Errno::Eperm);
            }
            Some(lim)
        } else {
            None
        };
        let (cur_nofile, cur_nproc, cur_sigpend) = {
            let p = ctx.kernel.processes.get(&target_pid).ok_or(Errno::Esrch)?;
            (p.rlim_nofile, p.rlim_nproc, p.rlim_sigpending)
        };
        let old_lim = match resource {
            RLIMIT_STACK => Rlimit64 { cur: 8 << 20, max: 16 << 20 },
            RLIMIT_NPROC => Rlimit64 { cur: cur_nproc.0, max: cur_nproc.1 },
            RLIMIT_NOFILE => Rlimit64 { cur: cur_nofile.0, max: cur_nofile.1 },
            RLIMIT_SIGPENDING => Rlimit64 { cur: cur_sigpend.0, max: cur_sigpend.1 },
            // `RLIMIT_AS` and `RLIMIT_DATA` among them: the memory budget is the OS's
            // `memory.max`, a limit on what is committed, as a cgroup's is, not on address
            // space. Runtimes size reservations by `RLIMIT_AS` (V8's Wasm guard regions).
            _ => Rlimit64 { cur: u64::MAX, max: u64::MAX },
        };
        if old_ptr != 0 {
            ctx.write_struct(old_ptr, &old_lim)?;
        }
        if let Some(lim) = new_lim {
            if resource == RLIMIT_NOFILE {
                let p = ctx.kernel.processes.get_mut(&target_pid).ok_or(Errno::Esrch)?;
                p.rlim_nofile = (lim.cur, lim.max);
            } else if resource == RLIMIT_NPROC {
                let p = ctx.kernel.processes.get_mut(&target_pid).ok_or(Errno::Esrch)?;
                p.rlim_nproc = (lim.cur, lim.max);
            } else if resource == RLIMIT_SIGPENDING {
                let p = ctx.kernel.processes.get_mut(&target_pid).ok_or(Errno::Esrch)?;
                p.rlim_sigpending = (lim.cur, lim.max);
            }
        }
        Ok(0)
    })();
    res.into()
}

pub fn sys_getrusage(ctx: &mut SyscallCtx<'_>, who: i32, usage_ptr: u64) -> SyscallOutcome {
    let rusage = match ctx.kernel.rusage_for_who(ctx.pid, ctx.tid, who) {
        Ok(ru) => ru,
        Err(e) => return SyscallOutcome::err(e),
    };
    ctx.write_struct(usage_ptr, &rusage).map(|()| 0).into()
}

pub fn sys_getcpu(ctx: &mut SyscallCtx<'_>, cpu_ptr: u64, node_ptr: u64) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if cpu_ptr != 0 {
            ctx.mem.write_u32(cpu_ptr, 0)?;
        }
        if node_ptr != 0 {
            ctx.mem.write_u32(node_ptr, 0)?;
        }
        Ok(0)
    })();
    res.into()
}

pub fn sys_getrandom(
    ctx: &mut SyscallCtx<'_>,
    buf_ptr: u64,
    len: u64,
    flags_raw: i32,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let flags = u32::from_ne_bytes(flags_raw.to_ne_bytes());
        if (flags & !(GRND_NONBLOCK | GRND_RANDOM | GRND_INSECURE)) != 0 {
            return Err(Errno::Einval);
        }
        if (flags & (GRND_RANDOM | GRND_INSECURE)) == (GRND_RANDOM | GRND_INSECURE) {
            return Err(Errno::Einval);
        }
        let capped = usize::try_from(len.min(65_536)).map_err(|_| Errno::Efault)?;
        let capped_u64 = u64::try_from(capped).map_err(|_| Errno::Efault)?;
        let _ = ctx.mem.check_access(buf_ptr, capped_u64, true)?;
        let out = ctx.kernel.generate_random_bytes(capped)?;
        ctx.mem.copy_out(buf_ptr, &out)?;
        Ok(i64::try_from(capped).unwrap_or(0))
    })();
    res.into()
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use wasmos_abi::kernel_block;
    use wasmos_abi::linux::RUSAGE_SELF;
    use wasmos_abi::syscalls::nr;
    use wasmos_abi::wire::{RUsage, Tms};

    use super::*;
    use crate::clock::Clock;
    use crate::mem::{GuestMem, GuestMemExt, PagePerm};
    use crate::signal::{KSigAction, SA_RESTART, SIGCONT, SIGSTOP, SIGTERM, SIGUSR1};
    use crate::syscall::SyscallHarness;
    use crate::syscall::seam::SyscallControl;

    #[test]
    fn clocks_sysinfo_uname_times_rusage_and_rlimit_run_against_vec_guest_mem() {
        let mut h = SyscallHarness::new();
        h.fake_clock.advance(Duration::new(42, 250_000_000));

        let tp_rt = h.alloc(16);
        let tp_mono = h.alloc(16);
        let res_buf = h.alloc(16);
        let tv_buf = h.alloc(16);
        let info_buf = h.alloc(112);
        let uts_buf = h.alloc(390);
        let tms_buf = h.alloc(32);
        let ru_buf = h.alloc(144);
        let rlim_buf = h.alloc(16);

        assert_eq!(h.call(|c| sys_clock_gettime(c, 0, 0)), SyscallOutcome::err(Errno::Efault));
        assert_eq!(h.call(|c| sys_clock_gettime(c, 0, tp_rt)), SyscallOutcome::ok(0));
        assert_eq!(
            h.mem.read_struct::<Timespec>(tp_rt),
            Ok(Timespec { secs: 1_700_000_042, nsecs: 250_000_000 })
        );

        assert_eq!(h.call(|c| sys_clock_gettime(c, 1, tp_mono)), SyscallOutcome::ok(0));
        assert_eq!(
            h.mem.read_struct::<Timespec>(tp_mono),
            Ok(Timespec { secs: 42, nsecs: 250_000_000 })
        );

        assert_eq!(h.call(|c| sys_clock_getres(c, 1, res_buf)), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_struct::<Timespec>(res_buf), Ok(Timespec { secs: 0, nsecs: 1 }));

        assert_eq!(h.call(|c| sys_gettimeofday(c, tv_buf)), SyscallOutcome::ok(0));
        assert_eq!(
            h.mem.read_struct::<Timeval>(tv_buf),
            Ok(Timeval { secs: 1_700_000_042, usecs: 250_000 })
        );

        // Null-page / `PROT_NONE` pointers fail cleanly with `EFAULT`.
        assert_eq!(h.call(|c| sys_uname(c, 0)), SyscallOutcome::err(Errno::Efault));
        assert_eq!(h.call(|c| sys_sysinfo(c, 0x100)), SyscallOutcome::err(Errno::Efault));

        assert_eq!(h.call(|c| sys_sysinfo(c, info_buf)), SyscallOutcome::ok(0));
        assert_eq!(
            h.mem.read_struct::<SysInfo>(info_buf).map(|i| (i.uptime, i.procs, i.totalram)),
            Ok((42, 1, 32 << 20))
        );

        assert_eq!(h.call(|c| sys_uname(c, uts_buf)), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_struct::<UtsName>(uts_buf), Ok(UtsName::wasmos_default()));

        // Advancing wall/monotonic clock while the thread is not running leaves CPU times at 0.
        assert_eq!(h.call(|c| sys_times(c, tms_buf)), SyscallOutcome::ok(104_225));
        assert_eq!(h.mem.read_struct::<Tms>(tms_buf), Ok(Tms::default()));

        assert_eq!(h.call(|c| sys_getrusage(c, RUSAGE_SELF, ru_buf)), SyscallOutcome::ok(0));
        assert_eq!(
            h.mem.read_struct::<RUsage>(ru_buf).map(|r| (r.utime, r.stime)),
            Ok((Timeval::default(), Timeval::default()))
        );

        assert_eq!(h.call(|c| sys_prlimit64(c, 0, 7, 0, rlim_buf)), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_struct::<Rlimit64>(rlim_buf), Ok(Rlimit64 { cur: 1024, max: 524_288 }));
        // RLIMIT_AS (9) and RLIMIT_DATA (2) are unlimited: the 32 MiB budget is `memory.max`.
        for resource in [9, 2] {
            assert_eq!(h.call(|c| sys_prlimit64(c, 0, resource, 0, rlim_buf)), SyscallOutcome::ok(0));
            assert_eq!(
                h.mem.read_struct::<Rlimit64>(rlim_buf),
                Ok(Rlimit64 { cur: u64::MAX, max: u64::MAX })
            );
        }
    }

    #[test]
    fn nanosleep_and_clock_nanosleep_exercise_block_eintr_sigstop_and_control() {
        let mut h = SyscallHarness::new();
        let req_ptr = h.alloc(16);
        let abs_ptr = h.alloc(16);

        assert_eq!(h.step_nr(nr::NANOSLEEP, &[0, 0]), SyscallOutcome::err(Errno::Efault));
        assert_eq!(
            h.mem.write_struct(req_ptr, &Timespec { secs: -1, nsecs: 0 }),
            Ok(())
        );
        assert_eq!(h.step_nr(nr::NANOSLEEP, &[req_ptr, 0]), SyscallOutcome::err(Errno::Einval));

        // 60ms relative `nanosleep` stepped across 3 x 25ms wakeups: deadline must NOT drift!
        assert_eq!(
            h.mem.write_struct(req_ptr, &Timespec { secs: 0, nsecs: 60_000_000 }),
            Ok(())
        );
        let blocks = Arc::new(AtomicUsize::new(0));
        let blocks_hook = Arc::clone(&blocks);
        let clk = Arc::clone(&h.fake_clock);
        let out = h.run_nr_with_wakeup(nr::NANOSLEEP, &[req_ptr, 0], move |_k, _m| {
            let _ = blocks_hook.fetch_add(1, Ordering::SeqCst);
            clk.advance(Duration::from_millis(25));
        });
        assert_eq!(out, SyscallOutcome::ok(0));
        assert_eq!(blocks.load(Ordering::SeqCst), 3);
        assert_eq!(h.fake_clock.monotonic_elapsed(), Duration::from_millis(75));

        // `TIMER_ABSTIME` monotonic target at 120ms (`75ms -> 125ms` in two 25ms steps), with `SIGSTOP`/`SIGCONT`.
        assert_eq!(
            h.mem.write_struct(abs_ptr, &Timespec { secs: 0, nsecs: 120_000_000 }),
            Ok(())
        );
        h.begin();
        let args_abs = [1_u64, u64::try_from(TIMER_ABSTIME).unwrap_or(1), abs_ptr, 0];
        assert_eq!(h.step_nr(nr::CLOCK_NANOSLEEP, &args_abs), SyscallOutcome::Block);
        h.kernel.send_signal_to_pid(1, SIGSTOP);
        assert_eq!(h.step_nr(nr::CLOCK_NANOSLEEP, &args_abs), SyscallOutcome::Block);
        assert_eq!(h.kernel.processes.get(&1).map(|p| p.stopped), Some(true));
        h.kernel.send_signal_to_pid(1, SIGCONT);
        h.fake_clock.advance(Duration::from_millis(50));
        assert_eq!(h.step_nr(nr::CLOCK_NANOSLEEP, &args_abs), SyscallOutcome::ok(0));

        // Caught `SIGUSR1` (even with `SA_RESTART`) returns `-EINTR` (never `RESTART_SYSCALL`) and sets `signal_pending`.
        if let Some(p) = h.kernel.processes.get_mut(&1) {
            let _ = p.sig_actions.set(
                SIGUSR1,
                KSigAction { handler: 4, flags: SA_RESTART, restorer: 0, mask: 0 },
            );
        }
        assert_eq!(h.mem.write_struct(req_ptr, &Timespec { secs: 5, nsecs: 0 }), Ok(()));
        h.begin();
        assert_eq!(h.step_nr(nr::NANOSLEEP, &[req_ptr, 0]), SyscallOutcome::Block);
        h.kernel.send_signal_to_pid(1, SIGUSR1);
        assert_eq!(h.step_nr(nr::NANOSLEEP, &[req_ptr, 0]), SyscallOutcome::err(Errno::Eintr));
        assert_eq!(
            h.mem.read_u32(SyscallHarness::KB_ADDR.saturating_add(kernel_block::SIGNAL_PENDING_OFFSET)),
            Ok(1)
        );
        if let Some(p) = h.kernel.processes.get_mut(&1) {
            p.sig_pending.clear();
        }

        // Uncaught `SIGTERM` during `nanosleep` yields `Control(TerminateSignal { sig: SIGTERM })`.
        h.begin();
        assert_eq!(h.step_nr(nr::NANOSLEEP, &[req_ptr, 0]), SyscallOutcome::Block);
        h.kernel.send_signal_to_pid(1, SIGTERM);
        assert_eq!(
            h.step_nr(nr::NANOSLEEP, &[req_ptr, 0]),
            SyscallOutcome::Control(SyscallControl::TerminateSignal { sig: SIGTERM })
        );
    }

    #[test]
    fn getrandom_setitimer_and_getcpu_validate_inputs_and_permissions() {
        let mut h = SyscallHarness::new();
        let rnd_buf = h.alloc(64);
        let cpu_buf = h.alloc(16);
        let itimer_buf = h.alloc(32);

        assert_eq!(h.call(|c| sys_getrandom(c, rnd_buf, 32, 0)), SyscallOutcome::ok(32));
        let rnd = h.mem.read_bytes(rnd_buf, 32).unwrap_or_default();
        assert!(rnd.iter().any(|&b| b != 0));

        // Read-only page rejects `getrandom` write with `EFAULT` before overwriting.
        h.mem.set_page_perm(3, PagePerm::RO);
        assert_eq!(h.call(|c| sys_getrandom(c, 0x3_0000, 16, 0)), SyscallOutcome::err(Errno::Efault));

        let both = i32::try_from(GRND_RANDOM | GRND_INSECURE).unwrap_or(0);
        assert_eq!(h.call(|c| sys_getrandom(c, rnd_buf, 16, both)), SyscallOutcome::err(Errno::Einval));
        assert_eq!(h.call(|c| sys_getrandom(c, rnd_buf, 16, 0x100)), SyscallOutcome::err(Errno::Einval));
        assert_eq!(h.call(|c| sys_getrandom(c, u64::MAX, 16, 0)), SyscallOutcome::err(Errno::Efault));

        assert_eq!(h.call(|c| super::super::timers::sys_setitimer(c, 0, 0, itimer_buf)), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_getcpu(c, cpu_buf, cpu_buf.saturating_add(4))), SyscallOutcome::ok(0));
    }

    #[test]
    fn rlimit_nofile_persists_and_enforces_fd_allocation() {
        let mut h = SyscallHarness::new();
        let new_lim = h.alloc(16);
        let old_lim = h.alloc(16);
        let dev_null = h.alloc_cstr("/dev/null");
        let at_fdcwd = u64::from_ne_bytes(i64::from(wasmos_abi::linux::AT_FDCWD).to_ne_bytes());

        // cur > max must fail with EINVAL.
        assert_eq!(h.mem.write_struct(new_lim, &Rlimit64 { cur: 20, max: 10 }), Ok(()));
        assert_eq!(h.step_nr(nr::SETRLIMIT, &[7, new_lim]), SyscallOutcome::err(Errno::Einval));

        // Lower RLIMIT_NOFILE to 5 (fds 0,1,2 are open, so 3 and 4 succeed, then EMFILE).
        assert_eq!(h.mem.write_struct(new_lim, &Rlimit64 { cur: 5, max: 42 }), Ok(()));
        assert_eq!(h.step_nr(nr::PRLIMIT64, &[0, 7, new_lim, old_lim]), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_struct::<Rlimit64>(old_lim), Ok(Rlimit64 { cur: 1024, max: 524_288 }));
        assert_eq!(h.step_nr(nr::GETRLIMIT, &[7, old_lim]), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_struct::<Rlimit64>(old_lim), Ok(Rlimit64 { cur: 5, max: 42 }));

        assert_eq!(h.step_nr(nr::OPENAT, &[at_fdcwd, dev_null, 0, 0]), SyscallOutcome::ok(3));
        assert_eq!(h.step_nr(nr::DUP, &[3]), SyscallOutcome::ok(4));
        assert_eq!(h.step_nr(nr::DUP, &[3]), SyscallOutcome::err(Errno::Emfile));
        assert_eq!(h.step_nr(nr::DUP3, &[3, 5, 0]), SyscallOutcome::err(Errno::Ebadf));
        assert_eq!(h.step_nr(nr::OPENAT, &[at_fdcwd, dev_null, 0, 0]), SyscallOutcome::err(Errno::Emfile));

        // Lowering RLIMIT_NOFILE to 0 blocks allocating any new fd.
        assert_eq!(h.mem.write_struct(new_lim, &Rlimit64 { cur: 0, max: 42 }), Ok(()));
        assert_eq!(h.step_nr(nr::SETRLIMIT, &[7, new_lim]), SyscallOutcome::ok(0));
        assert_eq!(h.step_nr(nr::CLOSE, &[3]), SyscallOutcome::ok(0));
        assert_eq!(h.step_nr(nr::DUP, &[0]), SyscallOutcome::err(Errno::Emfile));

        // A hard limit above `fs.nr_open` is refused; below it, descriptors past 1024 can be had.
        assert_eq!(h.mem.write_struct(new_lim, &Rlimit64 { cur: 8, max: (1 << 20) + 1 }), Ok(()));
        assert_eq!(h.step_nr(nr::SETRLIMIT, &[7, new_lim]), SyscallOutcome::err(Errno::Eperm));
        assert_eq!(h.mem.write_struct(new_lim, &Rlimit64 { cur: 4096, max: 1 << 20 }), Ok(()));
        assert_eq!(h.step_nr(nr::SETRLIMIT, &[7, new_lim]), SyscallOutcome::ok(0));
        assert_eq!(h.step_nr(nr::DUP3, &[0, 3000, 0]), SyscallOutcome::ok(3000));
        assert_eq!(h.step_nr(nr::DUP3, &[0, 4096, 0]), SyscallOutcome::err(Errno::Ebadf));
    }
}
