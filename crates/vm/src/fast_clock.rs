//! Lock-free fast paths for wall and monotonic clock syscalls (`clock_gettime`, `gettimeofday`).
//!
//! Reads `Os::clock` (the same `Arc<dyn Clock>` as `KernelState::clock`, upholding `docs/arch.md`
//! §5.4 / I12) and writes directly to the caller's `Reservation` through
//! [`crate::guest_mem::write_store_bytes`] without acquiring `Os::lock_kernel` or `OsVmHandles`.
//! CPU-time clocks (`CLOCK_PROCESS_CPUTIME_ID`, `CLOCK_THREAD_CPUTIME_ID`, negative dynamic
//! clocks) and unknown clock IDs return `None` so callers fall through to the regular kernel seam.

#![forbid(unsafe_code)]

use std::time::Duration;

use wasmos_abi::linux::{
    CLOCK_BOOTTIME, CLOCK_BOOTTIME_ALARM, CLOCK_MONOTONIC, CLOCK_MONOTONIC_COARSE,
    CLOCK_MONOTONIC_RAW, CLOCK_REALTIME, CLOCK_REALTIME_ALARM, CLOCK_REALTIME_COARSE, CLOCK_TAI,
};
use wasmos_abi::syscalls::nr;
use wasmos_abi::wire::{Timespec, Timeval};
use wasmos_kernel::clock::Clock;
use wasmos_kernel::signal::SIGILL;

use crate::fault::HostTrap;
use crate::guest_mem::write_store_bytes;
use crate::state::StoreData;

/// Returns the current reading for wall and monotonic clock IDs directly from `clock`, or `None`
/// for CPU clocks and invalid IDs that require the kernel lock.
#[inline]
fn fast_clock_duration(clock: &dyn Clock, clk_id: i32) -> Option<Duration> {
    match clk_id {
        CLOCK_MONOTONIC
        | CLOCK_MONOTONIC_RAW
        | CLOCK_MONOTONIC_COARSE
        | CLOCK_BOOTTIME
        | CLOCK_BOOTTIME_ALARM => Some(clock.monotonic_elapsed()),
        CLOCK_REALTIME | CLOCK_REALTIME_COARSE | CLOCK_REALTIME_ALARM | CLOCK_TAI => {
            Some(clock.realtime())
        }
        _ => None,
    }
}

/// Lock-free fast path for `clock_gettime(clk_id, tp_ptr)`.
///
/// Returns `Some(Ok(ret))` (`0` or `-EFAULT`) for wall/monotonic clocks, `Some(Err(_))` when the
/// caller has no valid PID, or `None` when `clk_id` must go through the full syscall seam.
#[inline]
pub(crate) fn try_fast_clock_gettime(
    data: &StoreData,
    clk_id: i32,
    tp_ptr: u64,
) -> Option<crate::fault::ExecResult<i64>> {
    if data.pid() <= 0 {
        return Some(Err(HostTrap::FaultSignal(SIGILL).into()));
    }
    let dur = fast_clock_duration(&*data.os().clock, clk_id)?;
    let buf = Timespec::from_duration(dur).encode();
    let ret = match write_store_bytes(data, tp_ptr, &buf) {
        Ok(()) => 0,
        Err(e) => e.to_syscall_ret(),
    };
    Some(Ok(ret))
}

/// Lock-free fast path for `gettimeofday(tv_ptr, _tz_ptr)`.
#[inline]
pub(crate) fn fast_gettimeofday(data: &StoreData, tv_ptr: u64) -> crate::fault::ExecResult<i64> {
    if data.pid() <= 0 {
        return Err(HostTrap::FaultSignal(SIGILL).into());
    }
    if tv_ptr == 0 {
        return Ok(0);
    }
    let buf = Timeval::from_duration(data.os().clock.realtime()).encode();
    Ok(match write_store_bytes(data, tv_ptr, &buf) {
        Ok(()) => 0,
        Err(e) => e.to_syscall_ret(),
    })
}

/// Attempts the lock-free clock fast path for an untyped syscall `(dyn_nr, call_args)`.
#[inline]
pub(crate) fn try_fast_untyped_clock(
    data: &StoreData,
    dyn_nr: u32,
    call_args: &[u64],
) -> Option<crate::fault::ExecResult<i64>> {
    if dyn_nr == nr::CLOCK_GETTIME {
        let low = call_args.first().copied().unwrap_or(0) as u32;
        let clk_id = i32::from_ne_bytes(low.to_ne_bytes());
        let tp_ptr = call_args.get(1).copied().unwrap_or(0);
        try_fast_clock_gettime(data, clk_id, tp_ptr)
    } else if dyn_nr == nr::GETTIMEOFDAY {
        let tv_ptr = call_args.first().copied().unwrap_or(0);
        Some(fast_gettimeofday(data, tv_ptr))
    } else {
        None
    }
}
