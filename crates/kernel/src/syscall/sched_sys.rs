//! Engine-free CPU scheduler and affinity syscalls (`sched_yield`, `sched_getparam`,
//! `sched_setaffinity`, `sched_getaffinity`, `sched_rr_get_interval`).

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::wire::Timespec;

use super::super::seam::{SyscallControl, SyscallCtx, SyscallOutcome};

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
