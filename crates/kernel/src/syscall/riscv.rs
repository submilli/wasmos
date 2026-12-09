//! The two RISC-V syscalls a program that writes RV64 code uses: `riscv_hwprobe` (258) and
//! `riscv_flush_icache` (259) (`docs/abi.md` §12.5, `docs/arch.md` §8.9), and the open flags of
//! calls from RISC-V code, which riscv64 numbers differently (§12.4, §16.3).
//!
//! Every vCPU runs the same interpreter and translator, so every CPU reports the same values:
//! IMA, F, D, C, V, Zba, Zbb and Zbs, with fast misaligned scalar accesses.

#![forbid(unsafe_code)]

use wasmos_abi::linux::{
    RISCV_HWPROBE_BASE_BEHAVIOR_IMA, RISCV_HWPROBE_EXT_ZBA, RISCV_HWPROBE_EXT_ZBB,
    RISCV_HWPROBE_EXT_ZBS, RISCV_HWPROBE_IMA_C, RISCV_HWPROBE_IMA_FD, RISCV_HWPROBE_IMA_V,
    RISCV_HWPROBE_KEY_BASE_BEHAVIOR, RISCV_HWPROBE_KEY_CPUPERF_0,
    RISCV_HWPROBE_KEY_HIGHEST_VIRT_ADDRESS, RISCV_HWPROBE_KEY_IMA_EXT_0,
    RISCV_HWPROBE_KEY_MARCHID, RISCV_HWPROBE_KEY_MIMPID, RISCV_HWPROBE_KEY_MISALIGNED_SCALAR_PERF,
    RISCV_HWPROBE_KEY_MVENDORID, RISCV_HWPROBE_KEY_TIME_CSR_FREQ,
    RISCV_HWPROBE_KEY_ZICBOZ_BLOCK_SIZE, RISCV_HWPROBE_MISALIGNED_FAST,
    RISCV_HWPROBE_PAIR_BYTES,
};
use wasmos_abi::{Errno, SYS_RISCV_FLUSH_ICACHE_LOCAL, riscv64};

use super::seam::{SyscallCtx, SyscallOutcome};

/// The `time` CSR counts nanoseconds of `CLOCK_MONOTONIC` (`docs/abi.md` §12.5).
const TIME_CSR_FREQ_HZ: u64 = 1_000_000_000;

/// Pairs read, answered and written back per copy.
const PAIRS_PER_CHUNK: u64 = 256;

/// The value of one `riscv_hwprobe` key, or `None` for a key this kernel does not know, which
/// Linux reports by setting the key to -1.
fn probe(key: i64, highest_virt: Option<u64>) -> Option<u64> {
    match key {
        RISCV_HWPROBE_KEY_MVENDORID | RISCV_HWPROBE_KEY_MARCHID | RISCV_HWPROBE_KEY_MIMPID => Some(0),
        RISCV_HWPROBE_KEY_BASE_BEHAVIOR => Some(RISCV_HWPROBE_BASE_BEHAVIOR_IMA),
        RISCV_HWPROBE_KEY_IMA_EXT_0 => Some(
            RISCV_HWPROBE_IMA_FD
                | RISCV_HWPROBE_IMA_C
                | RISCV_HWPROBE_IMA_V
                | RISCV_HWPROBE_EXT_ZBA
                | RISCV_HWPROBE_EXT_ZBB
                | RISCV_HWPROBE_EXT_ZBS,
        ),
        RISCV_HWPROBE_KEY_CPUPERF_0 | RISCV_HWPROBE_KEY_MISALIGNED_SCALAR_PERF => {
            Some(RISCV_HWPROBE_MISALIGNED_FAST)
        }
        // No Zicboz, so no block size.
        RISCV_HWPROBE_KEY_ZICBOZ_BLOCK_SIZE => Some(0),
        RISCV_HWPROBE_KEY_HIGHEST_VIRT_ADDRESS => highest_virt,
        RISCV_HWPROBE_KEY_TIME_CSR_FREQ => Some(TIME_CSR_FREQ_HZ),
        _ => None,
    }
}

/// Whether the CPU set at `cpus_ptr` names at least one online CPU. Linux reads at most its own
/// mask size and ignores bits past the online CPUs; a null set with size 0 means every CPU.
fn names_an_online_cpu(ctx: &SyscallCtx<'_>, cpusetsize: u64, cpus_ptr: u64) -> Result<bool, Errno> {
    if cpusetsize == 0 && cpus_ptr == 0 {
        return Ok(true);
    }
    let nr_cpus = ctx.kernel.vcpu_count.max(1);
    let mask_bytes = u64::try_from(nr_cpus.div_ceil(64).saturating_mul(8)).map_err(|_| Errno::Einval)?;
    let mask = ctx.mem.read_bytes(cpus_ptr, cpusetsize.min(mask_bytes))?;
    let online = mask.iter().enumerate().any(|(byte_idx, &byte)| {
        (0..8_usize).any(|bit| {
            let cpu = byte_idx.saturating_mul(8).saturating_add(bit);
            cpu < nr_cpus && (byte >> bit) & 1 == 1
        })
    });
    Ok(online)
}

/// `SYS_riscv_hwprobe(pairs, pair_count, cpusetsize, cpus, flags)`: fills in the value of each
/// `{ key, value }` pair, setting the key of an unknown one to -1 and its value to 0.
///
/// `flags` must be 0: `RISCV_HWPROBE_WHICH_CPUS` is refused with `EINVAL`, as by Linux before
/// 6.9, and callers fall back to asking about the CPUs they name, all of which are the same.
pub fn sys_riscv_hwprobe(
    ctx: &mut SyscallCtx<'_>,
    pairs_ptr: u64,
    pair_count: u64,
    cpusetsize: u64,
    cpus_ptr: u64,
    flags: i32,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if flags != 0 {
            return Err(Errno::Einval);
        }
        if !names_an_online_cpu(ctx, cpusetsize, cpus_ptr)? {
            return Err(Errno::Einval);
        }
        let highest_virt = ctx
            .kernel
            .active_proc()
            .ok()
            .map(|p| p.mm.task_size().saturating_sub(1));
        let mut done = 0_u64;
        while done < pair_count {
            let n = (pair_count.saturating_sub(done)).min(PAIRS_PER_CHUNK);
            let offset = done.checked_mul(RISCV_HWPROBE_PAIR_BYTES).ok_or(Errno::Efault)?;
            let addr = pairs_ptr.checked_add(offset).ok_or(Errno::Efault)?;
            let len = n.saturating_mul(RISCV_HWPROBE_PAIR_BYTES);
            let mut pairs = ctx.mem.read_bytes(addr, len)?;
            for pair in pairs.as_chunks_mut::<16>().0 {
                let (key_bytes, value_bytes) = pair.split_at_mut(8);
                let key = i64::from_le_bytes(key_bytes.try_into().map_err(|_| Errno::Efault)?);
                let (key, value) = probe(key, highest_virt).map_or((-1, 0), |v| (key, v));
                key_bytes.copy_from_slice(&key.to_le_bytes());
                value_bytes.copy_from_slice(&value.to_le_bytes());
            }
            ctx.mem.write_bytes(addr, &pairs)?;
            done = done.saturating_add(n);
        }
        Ok(0)
    })();
    res.into()
}

/// `SYS_riscv_flush_icache(start, end, flags)`: tells the process's memory that the code in
/// `[start, end)` changed. `end <= start` is every address, which is also what Linux flushes
/// whatever the range (`docs/abi.md` §12.5, `docs/arch.md` §8.13).
pub fn sys_riscv_flush_icache(
    ctx: &mut SyscallCtx<'_>,
    start: u64,
    end: u64,
    flags: u64,
) -> SyscallOutcome {
    if flags == 0 || flags == SYS_RISCV_FLUSH_ICACHE_LOCAL {
        ctx.mem.flush_icache(start, end);
        SyscallOutcome::ok(0)
    } else {
        SyscallOutcome::err(Errno::Einval)
    }
}

/// Whether the open flags of the call are riscv64's: it is an `ecall` of RV64 code in a
/// WebAssembly process (`docs/abi.md` §12.4), or any call of a translated RISC-V executable
/// (§16.3), whose module passes the program's flags on unchanged.
fn riscv64_flags(ctx: &SyscallCtx<'_>) -> bool {
    ctx.rv64_ecall || ctx.kernel.active_proc().is_ok_and(|p| p.fork_info.is_riscv_aot)
}

/// The open flags `openat`, `openat2` and `fcntl(F_SETFL)` were passed, in this ABI's numbers.
pub(crate) fn open_flags_in(ctx: &SyscallCtx<'_>, flags: i32) -> i32 {
    if riscv64_flags(ctx) { riscv64::open_flags_to_abi(flags) } else { flags }
}

/// The open flags `fcntl(F_GETFL)` returns, in the caller's numbers.
pub(crate) fn open_flags_out(ctx: &SyscallCtx<'_>, flags: i32) -> i32 {
    if riscv64_flags(ctx) { riscv64::open_flags_from_abi(flags) } else { flags }
}

#[cfg(test)]
#[path = "riscv_tests.rs"]
mod tests;
