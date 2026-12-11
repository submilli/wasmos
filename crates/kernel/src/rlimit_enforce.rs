//! The resource limits the kernel acts on while a process runs: `RLIMIT_CPU` and
//! `RLIMIT_FSIZE` (`docs/arch.md` §6.5). `RLIMIT_AS` and `RLIMIT_DATA` are in
//! `syscall/mm_limits.rs`; the limits on counts are where the things are made
//! (`KernelState::check_task_limits`, `ProcessEntry::nofile_limit`, `sched/signal.rs`).
//!
//! These are limits a process sets on itself and its children, as on Linux. None of them
//! protects the host: that is the OS's memory budget and `pids.max`.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{RLIMIT_CPU, RLIMIT_FSIZE};
use wasmos_abi::signal::{SIGKILL, SIGXCPU, SIGXFSZ};

use crate::rlimit::RLIM_INFINITY;
use crate::state::KernelState;

const NS_PER_SEC: u64 = 1_000_000_000;

impl KernelState {
    /// Acts on `RLIMIT_CPU` once `pid` has run: `SIGXCPU` when its CPU time reaches the soft
    /// limit and then once for every second more, `SIGKILL` at the hard limit. Called when a
    /// thread of the process leaves a vCPU, so it lags the limit by at most a time slice.
    ///
    /// As Linux does, the soft limit moves up a second with each `SIGXCPU`, and `getrlimit`
    /// shows that.
    pub fn enforce_cpu_rlimit(&mut self, pid: i32) {
        let Some(p) = self.processes.get_mut(&pid) else { return };
        let Ok((soft, hard)) = p.rlimits.get(RLIMIT_CPU) else { return };
        if soft == RLIM_INFINITY {
            return;
        }
        let secs = p.cpu.user_ns.saturating_add(p.cpu.sys_ns).checked_div(NS_PER_SEC).unwrap_or(0);
        if hard != RLIM_INFINITY && secs >= hard {
            self.send_signal_to_pid(pid, SIGKILL);
        } else if secs >= soft {
            if soft < hard {
                let _ = p.rlimits.set(RLIMIT_CPU, (soft.saturating_add(1), hard));
            }
            self.send_signal_to_pid(pid, SIGXCPU);
        }
    }

    /// The calling process's soft `RLIMIT_FSIZE`.
    fn fsize_limit(&self) -> u64 {
        self.processes.get(&self.current_pid).map_or(RLIM_INFINITY, |p| p.rlimits.soft(RLIMIT_FSIZE))
    }

    /// Notes that the running system call met `RLIMIT_FSIZE`, and returns its error.
    fn fsize_refused(&mut self) -> Errno {
        if let Some(t) = self.threads.get_mut(&self.current_tid) {
            t.fsize_refused = true;
        }
        Errno::Efbig
    }

    /// How many of `len` bytes the calling process may write at `pos` of a regular file under
    /// its `RLIMIT_FSIZE`: all of them, those up to the limit, or `EFBIG` when `pos` is at or
    /// past it. A write the limit cut short is a short write.
    pub fn fsize_room(&mut self, pos: u64, len: u64) -> Result<u64, Errno> {
        let limit = self.fsize_limit();
        if limit == RLIM_INFINITY || len == 0 {
            return Ok(len);
        }
        if pos >= limit {
            return Err(self.fsize_refused());
        }
        Ok(len.min(limit.saturating_sub(pos)))
    }

    /// Whether the calling process may make a regular file `len` bytes long (`truncate`,
    /// `fallocate`): `EFBIG` past its `RLIMIT_FSIZE`.
    pub fn fsize_check(&mut self, len: u64) -> Result<(), Errno> {
        if len > self.fsize_limit() {
            return Err(self.fsize_refused());
        }
        Ok(())
    }

    /// Ends a system call of `tid` that returned `ret`: if `RLIMIT_FSIZE` is why it failed
    /// with `EFBIG`, the thread gets `SIGXFSZ`, whose default action ends the process. A call
    /// that wrote something before it met the limit returns the count and no signal.
    pub fn settle_fsize(&mut self, tid: i32, ret: i64) {
        let refused = self.threads.get_mut(&tid).is_some_and(|t| std::mem::take(&mut t.fsize_refused));
        if refused && ret == Errno::Efbig.to_syscall_ret() {
            self.send_signal_to_tid(tid, SIGXFSZ);
        }
    }
}

#[cfg(test)]
#[path = "rlimit_enforce_tests.rs"]
mod tests;
