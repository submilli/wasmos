//! Per-process and per-thread pending signal queues with FIFO real-time signals,
//! standard-signal coalescing, and `MemoryBudget` / `RLIMIT_SIGPENDING` accounting
//! (`docs/arch.md` §6.3, §10.4; `docs/arch-plan.md` M5-03).

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::signal::{SI_TIMER, SI_TKILL, SI_USER, SIGKILL, SIGRTMIN, SigInfo};

use super::{NSIG, sig_bit};
use crate::budget::{BudgetGuard, MemoryBudget};

/// Per-entry `MemoryBudget` charge for each queued `SigInfo` (`docs/arch.md` §6.3).
pub const QUEUED_SIGNAL_BYTES: u64 = 256;

/// Default `(cur, max)` for `RLIMIT_SIGPENDING` (`resource = 11`).
pub const DEFAULT_RLIMIT_SIGPENDING: (u64, u64) = (1024, 1024);

/// Synthesizes a default `SI_USER` `SigInfo` for `sig`.
#[must_use]
pub fn default_siginfo(sig: u8) -> SigInfo {
    SigInfo {
        si_signo: i32::from(sig),
        si_code: SI_USER,
        ..SigInfo::default()
    }
}

/// Synthesizes a `kill` (`SI_USER`) or `tkill`/`tgkill` (`SI_TKILL`) `SigInfo`.
#[must_use]
pub fn user_siginfo(sig: u8, sender_pid: i32, by_tkill: bool) -> SigInfo {
    SigInfo {
        si_signo: i32::from(sig),
        si_code: if by_tkill { SI_TKILL } else { SI_USER },
        si_pid: sender_pid,
        ..SigInfo::default()
    }
}

/// One queued `siginfo_t` entry holding its RAII `MemoryBudget` reservation.
#[derive(Debug)]
pub struct QueuedSignal {
    pub sig: u8,
    pub info: SigInfo,
    _budget: Option<BudgetGuard>,
}

/// Pending signal set and ordered `siginfo_t` queue for one process or thread.
///
/// - Standard signals (`1..32`) coalesce when already pending, preserving the first queued
///   `SigInfo` (except synchronous faults via [`Self::push_fault`]), and never fail to set the
///   pending bit even when `RLIMIT_SIGPENDING` or `MemoryBudget` is full.
/// - Real-time signals (`32..=64`) queue in FIFO order per signal number and deliver lowest
///   signal number first (`SIGKILL` always takes top priority).
#[derive(Debug, Default)]
pub struct SigPending {
    mask: u64,
    queue: VecDeque<QueuedSignal>,
}

impl SigPending {
    #[must_use]
    pub const fn mask(&self) -> u64 {
        self.mask
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.mask == 0
    }

    #[must_use]
    pub const fn has(&self, sig: u8) -> bool {
        (self.mask & sig_bit(sig)) != 0
    }

    #[must_use]
    pub fn queued_len(&self) -> u64 {
        u64::try_from(self.queue.len()).unwrap_or(u64::MAX)
    }

    /// Clears all pending bits and drops all queued entries (returning reserved budget).
    pub fn clear(&mut self) {
        self.mask = 0;
        self.queue.clear();
    }

    /// Flushes every signal bit and queued entry matching `drop_mask`.
    pub fn flush_mask(&mut self, drop_mask: u64) {
        if drop_mask == 0 {
            return;
        }
        self.mask &= !drop_mask;
        self.queue.retain(|q| (drop_mask & sig_bit(q.sig)) == 0);
    }

    /// Sets `sig`'s pending bit with default `SI_USER` metadata (test / kernel helper).
    pub fn insert_bit(&mut self, sig: u8) {
        if (1..=NSIG).contains(&sig) {
            self.mask |= sig_bit(sig);
        }
    }

    /// Enqueues a signal sent via `kill` / `tkill` / `tgkill` / kernel notifications.
    ///
    /// Never fails: standard signals coalesce when already pending and fall back to the
    /// legacy pending bitmask if `rlim_cur` or `MemoryBudget` is reached; real-time signals
    /// queue in FIFO order up to `rlim_cur` and `MemoryBudget` (or set a single unqueued bit
    /// if none is currently pending, matching Linux `RLIMIT_SIGPENDING` semantics for `kill(2)`).
    pub fn push_standard_or_rt(
        &mut self,
        sig: u8,
        mut info: SigInfo,
        budget: &Arc<MemoryBudget>,
        cur_queued: u64,
        rlim_cur: u64,
    ) {
        if !(1..=NSIG).contains(&sig) {
            return;
        }
        info.si_signo = i32::from(sig);
        let bit = sig_bit(sig);
        if sig < SIGRTMIN {
            if (self.mask & bit) != 0 {
                return;
            }
            self.mask |= bit;
            if cur_queued < rlim_cur {
                if let Ok(guard) = budget.try_reserve(QUEUED_SIGNAL_BYTES) {
                    self.queue.push_back(QueuedSignal {
                        sig,
                        info,
                        _budget: Some(guard),
                    });
                }
            }
        } else if cur_queued < rlim_cur {
            if let Ok(guard) = budget.try_reserve(QUEUED_SIGNAL_BYTES) {
                self.mask |= bit;
                self.queue.push_back(QueuedSignal {
                    sig,
                    info,
                    _budget: Some(guard),
                });
            } else if (self.mask & bit) == 0 {
                self.mask |= bit;
            }
        } else if (self.mask & bit) == 0 {
            self.mask |= bit;
        }
    }

    /// Enqueues a signal via `rt_sigqueueinfo` / `rt_tgsigqueueinfo`.
    ///
    /// - Standard signals (`< SIGRTMIN`) coalesce (`Ok(())`) if already pending on this target
    ///   (Linux `legacy_queue`), otherwise enforce `rlim_cur` and `MemoryBudget` (`EAGAIN`).
    /// - Real-time signals (`>= SIGRTMIN`) always enforce `rlim_cur` and `MemoryBudget` (`EAGAIN`)
    ///   and append in FIFO order.
    pub fn push_queued(
        &mut self,
        sig: u8,
        mut info: SigInfo,
        budget: &Arc<MemoryBudget>,
        cur_queued: u64,
        rlim_cur: u64,
    ) -> Result<(), Errno> {
        if !(1..=NSIG).contains(&sig) {
            return Err(Errno::Einval);
        }
        info.si_signo = i32::from(sig);
        let bit = sig_bit(sig);
        if sig < SIGRTMIN && (self.mask & bit) != 0 {
            return Ok(());
        }
        if cur_queued >= rlim_cur {
            return Err(Errno::Eagain);
        }
        let guard = budget
            .try_reserve(QUEUED_SIGNAL_BYTES)
            .map_err(|_| Errno::Eagain)?;
        self.mask |= bit;
        self.queue.push_back(QueuedSignal {
            sig,
            info,
            _budget: Some(guard),
        });
        Ok(())
    }

    /// Records a synchronous fault (`SYS_sigfault`), replacing any stale pending entry for `sig`
    /// on this thread so `si_code` and `si_addr` reflect the faulting instruction.
    pub fn push_fault(&mut self, sig: u8, code: i32, addr: u64, budget: &Arc<MemoryBudget>) {
        if !(1..=NSIG).contains(&sig) {
            return;
        }
        self.queue.retain(|q| q.sig != sig);
        self.mask |= sig_bit(sig);
        let info = SigInfo {
            si_signo: i32::from(sig),
            si_code: code,
            si_addr: addr,
            ..SigInfo::default()
        };
        self.queue.push_back(QueuedSignal {
            sig,
            info,
            _budget: budget.try_reserve(QUEUED_SIGNAL_BYTES).ok(),
        });
    }

    /// Returns the highest-priority pending signal not in `held_mask` without removing it
    /// (`SIGKILL` first, then lowest-numbered signal `1..=64`).
    #[must_use]
    pub fn peek_lowest_unmasked(&self, held_mask: u64) -> Option<u8> {
        let deliverable = self.mask & !held_mask;
        if deliverable == 0 {
            return None;
        }
        if (deliverable & sig_bit(SIGKILL)) != 0 {
            return Some(SIGKILL);
        }
        u8::try_from(deliverable.trailing_zeros().saturating_add(1)).ok()
    }

    /// Pops the oldest queued instance of `sig` (FIFO), clearing `sig`'s mask bit only when no
    /// further instances of `sig` remain in `self.queue`.
    pub fn take_sig(&mut self, sig: u8) -> Option<SigInfo> {
        let bit = sig_bit(sig);
        if (self.mask & bit) == 0 {
            return None;
        }
        let idx = self.queue.iter().position(|q| q.sig == sig);
        let popped = idx.and_then(|i| self.queue.remove(i));
        let still_queued = self.queue.iter().any(|q| q.sig == sig);
        if !still_queued {
            self.mask &= !bit;
        }
        Some(popped.map_or_else(|| default_siginfo(sig), |q| q.info))
    }

    /// If a `SI_TIMER` signal for `timer_id` is already queued in `self.queue`, increments its
    /// overrun counter by `add_ticks` (capped at `i32::MAX`) and returns `Some(new_overrun)`.
    pub fn coalesce_pending_timer(
        &mut self,
        sig: u8,
        timer_id: i32,
        add_ticks: u64,
    ) -> Option<i32> {
        let entry = self.queue.iter_mut().find(|q| {
            q.sig == sig && q.info.si_code == SI_TIMER && q.info.si_timerid() == timer_id
        })?;
        let cur = u64::try_from(entry.info.si_overrun().max(0)).unwrap_or(0);
        let max_overrun = u64::try_from(i32::MAX).unwrap_or(0);
        let next = cur.saturating_add(add_ticks).min(max_overrun);
        let next_i32 = i32::try_from(next).unwrap_or(i32::MAX);
        entry.info.set_si_overrun(next_i32);
        Some(next_i32)
    }

    /// Dequeues the highest-priority pending signal not in `held_mask`.
    pub fn dequeue_unmasked(&mut self, held_mask: u64) -> Option<(u8, SigInfo)> {
        let sig = self.peek_lowest_unmasked(held_mask)?;
        let info = self.take_sig(sig)?;
        Some((sig, info))
    }
}

/// Dequeues the highest-priority signal not in `held_mask` across `(thread_q, proc_q)`:
/// `SIGKILL` takes top priority over all signals; otherwise the lower signal number wins
/// (breaking ties in favor of thread-directed `thread_q`).
pub fn dequeue_from_pair(
    thread_q: &mut SigPending,
    proc_q: &mut SigPending,
    held_mask: u64,
) -> Option<(u8, SigInfo)> {
    if (held_mask & sig_bit(SIGKILL)) == 0
        && (thread_q.has(SIGKILL) || proc_q.has(SIGKILL))
    {
        thread_q.flush_mask(sig_bit(SIGKILL));
        proc_q.flush_mask(sig_bit(SIGKILL));
        return Some((SIGKILL, default_siginfo(SIGKILL)));
    }
    match (
        thread_q.peek_lowest_unmasked(held_mask),
        proc_q.peek_lowest_unmasked(held_mask),
    ) {
        (Some(ts), Some(ps)) => {
            if ts <= ps {
                thread_q.take_sig(ts).map(|i| (ts, i))
            } else {
                proc_q.take_sig(ps).map(|i| (ps, i))
            }
        }
        (Some(ts), None) => thread_q.take_sig(ts).map(|i| (ts, i)),
        (None, Some(ps)) => proc_q.take_sig(ps).map(|i| (ps, i)),
        (None, None) => None,
    }
}
