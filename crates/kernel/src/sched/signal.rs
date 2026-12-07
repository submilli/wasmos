//! Signal-driven thread/process routing, queueing, target wakeup selection, and embedder signal
//! delivery (`docs/arch.md` §4.3, §10; `docs/arch-plan.md` M5-03).

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{EPOLLRDNORM, POLLIN};
use wasmos_abi::signal::SigInfo;

use super::{ProcRunState, ThreadState};
use crate::signal::{
    DefaultSignalAction, SIG_DFL, SIG_IGN, SIGCONT, SIGINT, SIGKILL, SIGQUIT, SIGSTOP, SIGTSTP,
    SIGTTIN, SIGTTOU, SIGWINCH, default_action, default_siginfo, sig_bit, user_siginfo,
};
use crate::state::{KernelState, ProcessEntry};
use crate::syscall::seam::SyscallBlockState;

pub(crate) const STOP_SIG_MASK: u64 =
    sig_bit(SIGSTOP) | sig_bit(SIGTSTP) | sig_bit(SIGTTIN) | sig_bit(SIGTTOU);

pub(super) fn thread_waits_for_sig(block_state: SyscallBlockState, bit: u64) -> bool {
    matches!(
        block_state,
        SyscallBlockState::SigTimedWait { wait_mask, .. } if (wait_mask & bit) != 0
    )
}

fn is_disposition_ignored(proc_entry: &ProcessEntry, sig: u8) -> bool {
    if sig == SIGKILL || sig == SIGSTOP {
        return false;
    }
    let act = proc_entry.sig_actions.get(sig).unwrap_or_default();
    act.handler == SIG_IGN
        || (act.handler == SIG_DFL
            && matches!(
                default_action(sig),
                DefaultSignalAction::Ignore | DefaultSignalAction::Continue
            ))
}

impl KernelState {
    fn notify_signalfds(&mut self, sig: u8) -> usize {
        let mut woken = 0_usize;
        for wq in self.sig2.matching_signalfd_wqs(sig) {
            woken = woken.saturating_add(self.notify_wq(&wq, POLLIN | EPOLLRDNORM));
        }
        woken
    }

    fn is_ignored_for_tid(&self, pid: i32, tid: i32, sig: u8) -> bool {
        let Some(p) = self.processes.get(&pid) else {
            return true;
        };
        if !is_disposition_ignored(p, sig) || self.sig2.has_matching_signalfd(sig) {
            return false;
        }
        let bit = sig_bit(sig);
        self.threads.get(&tid).is_none_or(|t| {
            (t.sig_blocked & bit) == 0 && !thread_waits_for_sig(t.block_state, bit)
        })
    }

    fn is_ignored_for_pid(&self, pid: i32, sig: u8) -> bool {
        let Some(p) = self.processes.get(&pid) else {
            return true;
        };
        if !is_disposition_ignored(p, sig) || self.sig2.has_matching_signalfd(sig) {
            return false;
        }
        let bit = sig_bit(sig);
        let mut any_live = false;
        let mut all_blocked = true;
        for &tid in &p.threads {
            if let Some(t) = self.threads.get(&tid) {
                if t.state == ThreadState::Dead {
                    continue;
                }
                any_live = true;
                if thread_waits_for_sig(t.block_state, bit) {
                    return false;
                }
                if (t.sig_blocked & bit) == 0 {
                    all_blocked = false;
                }
            }
        }
        !(any_live && all_blocked)
    }

    fn is_proc_running_or_inflight(&self, pid: i32) -> bool {
        let Some(p) = self.processes.get(&pid) else {
            return false;
        };
        if matches!(p.run_state, ProcRunState::Running { .. }) {
            return true;
        }
        p.threads.iter().any(|&tid| {
            self.has_inflight_fs_op(tid)
                || self
                    .threads
                    .get(&tid)
                    .is_some_and(|t| t.state == ThreadState::Running)
        })
    }

    pub(super) fn pick_wake_tid_for_pid(&self, pid: i32, sig: u8) -> Option<i32> {
        let p = self.processes.get(&pid)?;
        let bit = sig_bit(sig);
        let unblocked = |tid: i32| -> Option<(i32, ThreadState, SyscallBlockState)> {
            let t = self.threads.get(&tid)?;
            if t.state == ThreadState::Dead {
                return None;
            }
            if thread_waits_for_sig(t.block_state, bit)
                || (t.sig_blocked & bit) == 0
                || sig == SIGSTOP
            {
                Some((tid, t.state, t.block_state))
            } else {
                None
            }
        };
        let cands: Vec<(i32, ThreadState, SyscallBlockState)> =
            p.threads.iter().copied().filter_map(unblocked).collect();
        cands
            .iter()
            .find(|&&(_, _, bs)| thread_waits_for_sig(bs, bit))
            .or_else(|| cands.iter().find(|&&(_, st, _)| st == ThreadState::Blocked))
            .or_else(|| cands.first())
            .map(|&(tid, _, _)| tid)
    }

    pub(super) fn deliver_to_pid(
        &mut self,
        pid: i32,
        sig: u8,
        info: SigInfo,
        is_sigqueue: bool,
    ) -> Result<bool, Errno> {
        if sig == 0 || sig > 64 {
            return Err(Errno::Einval);
        }
        if self.is_builtin_init(pid) {
            return self.deliver_to_builtin_init(sig);
        }
        if self
            .processes
            .get(&pid)
            .is_none_or(|p| p.group_exit_status.is_some() && sig != SIGKILL)
        {
            return Ok(false);
        }
        if sig == SIGKILL {
            self.apply_sigkill_to_proc(pid);
            return Ok(true);
        }
        let mut woke = false;
        if sig == SIGCONT {
            let was_stopped = self.processes.get(&pid).is_some_and(|p| p.stopped);
            self.resume_stopped_process(pid);
            woke |= was_stopped;
        }
        let bit = sig_bit(sig);
        let is_stop_sig = (STOP_SIG_MASK & bit) != 0;
        if is_stop_sig && (sig == SIGSTOP || !self.is_ignored_for_pid(pid, sig)) {
            self.flush_proc_signal_mask(pid, sig_bit(SIGCONT));
        }
        if self.is_ignored_for_pid(pid, sig) {
            return Ok(woke);
        }
        let act = self.signal_action(pid, sig);
        let effective_stop = sig == SIGSTOP
            || (act.handler == SIG_DFL
                && default_action(sig) == DefaultSignalAction::Stop
                && self.pick_wake_tid_for_pid(pid, sig).is_some_and(|tid| {
                    self.threads
                        .get(&tid)
                        .is_none_or(|t| !thread_waits_for_sig(t.block_state, bit))
                }));
        if effective_stop && !self.is_proc_running_or_inflight(pid) {
            if self.processes.get(&pid).is_some_and(|p| !p.stopped) {
                self.stop_process(pid, sig);
            }
            return Ok(woke);
        }

        let cur_q = self.queued_signal_count(pid);
        let budget = self.budget.clone();
        if let Some(p) = self.processes.get_mut(&pid) {
            let rlim = p.rlimits.sigpending().0;
            if is_sigqueue {
                p.sig_pending.push_queued(sig, info, &budget, cur_q, rlim)?;
            } else {
                p.sig_pending
                    .push_standard_or_rt(sig, info, &budget, cur_q, rlim);
            }
        }
        woke |= self.notify_signalfds(sig) > 0;
        if effective_stop {
            let running_tids: Vec<i32> = self
                .processes
                .get(&pid)
                .map(|p| p.threads.clone())
                .unwrap_or_default()
                .into_iter()
                .filter(|tid| {
                    self.threads
                        .get(tid)
                        .is_some_and(|t| t.state == ThreadState::Running)
                })
                .collect();
            for rtid in running_tids {
                woke |= self.wake_thread(rtid);
            }
        } else if let Some(wake_tid) = self.pick_wake_tid_for_pid(pid, sig) {
            woke |= self.wake_thread(wake_tid);
        }
        Ok(woke)
    }

    fn deliver_to_tid(
        &mut self,
        tid: i32,
        sig: u8,
        info: SigInfo,
        is_sigqueue: bool,
    ) -> Result<bool, Errno> {
        if sig == 0 || sig > 64 {
            return Err(Errno::Einval);
        }
        let Some(pid) = self.threads.get(&tid).map(|t| t.pid) else {
            return Ok(false);
        };
        if self
            .processes
            .get(&pid)
            .is_none_or(|p| p.group_exit_status.is_some() && sig != SIGKILL)
        {
            return Ok(false);
        }
        if sig == SIGKILL {
            self.apply_sigkill_to_proc(pid);
            return Ok(true);
        }
        let mut woke = false;
        if sig == SIGCONT {
            let was_stopped = self.processes.get(&pid).is_some_and(|p| p.stopped);
            self.resume_stopped_process(pid);
            woke |= was_stopped;
        }
        let bit = sig_bit(sig);
        let is_stop_sig = (STOP_SIG_MASK & bit) != 0;
        if is_stop_sig && (sig == SIGSTOP || !self.is_ignored_for_tid(pid, tid, sig)) {
            self.flush_proc_signal_mask(pid, sig_bit(SIGCONT));
        }
        if self.is_ignored_for_tid(pid, tid, sig) {
            return Ok(woke);
        }
        let act = self.signal_action(pid, sig);
        let unblocked_on_tid = self.threads.get(&tid).is_some_and(|t| {
            !thread_waits_for_sig(t.block_state, bit)
                && ((t.sig_blocked & bit) == 0 || sig == SIGSTOP)
        });
        let effective_stop = sig == SIGSTOP
            || (act.handler == SIG_DFL
                && default_action(sig) == DefaultSignalAction::Stop
                && unblocked_on_tid);
        if effective_stop && !self.is_proc_running_or_inflight(pid) {
            if self.processes.get(&pid).is_some_and(|p| !p.stopped) {
                self.stop_process(pid, sig);
            }
            return Ok(woke);
        }

        let cur_q = self.queued_signal_count(pid);
        let rlim = self.processes.get(&pid).map_or(0, |p| p.rlimits.sigpending().0);
        let budget = self.budget.clone();
        let mut should_wake = false;
        if let Some(t) = self.threads.get_mut(&tid) {
            if is_sigqueue {
                t.sig_pending.push_queued(sig, info, &budget, cur_q, rlim)?;
            } else {
                t.sig_pending
                    .push_standard_or_rt(sig, info, &budget, cur_q, rlim);
            }
            should_wake = (t.sig_blocked & bit) == 0
                || sig == SIGSTOP
                || thread_waits_for_sig(t.block_state, bit);
        }
        woke |= self.notify_signalfds(sig) > 0;
        if effective_stop {
            if self.threads.get(&tid).map(|t| t.state) == Some(ThreadState::Running) {
                woke |= self.wake_thread(tid);
            }
        } else if should_wake {
            woke |= self.wake_thread(tid);
        }
        Ok(woke)
    }

    pub fn send_signal_to_pid(&mut self, pid: i32, sig: u8) {
        let _ = self.deliver_to_pid(pid, sig, default_siginfo(sig), false);
    }

    pub fn send_signal_to_pid_info(&mut self, pid: i32, sig: u8, info: SigInfo) {
        let _ = self.deliver_to_pid(pid, sig, info, false);
    }

    pub fn send_signal_to_pid_info_woke(&mut self, pid: i32, sig: u8, info: SigInfo) -> bool {
        self.deliver_to_pid(pid, sig, info, false).unwrap_or(false)
    }

    pub fn queue_signal_to_pid(&mut self, pid: i32, sig: u8, info: SigInfo) -> Result<(), Errno> {
        let _ = self.deliver_to_pid(pid, sig, info, true)?;
        Ok(())
    }

    pub fn send_signal_to_tid(&mut self, tid: i32, sig: u8) {
        let _ = self.deliver_to_tid(tid, sig, default_siginfo(sig), false);
    }

    pub fn send_signal_to_tid_info(&mut self, tid: i32, sig: u8, info: SigInfo) {
        let _ = self.deliver_to_tid(tid, sig, info, false);
    }

    pub fn send_signal_to_tid_info_woke(&mut self, tid: i32, sig: u8, info: SigInfo) -> bool {
        self.deliver_to_tid(tid, sig, info, false).unwrap_or(false)
    }

    pub fn queue_signal_to_tid(&mut self, tid: i32, sig: u8, info: SigInfo) -> Result<(), Errno> {
        let _ = self.deliver_to_tid(tid, sig, info, true)?;
        Ok(())
    }

    pub fn send_signal_to_pgid(&mut self, pgid: i32, sig: u8) {
        self.send_signal_to_pgid_info(pgid, sig, default_siginfo(sig));
    }

    pub fn send_signal_to_pgid_info(&mut self, pgid: i32, sig: u8, info: SigInfo) {
        let pids: Vec<i32> = self
            .processes
            .values()
            .filter(|p| p.pgid == pgid)
            .map(|p| p.pid)
            .collect();
        for pid in pids {
            self.send_signal_to_pid_info(pid, sig, info);
        }
    }

    /// Routes an embedder-originated signal (`docs/arch.md` §4.6, §12.4; M2-04): terminal
    /// signals to the controlling TTY's foreground process group, all others to the main process.
    pub fn apply_embedder_signal(&mut self, sig: u8) -> bool {
        if sig == 0 || sig > 64 {
            return false;
        }
        let is_terminal_sig = matches!(sig, SIGINT | SIGQUIT | SIGTSTP | SIGWINCH);
        if is_terminal_sig && self.tty.enabled && self.tty.fg_pgid > 0 {
            let pgid = self.tty.fg_pgid;
            let targets: Vec<i32> = self
                .processes
                .values()
                .filter(|p| p.pgid == pgid)
                .map(|p| p.pid)
                .collect();
            if targets.is_empty() {
                return false;
            }
            let info = user_siginfo(sig, 0, false);
            for pid in targets {
                self.send_signal_to_pid_info(pid, sig, info);
            }
            return true;
        }
        self.apply_embedder_signal_to_pid(self.main_pid, sig)
    }

    /// Delivers an embedder-originated signal directly to `pid` (sender PID 0). One for the
    /// built-in init comes from outside its namespace, so it goes to the main process whatever
    /// it is, `SIGKILL` included, as killing init ends the run.
    pub fn apply_embedder_signal_to_pid(&mut self, pid: i32, sig: u8) -> bool {
        let pid = if self.is_builtin_init(pid) { self.main_pid } else { pid };
        if sig == 0 || sig > 64 || !self.processes.contains_key(&pid) {
            return false;
        }
        self.send_signal_to_pid_info(pid, sig, user_siginfo(sig, 0, false));
        true
    }

    /// Re-routes any process-directed pending signals in `pid` to surviving threads after a
    /// non-last thread exits, preventing signals routed to the exiting thread from stranding
    /// blocked siblings (`docs/arch-plan.md` M5-05).
    pub fn retarget_process_signals_on_thread_exit(&mut self, pid: i32) -> bool {
        let pending_mask = match self.processes.get(&pid) {
            Some(p) if !p.threads.is_empty() => p.sig_pending.mask(),
            _ => return false,
        };
        if pending_mask == 0 {
            return false;
        }
        if (pending_mask & sig_bit(SIGKILL)) != 0 {
            self.apply_sigkill_to_proc(pid);
            return true;
        }
        let mut woke = false;
        let mut rem = pending_mask;
        while rem != 0 {
            let Ok(sig) = u8::try_from(rem.trailing_zeros().saturating_add(1)) else {
                break;
            };
            rem &= !sig_bit(sig);
            if self.is_ignored_for_pid(pid, sig) {
                continue;
            }
            let act = self.signal_action(pid, sig);
            let bit = sig_bit(sig);
            let effective_stop = sig == SIGSTOP
                || (act.handler == SIG_DFL
                    && default_action(sig) == DefaultSignalAction::Stop
                    && self.pick_wake_tid_for_pid(pid, sig).is_some_and(|tid| {
                        self.threads
                            .get(&tid)
                            .is_none_or(|t| !thread_waits_for_sig(t.block_state, bit))
                    }));
            if effective_stop {
                if self.processes.get(&pid).is_some_and(|p| !p.stopped) {
                    if let Some(p) = self.processes.get_mut(&pid) {
                        p.sig_pending.flush_mask(bit);
                    }
                    self.stop_process(pid, sig);
                    woke = true;
                }
                continue;
            }
            if let Some(wake_tid) = self.pick_wake_tid_for_pid(pid, sig) {
                woke |= self.wake_thread(wake_tid);
            }
        }
        woke
    }
}
