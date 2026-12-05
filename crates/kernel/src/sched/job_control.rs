//! Job-control stop/continue transitions, `SIGKILL` forced wakeups, `set_sigaction` pending
//! flushes, and `SIGCHLD` / `SA_NOCLDWAIT` / `SA_NOCLDSTOP` parent lifecycle (`docs/arch-plan.md`
//! M5-03).

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::POLLIN;
use wasmos_abi::signal::{
    CLD_CONTINUED, CLD_DUMPED, CLD_EXITED, CLD_KILLED, CLD_STOPPED, SA_NOCLDSTOP, SA_NOCLDWAIT,
    SigInfo,
};

use super::signal::{STOP_SIG_MASK, thread_waits_for_sig};
use super::{ProcRunState, ThreadState};
use crate::cputime::ChildExitUsage;
use crate::signal::{
    DefaultSignalAction, KSigAction, SIG_DFL, SIG_IGN, SIGCHLD, SIGCONT, SIGKILL, SIGSTOP, SIGTSTP,
    SIGTTIN, SIGTTOU, default_action, sig_bit,
};
use crate::state::{KernelState, ZombieChild};

impl KernelState {
    #[must_use]
    pub fn has_pending_sigkill(&self, pid: i32, tid: i32) -> bool {
        self.threads
            .get(&tid)
            .is_some_and(|t| t.sig_pending.has(SIGKILL))
            || self
                .processes
                .get(&pid)
                .is_some_and(|p| p.sig_pending.has(SIGKILL))
    }

    /// Consumes a pending stop signal on `pid` (or `tid`) at vCPU slice check-in if `pid` is not
    /// exiting, has no pending `SIGKILL`, and has no thread in an inflight async FS op.
    pub fn take_pending_stop_signal(&mut self, pid: i32, tid: i32) -> Option<u8> {
        let (proc_pending, tids) = {
            let p = self.processes.get(&pid)?;
            if p.stopped || p.group_exit_status.is_some() || p.sig_pending.has(SIGKILL) {
                return None;
            }
            (p.sig_pending.mask(), p.threads.clone())
        };
        if tids.iter().any(|&t| {
            self.has_inflight_fs_op(t)
                || self.threads.get(&t).is_some_and(|te| te.sig_pending.has(SIGKILL))
        }) {
            return None;
        }
        let tid_info = self
            .threads
            .get(&tid)
            .filter(|t| t.pid == pid && t.state != ThreadState::Dead)
            .map(|t| (t.sig_pending.mask(), t.sig_blocked, t.block_state));
        let chosen = if (proc_pending & sig_bit(SIGSTOP)) != 0
            || tid_info.is_some_and(|(tp, _, _)| (tp & sig_bit(SIGSTOP)) != 0)
        {
            Some(SIGSTOP)
        } else {
            let mut found = None;
            for cand in [SIGTSTP, SIGTTIN, SIGTTOU] {
                if self.signal_action(pid, cand).handler != SIG_DFL {
                    continue;
                }
                let bit = sig_bit(cand);
                let on_tid = tid_info.is_some_and(|(tp, tb, bs)| {
                    (tp & !tb & bit) != 0 && !thread_waits_for_sig(bs, bit)
                });
                let on_proc = (proc_pending & bit) != 0
                    && self.pick_wake_tid_for_pid(pid, cand).is_some_and(|wtid| {
                        self.threads
                            .get(&wtid)
                            .is_none_or(|wt| !thread_waits_for_sig(wt.block_state, bit))
                    });
                if on_tid || on_proc {
                    found = Some(cand);
                    break;
                }
            }
            found
        }?;
        let bit = sig_bit(chosen);
        if let Some(t) = self.threads.get_mut(&tid) {
            t.sig_pending.flush_mask(bit);
        }
        if let Some(p) = self.processes.get_mut(&pid) {
            p.sig_pending.flush_mask(bit);
        }
        Some(chosen)
    }

    pub(super) fn flush_proc_signal_mask(&mut self, pid: i32, drop_mask: u64) {
        let tids = match self.processes.get_mut(&pid) {
            Some(p) => {
                p.sig_pending.flush_mask(drop_mask);
                p.threads.clone()
            }
            None => return,
        };
        for tid in tids {
            if let Some(t) = self.threads.get_mut(&tid) {
                t.sig_pending.flush_mask(drop_mask);
            }
        }
    }

    /// Stops process `pid` due to stop signal `sig`, transitioning `Running`/`Runnable` threads
    /// to [`ThreadState::Stopped`] while leaving `Blocked` threads registered on their wait queues,
    /// and notifies `ppid`.
    pub fn stop_process(&mut self, pid: i32, sig: u8) {
        let ppid = match self.processes.get_mut(&pid) {
            Some(p) if p.group_exit_status.is_none() => {
                p.stopped = true;
                p.stop_report = Some(sig);
                p.continue_report = false;
                p.ppid
            }
            _ => return,
        };
        self.flush_proc_signal_mask(pid, sig_bit(SIGCONT));
        self.park_stopped_process(pid);
        self.notify_parent_cld(ppid, pid, CLD_STOPPED, i32::from(sig), true);
    }

    pub(super) fn resume_stopped_process(&mut self, pid: i32) {
        let (ppid, was_stopped, tids) = {
            let Some(p) = self.processes.get_mut(&pid) else {
                return;
            };
            let was = std::mem::replace(&mut p.stopped, false);
            if was {
                p.stop_report = None;
                p.continue_report = true;
            }
            p.sig_pending.flush_mask(STOP_SIG_MASK);
            (p.ppid, was, p.threads.clone())
        };
        let mut to_enqueue = Vec::new();
        for tid in tids {
            if let Some(t) = self.threads.get_mut(&tid) {
                t.sig_pending.flush_mask(STOP_SIG_MASK);
                if t.state == ThreadState::Stopped {
                    t.state = ThreadState::Runnable;
                    to_enqueue.push(tid);
                }
            }
        }
        for tid in to_enqueue {
            self.enqueue_proc_thread(pid, tid);
        }
        if was_stopped {
            if !self.timers.is_empty() {
                self.timers.notify_one();
            }
            self.notify_parent_cld(ppid, pid, CLD_CONTINUED, i32::from(SIGCONT), true);
        }
    }

    pub(super) fn apply_sigkill_to_proc(&mut self, pid: i32) {
        let tids = {
            let Some(p) = self.processes.get_mut(&pid) else {
                return;
            };
            p.stopped = false;
            p.stop_report = None;
            p.continue_report = false;
            p.sig_pending.flush_mask(STOP_SIG_MASK);
            p.sig_pending.insert_bit(SIGKILL);
            p.threads.clone()
        };
        for tid in tids {
            if let Some(t) = self.threads.get_mut(&tid) {
                t.sig_pending.flush_mask(STOP_SIG_MASK);
            }
            if self.threads.get(&tid).map(|t| t.state) == Some(ThreadState::Stopped) {
                self.enqueue_runnable(tid);
            } else {
                let _ = self.wake_thread(tid);
            }
        }
        if self.processes.get(&pid).map(|p| p.run_state) == Some(ProcRunState::Queued)
            && self.proc_run_queue.front() != Some(&pid)
        {
            self.proc_run_queue.retain(|&q| q != pid);
            self.proc_run_queue.push_front(pid);
        }
    }

    /// Updates `sig`'s disposition on `pid`, flushing pending signals when ignored (`do_sigaction`)
    /// and auto-reaping existing zombies when `SIGCHLD` enables `SA_NOCLDWAIT` or `SIG_IGN`.
    pub fn set_sigaction(&mut self, pid: i32, sig: u8, act: KSigAction) -> Result<(), Errno> {
        let child_wq = {
            let p = self.processes.get_mut(&pid).ok_or(Errno::Esrch)?;
            p.sig_actions.set(sig, act)?;
            p.child_wq.clone()
        };
        let drop_pending = act.handler == SIG_IGN
            || (act.handler == SIG_DFL
                && matches!(
                    default_action(sig),
                    DefaultSignalAction::Ignore | DefaultSignalAction::Continue
                ));
        if drop_pending {
            self.flush_proc_signal_mask(pid, sig_bit(sig));
        }
        if sig == SIGCHLD && (act.handler == SIG_IGN || (act.flags & SA_NOCLDWAIT) != 0) {
            let before = self.zombies.len();
            self.zombies.retain(|&zpid, z| zpid == 1 || z.ppid != pid);
            if self.zombies.len() != before {
                let _ = self.notify_wq(&child_wq, POLLIN);
            }
        }
        Ok(())
    }

    pub(super) fn notify_parent_cld(
        &mut self,
        ppid: i32,
        child_pid: i32,
        si_code: i32,
        si_status: i32,
        is_stop_or_cont: bool,
    ) {
        let Some((child_wq, send_sigchld)) = self.processes.get(&ppid).map(|parent| {
            let act = parent.sig_actions.get(SIGCHLD).unwrap_or_default();
            let nocldstop = (act.flags & SA_NOCLDSTOP) != 0;
            let suppress = act.handler == SIG_IGN || (is_stop_or_cont && nocldstop);
            (parent.child_wq.clone(), !suppress)
        }) else {
            return;
        };
        if send_sigchld {
            let info = SigInfo {
                si_signo: i32::from(SIGCHLD),
                si_code,
                si_pid: child_pid,
                si_status,
                ..SigInfo::default()
            };
            self.send_signal_to_pid_info(ppid, SIGCHLD, info);
        }
        let _ = self.notify_wq(&child_wq, POLLIN);
    }

    /// Records termination of `pid`, applying `SA_NOCLDWAIT` / `SIGCHLD == SIG_IGN` auto-reaping
    /// and notifying `ppid` (plus PID 1 when orphaned children/zombies were reparented).
    pub fn record_child_exit(
        &mut self,
        pid: i32,
        ppid: i32,
        pgid: i32,
        wait_status: i32,
        reparented_to_init: bool,
    ) {
        self.record_child_exit_with_usage(
            pid,
            ppid,
            pgid,
            wait_status,
            ChildExitUsage::default(),
            reparented_to_init,
        );
    }

    /// Records termination of `pid` together with its accumulated CPU time and peak RSS `usage`.
    pub fn record_child_exit_with_usage(
        &mut self,
        pid: i32,
        ppid: i32,
        pgid: i32,
        wait_status: i32,
        usage: ChildExitUsage,
        reparented_to_init: bool,
    ) {
        let auto_reap = pid != 1
            && self.processes.get(&ppid).is_some_and(|parent| {
                let act = parent.sig_actions.get(SIGCHLD).unwrap_or_default();
                act.handler == SIG_IGN || (act.flags & SA_NOCLDWAIT) != 0
            });
        if !auto_reap {
            self.zombies.insert(
                pid,
                ZombieChild {
                    ppid,
                    pgid,
                    wait_status,
                    usage,
                    shown: crate::state::ExitedProc::default(),
                },
            );
        }
        let (si_code, si_status) = if (wait_status & 0x7f) == 0 {
            (CLD_EXITED, (wait_status >> 8) & 0xff)
        } else if (wait_status & 0x80) != 0 {
            (CLD_DUMPED, wait_status & 0x7f)
        } else {
            (CLD_KILLED, wait_status & 0x7f)
        };
        if pid != 1 {
            self.notify_parent_cld(ppid, pid, si_code, si_status, false);
        }
        if reparented_to_init && ppid != 1 {
            let init_auto_reap = self.processes.get(&1).is_some_and(|init| {
                let act = init.sig_actions.get(SIGCHLD).unwrap_or_default();
                act.handler == SIG_IGN || (act.flags & SA_NOCLDWAIT) != 0
            });
            if init_auto_reap {
                self.zombies.retain(|&zpid, z| zpid == 1 || z.ppid != 1);
            }
            self.wake_wait4_parent(1);
        }
    }

    /// Wakes `ppid`'s `child_wq` and delivers `SIGCHLD` unless `SIGCHLD` is `SIG_IGN`.
    pub fn wake_wait4_parent(&mut self, ppid: i32) {
        self.notify_parent_cld(ppid, 0, CLD_EXITED, 0, false);
    }
}
