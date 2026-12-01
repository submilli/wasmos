//! Signal-driven thread/process wakeups, stop/continue transitions, and `wait4` parent wakes.

#![forbid(unsafe_code)]

use wasmos_abi::linux::POLLIN;

use super::ThreadState;
use crate::signal::{
    DefaultSignalAction, SIG_DFL, SIG_IGN, SIGCHLD, SIGCONT, SIGINT, SIGKILL, SIGQUIT, SIGSTOP,
    SIGTSTP, SIGTTIN, SIGTTOU, SIGWINCH, SignalTarget, default_action, sig_bit,
};
use crate::state::{KernelState, ProcessEntry};

const STOP_SIG_MASK: u64 =
    sig_bit(SIGSTOP) | sig_bit(SIGTSTP) | sig_bit(SIGTTIN) | sig_bit(SIGTTOU);

fn is_signal_ignored(proc_entry: &ProcessEntry, sig: u8) -> bool {
    let act = proc_entry.sig_actions.get(sig).unwrap_or_default();
    act.handler == SIG_IGN
        || (act.handler == SIG_DFL && default_action(sig) == DefaultSignalAction::Ignore)
}

impl KernelState {
    /// Stops process `pid` due to stop signal `sig`, transitioning `Running`/`Runnable` threads
    /// to [`ThreadState::Stopped`] while leaving `Blocked` threads registered on their wait queues,
    /// and notifies `ppid`'s `child_wq`.
    pub fn stop_process(&mut self, pid: i32, sig: u8) {
        let ppid = match self.processes.get_mut(&pid) {
            Some(p) => {
                p.stopped = true;
                p.stop_report = Some(sig);
                p.ppid
            }
            None => return,
        };
        self.park_stopped_process(pid);
        self.wake_wait4_parent(ppid);
    }

    fn resume_stopped_process(&mut self, pid: i32) -> Option<i32> {
        let (ppid, tids) = {
            let p = self.processes.get_mut(&pid)?;
            p.stopped = false;
            p.continue_report = true;
            p.sig_pending &= !STOP_SIG_MASK;
            (p.ppid, p.threads.clone())
        };
        let mut to_enqueue = Vec::new();
        for tid in tids {
            if let Some(t) = self.threads.get_mut(&tid) {
                t.sig_pending &= !STOP_SIG_MASK;
                if t.state == ThreadState::Stopped {
                    t.state = ThreadState::Runnable;
                    to_enqueue.push(tid);
                }
            }
        }
        for tid in to_enqueue {
            self.enqueue_proc_thread(pid, tid);
        }
        if !self.timers.is_empty() {
            self.timers.notify_one();
        }
        Some(ppid)
    }

    fn force_wake_for_kill(&mut self, pid: i32, tid: i32) {
        if let Some(p) = self.processes.get_mut(&pid) {
            p.stopped = false;
        }
        if self.threads.get(&tid).map(|t| t.state) == Some(ThreadState::Stopped) {
            self.enqueue_runnable(tid);
        } else {
            let _ = self.wake_thread(tid);
        }
    }

    pub fn send_signal_to_pid(&mut self, pid: i32, sig: u8) {
        if sig == 0 || sig > 64 {
            return;
        }
        let wake_parent = if sig == SIGCONT {
            self.resume_stopped_process(pid)
        } else {
            None
        };

        let mut target_tid = None;
        if let Some(p) = self.processes.get_mut(&pid) {
            if !is_signal_ignored(p, sig) {
                p.sig_pending |= sig_bit(sig);
                for &tid in &p.threads {
                    let unmasked = self.threads.get(&tid).is_some_and(|t| {
                        t.state != ThreadState::Dead
                            && ((t.sig_blocked & sig_bit(sig)) == 0
                                || sig == SIGKILL
                                || sig == SIGSTOP)
                    });
                    if unmasked {
                        target_tid = Some(tid);
                        break;
                    }
                }
            }
        }
        if let Some(tid) = target_tid {
            if sig == SIGKILL {
                self.force_wake_for_kill(pid, tid);
            } else {
                let _ = self.wake_thread(tid);
            }
        }
        if let Some(ppid) = wake_parent {
            self.wake_wait4_parent(ppid);
        }
    }

    pub fn send_signal_to_tid(&mut self, tid: i32, sig: u8) {
        if sig == 0 || sig > 64 {
            return;
        }
        let Some(pid) = self.threads.get(&tid).map(|t| t.pid) else {
            return;
        };
        let wake_parent = if sig == SIGCONT {
            self.resume_stopped_process(pid)
        } else {
            None
        };
        let ignored = self
            .processes
            .get(&pid)
            .is_none_or(|p| is_signal_ignored(p, sig));
        if !ignored {
            let mut should_wake = false;
            if let Some(t) = self.threads.get_mut(&tid) {
                t.sig_pending |= sig_bit(sig);
                if (t.sig_blocked & sig_bit(sig)) == 0 || sig == SIGKILL || sig == SIGSTOP {
                    should_wake = true;
                }
            }
            if should_wake {
                if sig == SIGKILL {
                    self.force_wake_for_kill(pid, tid);
                } else {
                    let _ = self.wake_thread(tid);
                }
            }
        }
        if let Some(ppid) = wake_parent {
            self.wake_wait4_parent(ppid);
        }
    }

    pub fn send_signal_to_pgid(&mut self, pgid: i32, sig: u8) {
        let pids: Vec<i32> = self
            .processes
            .values()
            .filter(|p| p.pgid == pgid)
            .map(|p| p.pid)
            .collect();
        for pid in pids {
            self.send_signal_to_pid(pid, sig);
        }
    }

    /// Routes a signal originating from the host embedder (`docs/arch.md` §4.6, §12.4; M2-04):
    /// terminal signals (`SIGINT`, `SIGQUIT`, `SIGTSTP`, `SIGWINCH`) target the foreground
    /// process group when a controlling TTY is enabled, and all other signals target PID 1.
    ///
    /// Returns `true` if at least one live guest process received the signal.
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
            for pid in targets {
                self.send_signal_to_pid(pid, sig);
                self.sig2.note_sent(SignalTarget::Process(pid), sig, false, 0);
            }
            return true;
        }
        self.apply_embedder_signal_to_pid(1, sig)
    }

    /// Delivers an embedder-originated signal directly to `pid` (recording sender PID 0 in
    /// `siginfo_t`), returning `true` if `pid` is a live process.
    pub fn apply_embedder_signal_to_pid(&mut self, pid: i32, sig: u8) -> bool {
        if sig == 0 || sig > 64 || !self.processes.contains_key(&pid) {
            return false;
        }
        self.send_signal_to_pid(pid, sig);
        self.sig2.note_sent(SignalTarget::Process(pid), sig, false, 0);
        true
    }

    /// Wakes `ppid`'s per-process `child_wq` (`wait4`) and delivers `SIGCHLD` if caught.
    pub fn wake_wait4_parent(&mut self, ppid: i32) {
        let (child_wq, chld_tid) = {
            let Some(parent) = self.processes.get_mut(&ppid) else {
                return;
            };
            let chld_caught = parent
                .sig_actions
                .get(SIGCHLD)
                .is_some_and(|a| a.handler >= 2);
            let mut sig_tid = None;
            if chld_caught {
                parent.sig_pending |= sig_bit(SIGCHLD);
                for &tid in &parent.threads {
                    if self
                        .threads
                        .get(&tid)
                        .is_some_and(|t| (t.sig_blocked & sig_bit(SIGCHLD)) == 0)
                    {
                        sig_tid = Some(tid);
                        break;
                    }
                }
            }
            (parent.child_wq.clone(), sig_tid)
        };
        let _ = self.notify_wq(&child_wq, POLLIN);
        if let Some(tid) = chld_tid {
            let _ = self.wake_thread(tid);
        }
    }
}
