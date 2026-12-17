//! Retiring an exited process: its children go to the nearest living ancestor marked
//! `PR_SET_CHILD_SUBREAPER`, or to PID 1 when there is none, and it becomes a zombie of its
//! parent (`docs/arch.md` §12.4; Linux `forget_original_parent` and `find_new_reaper`). The
//! built-in init (`init.rs`) ignores `SIGCHLD`, so what it adopts is reaped at once.

#![forbid(unsafe_code)]

use super::init::INIT_PID;
use super::job_control::cld_exit_code;
use crate::cputime::exit_usage_for_proc;
use crate::state::KernelState;

impl KernelState {
    /// Removes exited process `pid` from the kernel: marks its threads dead, drops its signal
    /// state, timers, locks and descriptors, leaves its session's terminal if it led it, hands
    /// its children to their new reaper, and records it as a zombie of its parent (or reaps it at
    /// once if the parent ignores `SIGCHLD`). Returns `false` if `pid` was not a live process.
    pub fn retire_process(&mut self, pid: i32, wait_status: i32) -> bool {
        self.flush_process_active_cpu_slice(pid);
        let Some(proc_entry) = self.processes.remove(&pid) else {
            return false;
        };
        let exit_usage = exit_usage_for_proc(&proc_entry);
        let shown = proc_entry.exited();
        self.proc_run_queue.retain(|&p| p != pid);
        for &tid in &proc_entry.threads {
            let _ = self.mark_thread_dead(tid);
            self.sig2.forget_thread(tid);
        }
        self.sig2.forget_process(pid);
        self.forget_process_timers(pid);
        self.ipc_exit(pid);
        for table in proc_entry.dying_fd_tables {
            self.put_fd_table(table);
        }
        if proc_entry.sid == pid {
            self.pty_disassociate_session(pid, true);
        }
        self.reparent_children(pid, proc_entry.ppid);
        self.record_child_exit_with_usage(
            pid,
            proc_entry.ppid,
            proc_entry.pgid,
            wait_status,
            exit_usage,
        );
        if let Some(zombie) = self.zombies.get_mut(&pid) {
            zombie.shown = shown;
        }
        true
    }

    /// The process that adopts the children of an exiting process whose parent is `ppid`: the
    /// nearest ancestor, starting at `ppid`, that is marked as a child subreaper and is not itself
    /// exiting, or PID 1. Processes already removed end the walk, as their children were handed
    /// on when they went.
    #[must_use]
    pub fn find_new_reaper(&self, ppid: i32) -> i32 {
        let mut cur = ppid;
        for _ in 0..self.processes.len() {
            if cur == INIT_PID {
                break;
            }
            let Some(p) = self.processes.get(&cur) else {
                break;
            };
            if p.child_subreaper && p.group_exit_status.is_none() {
                return cur;
            }
            cur = p.ppid;
        }
        INIT_PID
    }

    /// Hands the live children and the zombies of exiting `pid` (whose parent was `ppid`) to
    /// their new reaper, and returns it. Each zombie is announced to the reaper as if it had just
    /// exited: `SIGCHLD` with its pid and status, and a wake-up of its `wait4`; a reaper that
    /// ignores `SIGCHLD` or set `SA_NOCLDWAIT` reaps it at once (Linux `reparent_leader`).
    pub fn reparent_children(&mut self, pid: i32, ppid: i32) -> i32 {
        let reaper = if pid == INIT_PID { INIT_PID } else { self.find_new_reaper(ppid) };
        for child in self.processes.values_mut() {
            if child.ppid == pid {
                child.ppid = reaper;
            }
        }
        let mut adopted = Vec::new();
        for (&zpid, z) in &mut self.zombies {
            if z.ppid == pid {
                z.ppid = reaper;
                adopted.push((zpid, z.wait_status));
            }
        }
        if reaper == pid {
            return reaper;
        }
        let auto_reap = self.reaps_children_on_exit(reaper);
        for (zpid, wait_status) in adopted {
            if auto_reap {
                self.zombies.remove(&zpid);
            }
            let (si_code, si_status) = cld_exit_code(wait_status);
            self.notify_parent_cld(reaper, zpid, si_code, si_status, false);
        }
        reaper
    }
}
