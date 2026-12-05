//! The snapshot of processes and system state `/proc` and `/sys` are read from.

use std::collections::BTreeMap;

use crate::state::{KernelState, ProcessEntry, ThreadState};
use crate::vfs::{ProcEntrySnapshot, ProcView};

impl KernelState {
    pub fn build_proc_view(&self) -> ProcView {
        self.build_proc_view_for(self.current_pid)
    }

    pub fn build_proc_view_for(&self, current_pid: i32) -> ProcView {
        let mut procs = BTreeMap::new();
        for (&pid, p) in &self.processes {
            let running = p.threads.iter().any(|&tid| self.task_state(p, tid) == 'R');
            let state = if running { 'R' } else if p.stopped { 'T' } else { 'S' };
            let comm = p
                .argv
                .first()
                .and_then(|s| s.rsplit('/').next())
                .filter(|s| !s.is_empty())
                .unwrap_or("wasm")
                .to_string();
            let (u_ns, s_ns) = self.process_cpu_time_ns(pid).unwrap_or((0, 0));
            let to_ticks = |ns: u64| ns.checked_div(crate::cputime::NS_PER_CLOCK_TICK).unwrap_or(0);
            procs.insert(
                pid,
                ProcEntrySnapshot {
                    pid,
                    ppid: p.ppid,
                    pgid: p.pgid,
                    sid: p.sid,
                    state,
                    comm,
                    exe: p.exe_path.clone(),
                    cwd: p.cwd.clone(),
                    argv: p.argv.clone(),
                    env: p.env.clone(),
                    vm_size_bytes: p.mm.mapped_bytes().max(65_536),
                    vm_rss_bytes: p.mm.committed_bytes().max(65_536),
                    num_threads: p.threads.len().max(1),
                    tasks: p.threads.iter().map(|&tid| (tid, self.task_state(p, tid))).collect(),
                    children: self.processes.values().filter(|c| c.ppid == pid).map(|c| c.pid).collect(),
                    fds: super::ops::proc_fd_links(&self.open_files, &p.fds),
                    dyncall: p.dyncall_counts,
                    utime_ticks: to_ticks(u_ns),
                    stime_ticks: to_ticks(s_ns),
                    cutime_ticks: to_ticks(p.cpu.children_user_ns),
                    cstime_ticks: to_ticks(p.cpu.children_sys_ns),
                    start_ticks: to_ticks(p.cpu.started_ns),
                },
            );
        }
        ProcView {
            current_pid,
            vcpu_count: self.vcpu_count.max(1),
            mem_total_bytes: self.budget.limit(),
            mem_used_bytes: self.budget.used(),
            mem_oom_count: self.budget.oom_count(),
            mem_oom_kill_count: self.budget.oom_kill_count(),
            pids_max: self.pids_max,
            pids_current: self.task_count(),
            pids_max_events: self.pids_max_events,
            uptime_secs: self.clock.monotonic_elapsed().as_secs(),
            procs,
        }
    }

    /// The `/proc` state letter of one thread of `p`: `T` while the process is stopped, `R`
    /// while the thread runs or waits for a CPU, else `S`.
    fn task_state(&self, p: &ProcessEntry, tid: i32) -> char {
        let running = self
            .threads
            .get(&tid)
            .is_some_and(|t| matches!(t.state, ThreadState::Running | ThreadState::Runnable));
        if p.stopped {
            'T'
        } else if running {
            'R'
        } else {
            'S'
        }
    }
}
