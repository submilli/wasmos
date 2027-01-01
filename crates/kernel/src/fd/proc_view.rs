//! The snapshot of processes and system state `/proc` and `/sys` are read from.

use std::collections::BTreeMap;

use wasmos_abi::linux::{O_CLOEXEC, O_CREAT, O_EXCL, O_NOCTTY, O_TRUNC};

use super::ops::{FdEntry, FdOps, OpenFileKind, VfsFileTarget};
use crate::state::{KernelState, ProcessEntry, ThreadState, ZombieChild};
use crate::vfs::mounts::{ANON_MOUNT_ID, PIPEFS_MOUNT_ID, SOCKFS_MOUNT_ID};
use crate::vfs::{FdInfo, ProcEntrySnapshot, ProcView};

/// Open flags that only matter while opening: a description does not keep them (Linux's
/// `f_flags` drops them too).
pub(crate) const OPEN_ONLY_FLAGS: i32 = O_CREAT | O_EXCL | O_NOCTTY | O_TRUNC | O_CLOEXEC;

impl KernelState {
    pub fn build_proc_view(&self) -> ProcView {
        self.build_proc_view_for(self.current_pid)
    }

    pub fn build_proc_view_for(&self, current_pid: i32) -> ProcView {
        let mut procs = BTreeMap::new();
        for (&pid, p) in &self.processes {
            let running = p.threads.iter().any(|&tid| self.task_state(p, tid) == 'R');
            let state = if running { 'R' } else if p.stopped { 'T' } else { 'S' };
            let comm = p.comm();
            let (u_ns, s_ns) = self.process_cpu_time_ns(pid).unwrap_or((0, 0));
            let to_ticks = |ns: u64| ns.checked_div(crate::cputime::NS_PER_CLOCK_TICK).unwrap_or(0);
            let empty = BTreeMap::new();
            let proc_fds = self.proc_fds(pid).unwrap_or(&empty);
            let proc_table = self
                .thread_fd_table(pid)
                .or_else(|| p.threads.iter().copied().find_map(|t| self.thread_fd_table(t)));
            let mut task_fds = BTreeMap::new();
            for &tid in &p.threads {
                if self.thread_fd_table(tid) != proc_table {
                    let tfds = self.thread_fds(tid).unwrap_or(&empty);
                    task_fds.insert(
                        tid,
                        (
                            super::ops::proc_fd_links(&self.vfs, &self.open_files, tfds),
                            tfds.iter().map(|(&fd, e)| self.fd_info(fd, *e)).collect(),
                        ),
                    );
                }
            }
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
                    children: self.children_of(pid),
                    fds: super::ops::proc_fd_links(&self.vfs, &self.open_files, proc_fds),
                    fdinfo: proc_fds.iter().map(|(&fd, e)| self.fd_info(fd, *e)).collect(),
                    task_fds,
                    dyncall: p.dyncall_counts,
                    utime_ticks: to_ticks(u_ns),
                    stime_ticks: to_ticks(s_ns),
                    cutime_ticks: to_ticks(p.cpu.children_user_ns),
                    cstime_ticks: to_ticks(p.cpu.children_sys_ns),
                    start_ticks: to_ticks(p.cpu.started_ns),
                    oom_score_adj: p.oom_score_adj,
                    rlimits: p.rlimits,
                },
            );
        }
        for (&pid, z) in &self.zombies {
            procs.entry(pid).or_insert_with(|| zombie_snapshot(pid, z));
        }
        let current_tid = Some(self.current_tid)
            .filter(|t| self.threads.get(t).is_some_and(|th| th.pid == current_pid))
            .unwrap_or(current_pid);
        ProcView {
            current_pid,
            current_tid,
            mounts: self.vfs.mounts(),
            vcpu_count: self.vcpu_count.max(1),
            mem_total_bytes: self.budget.limit(),
            mem_used_bytes: self.budget.used(),
            mem_oom_count: self.budget.oom_count(),
            mem_oom_kill_count: self.budget.oom_kill_count(),
            pids_max: self.pids_max,
            pids_current: self.task_count(),
            pids_max_events: self.pids_max_events,
            uptime_ticks: crate::cputime::duration_to_u64_ns(self.clock.monotonic_elapsed())
                .checked_div(crate::cputime::NS_PER_CLOCK_TICK)
                .unwrap_or(0),
            boot_time_secs: self.clock.boot_time().as_secs(),
            procs,
            uts: self.uts.clone(),
            oom_group: matches!(self.budget.oom_policy(), crate::oom::OomPolicy::KillOs),
            link: self.net.config.link().copied(),
        }
    }

    /// `/proc/<pid>/fdinfo/<fd>` of descriptor `fd`. Nothing here touches the host: the inode
    /// of a bind-mounted file is the one recorded when it was opened.
    fn fd_info(&self, fd: i32, e: FdEntry) -> FdInfo {
        let Some(ofd) = self.open_files.get(&e.ofd_id) else {
            return FdInfo { fd, ..FdInfo::default() };
        };
        let cloexec = if e.cloexec { O_CLOEXEC } else { 0 };
        let flags = (ofd.status_flags & !OPEN_ONLY_FLAGS) | cloexec;
        let (pos, mnt_id, ino) = match &ofd.kind {
            OpenFileKind::VfsFile {
                target: VfsFileTarget::Inode { ino, dentry },
                offset,
                ..
            } => (*offset, self.vfs.inode_mount_id(*ino, *dentry), *ino),
            OpenFileKind::VfsFile {
                target: VfsFileTarget::Path(path),
                offset,
                ..
            } => (*offset, self.vfs.mount_id_of(path), self.vfs.ino_without_view(path, ofd.ino)),
            kind => {
                let link = kind.proc_link(&self.vfs);
                let mnt_id = if link.starts_with('/') {
                    self.vfs.mount_id_of(&link)
                } else if link.starts_with("pipe:") {
                    PIPEFS_MOUNT_ID
                } else if link.starts_with("socket:") {
                    SOCKFS_MOUNT_ID
                } else {
                    ANON_MOUNT_ID
                };
                (0, mnt_id, kind.fstat(self).map_or(0, |st| st.ino))
            }
        };
        let extra = match &ofd.kind {
            OpenFileKind::EventFd(id) => self
                .net
                .eventfds
                .get(id)
                .map(|efd| format!("eventfd-count: {:16x}\n", efd.counter))
                .unwrap_or_default(),
            OpenFileKind::Inotify(id) => self.inotify.fdinfo(*id),
            OpenFileKind::PidFd(id) => self.pidfd_info(*id),
            _ => String::new(),
        };
        FdInfo { fd, pos, flags, mnt_id, ino, extra }
    }

    /// PIDs whose parent is `pid`, zombies included until they are reaped, in order.
    fn children_of(&self, pid: i32) -> Vec<i32> {
        let live = self.processes.values().filter(|c| c.ppid == pid).map(|c| c.pid);
        let exited = self.zombies.iter().filter(|(_, z)| z.ppid == pid).map(|(&c, _)| c);
        let mut out: Vec<i32> = live.chain(exited).collect();
        out.sort_unstable();
        out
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

/// `/proc/<pid>` of a process that has exited and is not yet reaped: state `Z`, no memory, no
/// threads but the one that is its own TID, as Linux shows a zombie.
fn zombie_snapshot(pid: i32, z: &ZombieChild) -> ProcEntrySnapshot {
    let to_ticks = |ns: u64| ns.checked_div(crate::cputime::NS_PER_CLOCK_TICK).unwrap_or(0);
    ProcEntrySnapshot {
        pid,
        ppid: z.ppid,
        pgid: z.pgid,
        sid: z.shown.sid,
        state: 'Z',
        comm: z.shown.comm.clone(),
        exe: String::new(),
        cwd: String::new(),
        argv: Vec::new(),
        env: Vec::new(),
        vm_size_bytes: 0,
        vm_rss_bytes: 0,
        num_threads: 1,
        fds: Vec::new(),
        fdinfo: Vec::new(),
        task_fds: BTreeMap::new(),
        dyncall: crate::dyncall_counts::DyncallCounts::default(),
        utime_ticks: to_ticks(z.usage.cpu_user_ns),
        stime_ticks: to_ticks(z.usage.cpu_sys_ns),
        cutime_ticks: 0,
        cstime_ticks: 0,
        start_ticks: to_ticks(z.shown.started_ns),
        oom_score_adj: 0,
        rlimits: crate::rlimit::Rlimits::DEFAULT,
        tasks: vec![(pid, 'Z')],
        children: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use crate::cputime::ChildExitUsage;
    use crate::state::{ExitedProc, ZombieChild};
    use crate::syscall::SyscallHarness;

    #[test]
    fn an_unreaped_child_shows_as_a_zombie_under_its_parent() {
        let mut h = SyscallHarness::new();
        let shown = ExitedProc { comm: "sleeper".to_string(), sid: 1, started_ns: 2_000_000_000 };
        let usage = ChildExitUsage::default();
        h.kernel.zombies.insert(9, ZombieChild { ppid: 1, pgid: 9, wait_status: 9, usage, shown });
        let view = h.kernel.build_proc_view();
        let zombie = view.procs.get(&9);
        assert_eq!(zombie.map(|z| (z.state, z.ppid, z.pgid, z.comm.as_str())), Some(('Z', 1, 9, "sleeper")));
        assert_eq!(zombie.map(|z| (z.start_ticks, z.tasks.clone())), Some((200, vec![(9, 'Z')])));
        assert!(view.procs.get(&1).is_some_and(|init| init.children.contains(&9)));
    }
}
