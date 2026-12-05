//! File descriptor table, open file descriptions, and budgeted pipes.

pub mod locks;
pub mod ops;
pub mod pipe;

use std::collections::BTreeMap;

use wasmos_abi::Errno;
use wasmos_abi::linux::{EPOLLRDHUP, EPOLLRDNORM, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT};

use crate::event::WaitQueue;
use crate::state::{KernelState, ThreadState};
use crate::tty::WinSize;
use crate::vfs::{CharDevice, ProcEntrySnapshot, ProcView};

pub use locks::FileLockTable;
pub use ops::{
    FdEntry, MAX_FD_TABLE_SIZE, OpenFileDesc, OpenFileKind, alloc_lowest_fd, alloc_lowest_fd_below,
};
pub use pipe::{PIPE_CAPACITY_BYTES, PipeChannel, PipeRingBuf};

#[allow(unused_imports)]
pub use ops::{FdOps, fstat_fd, fstat_ofd, poll_fd_revents, poll_ofd_events};

impl KernelState {
    pub fn alloc_ofd(&mut self, kind: OpenFileKind, status_flags: i32) -> u64 {
        let wq = match &kind {
            OpenFileKind::Tty | OpenFileKind::CharDev(CharDevice::Tty) => self.tty_wq.clone(),
            OpenFileKind::PipeRead(pid) | OpenFileKind::PipeRdWr(pid) => self
                .pipes
                .get(pid)
                .map_or_else(WaitQueue::new, |p| p.read_wq.clone()),
            OpenFileKind::PipeWrite(pid) => self
                .pipes
                .get(pid)
                .map_or_else(WaitQueue::new, |p| p.write_wq.clone()),
            OpenFileKind::Socket(sid) => self
                .net
                .sockets
                .get(sid)
                .map_or_else(WaitQueue::new, |s| s.wq.clone()),
            OpenFileKind::EventFd(eid) => self
                .net
                .eventfds
                .get(eid)
                .map_or_else(WaitQueue::new, |e| e.wq.clone()),
            OpenFileKind::Epoll(eid) => self
                .net
                .epolls
                .get(eid)
                .map_or_else(WaitQueue::new, |ep| ep.wq.clone()),
            OpenFileKind::SignalFd(sid) => self
                .sig2
                .signalfds
                .get(sid)
                .map_or_else(WaitQueue::new, |s| s.wq.clone()),
            OpenFileKind::TimerFd(tid) => self
                .timer_objs
                .timerfds
                .get(tid)
                .map_or_else(WaitQueue::new, |t| t.wq.clone()),
            _ => WaitQueue::new(),
        };
        let id = self.next_ofd_id;
        self.next_ofd_id = self.next_ofd_id.saturating_add(1);
        self.open_files.insert(
            id,
            OpenFileDesc {
                kind,
                status_flags,
                ref_count: 1,
                wq,
                pos_owner: None,
                pos_wq: WaitQueue::new(),
            },
        );
        id
    }

    pub fn retain_ofd(&mut self, ofd_id: u64) {
        if let Some(ofd) = self.open_files.get_mut(&ofd_id) {
            ofd.ref_count = ofd.ref_count.saturating_add(1);
        }
    }

    pub fn pin_fs_ofd(&mut self, tid: i32, ofd_id: u64) {
        if self.fs_async.insert_pinned_ofd(tid, ofd_id) {
            self.retain_ofd(ofd_id);
        }
    }

    pub fn alloc_proc_fd(&self, min_fd: i32) -> Result<i32, Errno> {
        let p = self.active_proc()?;
        let cap = p.fd_limit().clamp(0, MAX_FD_TABLE_SIZE);
        let mut cand = min_fd.max(0);
        while cand < cap {
            if !p.fds.contains_key(&cand) && !self.fs_async.is_proc_fd_reserved(p.pid, cand) {
                return Ok(cand);
            }
            cand = cand.saturating_add(1);
        }
        Err(Errno::Emfile)
    }

    pub fn reserve_open_fd(&mut self, tid: i32) -> Result<i32, Errno> {
        if let Some(fd) = self.fs_async.reserved_fd(tid) {
            return Ok(fd);
        }
        let pid = self.active_proc()?.pid;
        let fd = self.alloc_proc_fd(0)?;
        self.fs_async.set_reserved_fd(tid, pid, fd);
        Ok(fd)
    }

    #[must_use]
    pub fn has_inflight_fs_op(&self, tid: i32) -> bool {
        self.fs_async.has_pending(tid)
            || self.fs_async.has_munmap_state(tid)
            || self
                .fs_async
                .pinned_ofd(tid)
                .and_then(|id| self.open_files.get(&id))
                .is_some_and(|o| o.pos_owner == Some(tid))
    }

    pub fn clear_fs_async_tid(&mut self, tid: i32) {
        self.clear_fs_async_tid_opts(tid, false);
    }

    pub fn clear_fs_async_tid_opts(&mut self, tid: i32, preserve_munmap: bool) {
        let keep_reserved_fd = self.threads.get(&tid).is_some_and(|t| {
            matches!(t.block_state, crate::syscall::SyscallBlockState::FifoOpen { .. })
        });
        let (ofd_opt, claims_opt) =
            self.fs_async
                .clear_tid_opts(tid, keep_reserved_fd, preserve_munmap);
        if let Some(claims) = claims_opt {
            if let Some(pid) = self.threads.get(&tid).map(|t| t.pid) {
                if let Some(p) = self.processes.get_mut(&pid) {
                    p.mm.finish_unmapping(&claims);
                }
            }
        }
        if let Some(ofd_id) = ofd_opt {
            let mut wake_pos = None;
            if let Some(ofd) = self.open_files.get_mut(&ofd_id) {
                if ofd.pos_owner == Some(tid) {
                    ofd.pos_owner = None;
                    wake_pos = Some(ofd.pos_wq.clone());
                }
            }
            if let Some(wq) = wake_pos {
                let _ = self.notify_wq(&wq, POLLIN);
            }
            self.release_ofd(ofd_id);
        }
    }

    pub fn release_unowned_kind(&mut self, kind: &OpenFileKind) {
        match *kind {
            OpenFileKind::PipeRead(pipe_id) => self.close_pipe_endpoint(pipe_id, true),
            OpenFileKind::PipeWrite(pipe_id) => self.close_pipe_endpoint(pipe_id, false),
            OpenFileKind::PipeRdWr(pipe_id) => {
                self.close_pipe_endpoint(pipe_id, true);
                self.close_pipe_endpoint(pipe_id, false);
            }
            _ => {}
        }
    }

    pub fn cancel_fifo_open(&mut self, tid: i32) {
        let fifo_wait = self.threads.get_mut(&tid).and_then(|t| match t.block_state {
            crate::syscall::SyscallBlockState::FifoOpen { pipe_id, is_reader, .. } => {
                t.block_state = crate::syscall::SyscallBlockState::Fresh;
                Some((pipe_id, is_reader))
            }
            _ => None,
        });
        if let Some((pipe_id, is_reader)) = fifo_wait {
            self.close_pipe_endpoint(pipe_id, is_reader);
        }
    }

    pub fn release_fd_table(&mut self, fds: BTreeMap<i32, FdEntry>) {
        for entry in fds.into_values() {
            self.release_ofd(entry.ofd_id);
        }
    }

    pub fn release_ofd(&mut self, ofd_id: u64) {
        let mut closed_kind = None;
        if let Some(ofd) = self.open_files.get_mut(&ofd_id) {
            ofd.ref_count = ofd.ref_count.saturating_sub(1);
            if ofd.ref_count == 0 {
                closed_kind = Some(ofd.kind.clone());
                self.open_files.remove(&ofd_id);
            }
        }
        let Some(kind) = closed_kind else {
            return;
        };
        // As on Linux, an `epoll` entry lives as long as the open file description, not the
        // descriptor: closing a `dup` of it, or a `fork` child's copy, keeps the entry.
        for ep in self.net.epolls.values_mut() {
            let keys: Vec<(i32, u64)> = ep
                .regs
                .keys()
                .copied()
                .filter(|&(_, reg_ofd)| reg_ofd == ofd_id)
                .collect();
            for k in keys {
                if let Some(reg) = ep.regs.remove(&k) {
                    reg.wait_queue.unsubscribe(ep.id, k);
                }
            }
        }
        match kind {
            OpenFileKind::Socket(sock_id) => {
                for orphan in self.net.close_socket(sock_id) {
                    self.release_ofd(orphan);
                }
                self.flush_net_wakes();
            }
            OpenFileKind::Epoll(ep_id) => {
                if let Some(ep) = self.net.epolls.remove(&ep_id) {
                    for (&k, reg) in &ep.regs {
                        reg.wait_queue.unsubscribe(ep_id, k);
                    }
                    let _ = self.notify_wq(&ep.wq, POLLERR | POLLHUP | POLLNVAL);
                }
            }
            OpenFileKind::EventFd(efd_id) => {
                if let Some(efd) = self.net.eventfds.remove(&efd_id) {
                    let _ = self.notify_wq(&efd.wq, POLLERR | POLLHUP | POLLNVAL);
                }
            }
            OpenFileKind::SignalFd(sfd_id) => {
                if let Some(sfd) = self.sig2.signalfds.remove(&sfd_id) {
                    let _ = self.notify_wq(&sfd.wq, POLLERR | POLLHUP | POLLNVAL);
                }
            }
            OpenFileKind::TimerFd(tfd_id) => self.close_timerfd(tfd_id),
            OpenFileKind::VfsFile { path, .. } if path.starts_with("/.unlinked/") => {
                let still_open = self.open_files.values().any(|o| {
                    o.ref_count > 0
                        && matches!(&o.kind, OpenFileKind::VfsFile { path: p, .. } if p == &path)
                });
                if !still_open {
                    self.vfs.purge_unlinked(&path);
                }
            }
            OpenFileKind::PipeRead(pipe_id) => self.close_pipe_endpoint(pipe_id, true),
            OpenFileKind::PipeWrite(pipe_id) => self.close_pipe_endpoint(pipe_id, false),
            OpenFileKind::PipeRdWr(pipe_id) => {
                self.close_pipe_endpoint(pipe_id, true);
                self.close_pipe_endpoint(pipe_id, false);
            }
            _ => {}
        }
    }

    fn close_pipe_endpoint(&mut self, pipe_id: u32, is_reader: bool) {
        let mut notify_wq = None;
        let mut remove_pipe = false;
        if let Some(pipe) = self.pipes.get_mut(&pipe_id) {
            if is_reader {
                pipe.readers = pipe.readers.saturating_sub(1);
                if pipe.readers == 0 {
                    notify_wq = Some((pipe.write_wq.clone(), POLLERR | POLLHUP | POLLOUT));
                }
            } else {
                pipe.writers = pipe.writers.saturating_sub(1);
                if pipe.writers == 0 {
                    notify_wq = Some((pipe.read_wq.clone(), POLLIN | POLLHUP | EPOLLRDHUP));
                }
            }
            remove_pipe = !pipe.is_fifo && pipe.readers == 0 && pipe.writers == 0;
        }
        if remove_pipe {
            self.pipes.remove(&pipe_id);
        }
        if let Some((wq, mask)) = notify_wq {
            let _ = self.notify_wq(&wq, mask);
        }
    }

    /// Releases pipe channels owned by unlinked FIFO inodes once no open descriptors remain.
    pub fn gc_dropped_fifos(&mut self) {
        for pipe_id in self.vfs.drain_dropped_fifos() {
            let remove = if let Some(pipe) = self.pipes.get_mut(&pipe_id) {
                pipe.is_fifo = false;
                pipe.readers == 0 && pipe.writers == 0
            } else {
                false
            };
            if remove {
                self.pipes.remove(&pipe_id);
            }
        }
    }

    pub fn build_proc_view(&self) -> ProcView {
        self.build_proc_view_for(self.current_pid)
    }

    pub fn build_proc_view_for(&self, current_pid: i32) -> ProcView {
        let mut procs = BTreeMap::new();
        for (&pid, p) in &self.processes {
            let any_running = p.threads.iter().any(|tid| {
                self.threads
                    .get(tid)
                    .is_some_and(|t| matches!(t.state, ThreadState::Running | ThreadState::Runnable))
            });
            let state = if p.stopped {
                'T'
            } else if any_running {
                'R'
            } else {
                'S'
            };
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
                    fds: ops::proc_fd_links(&self.open_files, &p.fds),
                    dyncall: p.dyncall_counts,
                    utime_ticks: to_ticks(u_ns),
                    stime_ticks: to_ticks(s_ns),
                    cutime_ticks: to_ticks(p.cpu.children_user_ns),
                    cstime_ticks: to_ticks(p.cpu.children_sys_ns),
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

    pub fn emit_live_output(
        &mut self,
        bytes: &[u8],
        is_stderr: bool,
        through_tty: bool,
    ) -> Result<(), Errno> {
        let formatted = if through_tty {
            self.tty.format_output(bytes)
        } else {
            bytes.to_vec()
        };
        if let Some(tx) = &self.live_out_tx {
            let _ = tx.send(formatted);
        } else if is_stderr {
            self.stderr_buf
                .try_extend_from_slice(&formatted)
                .map_err(|_| Errno::Enospc)?;
        } else {
            self.stdout_buf
                .try_extend_from_slice(&formatted)
                .map_err(|_| Errno::Enospc)?;
        }
        Ok(())
    }

    pub fn apply_tty_input(&mut self, bytes: &[u8]) {
        let feed = self.tty.feed_input(bytes);
        if !feed.echo_bytes.is_empty() {
            if let Some(tx) = &self.live_out_tx {
                let _ = tx.send(feed.echo_bytes);
            } else {
                let _ = self.stdout_buf.try_extend_from_slice(&feed.echo_bytes);
            }
        }
        for (pgid, sig) in feed.pgid_signals {
            self.send_signal_to_pgid(pgid, sig);
        }
        if self.tty.can_read_immediately() {
            let wq = self.tty_wq.clone();
            let _ = self.notify_wq(&wq, POLLIN | EPOLLRDNORM);
        }
    }

    pub fn apply_tty_resize(&mut self, ws: WinSize) {
        if let Some((pgid, sig)) = self.tty.set_winsize(ws) {
            self.send_signal_to_pgid(pgid, sig);
        }
    }

    pub fn apply_tty_eof(&mut self) {
        self.tty.host_eof = true;
        let wq = self.tty_wq.clone();
        let _ = self.notify_wq(&wq, POLLIN | POLLHUP | EPOLLRDHUP);
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use std::collections::BTreeMap;

    use wasmos_abi::Errno;
    use wasmos_abi::linux::{
        EPOLLRDHUP, EPOLLWRNORM, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT, S_IFCHR, S_IFIFO,
        S_IFMT, S_IFSOCK,
    };

    use super::*;
    use crate::state::tests::{insert_test_proc_and_thread, test_kernel_state};

    #[test]
    fn alloc_lowest_fd_picks_first_gap_and_enforces_table_limit() {
        let fds = BTreeMap::from([
            (0, FdEntry { ofd_id: 1, cloexec: false }),
            (1, FdEntry { ofd_id: 1, cloexec: false }),
            (2, FdEntry { ofd_id: 1, cloexec: false }),
            (4, FdEntry { ofd_id: 1, cloexec: false }),
        ]);
        assert_eq!(alloc_lowest_fd(&fds, 0), Ok(3));
        assert_eq!(alloc_lowest_fd(&fds, 4), Ok(5));
        assert_eq!(alloc_lowest_fd(&fds, -5), Ok(3));
        assert_eq!(alloc_lowest_fd(&fds, MAX_FD_TABLE_SIZE), Err(Errno::Emfile));
    }

    #[test]
    fn fd_ops_poll_and_fstat_dispatch_across_descriptor_kinds() {
        let mut k = test_kernel_state();
        insert_test_proc_and_thread(&mut k, 1, 1, 0x1_0000);
        assert_eq!(poll_ofd_events(&k, 999), POLLNVAL);

        let tty_ofd = k.alloc_ofd(OpenFileKind::Tty, 0);
        assert_eq!(poll_ofd_events(&k, tty_ofd), POLLOUT | EPOLLWRNORM);
        assert_eq!(fstat_ofd(&k, tty_ofd).map(|s| s.mode & S_IFMT), Ok(S_IFCHR));

        if let Ok((sock_id, _, _)) = k.net.create_socket(1, 1, 0) {
            let sock_ofd = k.alloc_ofd(OpenFileKind::Socket(sock_id), 0);
            assert_eq!(fstat_ofd(&k, sock_ofd).map(|s| s.mode & S_IFMT), Ok(S_IFSOCK));
        }

        if let Ok(chan) = PipeChannel::new(&k.budget, 16) {
            k.pipes.insert(7, chan);
            let r_ofd = k.alloc_ofd(OpenFileKind::PipeRead(7), 0);
            let w_ofd = k.alloc_ofd(OpenFileKind::PipeWrite(7), 1);
            if let Some(p) = k.processes.get_mut(&1) {
                p.fds.insert(3, FdEntry { ofd_id: r_ofd, cloexec: false });
            }
            assert_eq!(fstat_fd(&k, 3).map(|s| s.mode & S_IFMT), Ok(S_IFIFO));
            assert_eq!(poll_ofd_events(&k, r_ofd), 0);
            assert_eq!(poll_ofd_events(&k, w_ofd), POLLOUT | EPOLLWRNORM);

            k.release_ofd(w_ofd);
            assert_eq!(poll_ofd_events(&k, r_ofd), POLLIN | POLLHUP | EPOLLRDHUP);
            assert_eq!(
                poll_fd_revents(&k, 3, i16::try_from(POLLIN).unwrap_or(0)),
                i16::try_from(POLLIN | POLLHUP).unwrap_or(0)
            );

            let w2 = k.alloc_ofd(OpenFileKind::PipeWrite(7), 1);
            if let Some(pipe) = k.pipes.get_mut(&7) {
                pipe.writers = 1;
            }
            if let Some(p) = k.processes.get_mut(&1) {
                p.fds.remove(&3);
            }
            k.release_ofd(r_ofd);
            assert_eq!(poll_ofd_events(&k, w2), POLLERR);
            k.release_ofd(w2);
            assert!(k.pipes.is_empty());
        }
    }
}
