//! File descriptor table, open file descriptions, and budgeted pipes.

mod by_number;
pub mod locks;
pub mod ops;
pub mod pipe;
mod proc_view;
mod proc_write;
#[cfg(test)]
mod proc_write_tests;
mod retarget;
mod table;

use std::collections::BTreeMap;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    EPOLLRDHUP, O_ACCMODE, O_RDONLY, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT,
};
use wasmos_abi::wire::inotify::{IN_CLOSE_NOWRITE, IN_CLOSE_WRITE};

use crate::charge::{DIR_STREAM_BYTES, FD_BYTES, OPEN_FILE_BYTES};
use crate::event::WaitQueue;
use crate::state::KernelState;
use crate::vfs::{CharDevice, DirCursorState};

pub(crate) use proc_view::OPEN_ONLY_FLAGS;
pub use ops::{
    DirSnapshot, DirStream, FdEntry, MAX_FD_TABLE_SIZE, OpenFileDesc, OpenFileKind, VfsFileTarget,
    alloc_lowest_fd, alloc_lowest_fd_below,
};
pub use pipe::{PIPE_CAPACITY_BYTES, PipeChannel, PipeRingBuf};
pub use table::{FdTable, FdTableId};

#[allow(unused_imports)]
pub use by_number::{fstat_fd, fstat_ofd, poll_fd_revents, poll_ofd_events};
pub use ops::FdOps;

impl KernelState {
    /// Makes an open file description of `kind`, with one reference, charged to the OS
    /// (`charge.rs`). On `ENOMEM` what `kind` names is closed as if the description had been
    /// made and released, so the caller has nothing of it to undo.
    pub fn alloc_ofd(&mut self, kind: OpenFileKind, status_flags: i32) -> Result<u64, Errno> {
        let wq = match &kind {
            OpenFileKind::Tty | OpenFileKind::CharDev(CharDevice::Tty) => self.tty_wq.clone(),
            OpenFileKind::StdinPipe => self.console.stdin_wq.clone(),
            OpenFileKind::StdoutCapture => self.console.stdout_wq.clone(),
            OpenFileKind::StderrCapture => self.console.stderr_wq.clone(),
            OpenFileKind::PtyMaster(_) | OpenFileKind::PtySlave(_) => {
                self.pty_attach(&kind).unwrap_or_default()
            }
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
            OpenFileKind::Inotify(id) => self.inotify.get(*id).map_or_else(WaitQueue::new, |i| i.wq.clone()),
            OpenFileKind::VfsFile {
                target: VfsFileTarget::Inode { ino, dentry },
                ..
            } => {
                self.vfs.retain_open_inode(*ino, *dentry);
                WaitQueue::new()
            }
            _ => WaitQueue::new(),
        };
        let bytes = OPEN_FILE_BYTES.saturating_add(FD_BYTES).saturating_add(kind.held_bytes());
        let charge = match self.budget.try_reserve(bytes) {
            Ok(charge) => charge,
            Err(e) => {
                self.close_kind(kind, None);
                return Err(e);
            }
        };
        let id = self.next_ofd_id;
        self.next_ofd_id = self.next_ofd_id.saturating_add(1);
        self.open_files.insert(
            id,
            OpenFileDesc {
                kind,
                status_flags,
                ref_count: 1,
                charge,
                pins: 0,
                wq,
                pos_owner: None,
                pos_wq: WaitQueue::new(),
                ino: 0,
                host: None,
                unlinked: false,
            },
        );
        Ok(id)
    }

    /// One more reference to a description: a descriptor that names it, or one in flight
    /// between processes. Each is charged [`FD_BYTES`]; on `ENOMEM` there is no new reference.
    pub fn retain_ofd(&mut self, ofd_id: u64) -> Result<(), Errno> {
        if let Some(ofd) = self.open_files.get_mut(&ofd_id) {
            ofd.charge.try_grow(FD_BYTES)?;
            ofd.ref_count = ofd.ref_count.saturating_add(1);
        }
        Ok(())
    }

    /// Makes description `ofd_id`, an open directory, a directory stream: what it will
    /// remember for `telldir` is charged with it, once ([`DIR_STREAM_BYTES`]).
    pub fn begin_dir_stream(&mut self, ofd_id: u64) -> Result<(), Errno> {
        let ofd = self.open_files.get_mut(&ofd_id).ok_or(Errno::Ebadf)?;
        let OpenFileKind::VfsFile { dir, .. } = &mut ofd.kind else { return Err(Errno::Enotdir) };
        if matches!(dir, DirStream::Fresh) {
            ofd.charge.try_grow(DIR_STREAM_BYTES)?;
            *dir = DirStream::Cursor(DirCursorState::default());
        }
        Ok(())
    }

    pub fn pin_fs_ofd(&mut self, tid: i32, ofd_id: u64) {
        if self.fs_async.insert_pinned_ofd(tid, ofd_id) {
            if let Some(ofd) = self.open_files.get_mut(&ofd_id) {
                ofd.ref_count = ofd.ref_count.saturating_add(1);
                ofd.pins = ofd.pins.saturating_add(1);
            }
        }
    }

    pub fn alloc_proc_fd(&self, min_fd: i32) -> Result<i32, Errno> {
        let p = self.active_proc()?;
        let table_id = self.active_fd_table_id()?;
        let fds = self.active_fds()?;
        let cap = p.fd_limit().clamp(0, MAX_FD_TABLE_SIZE);
        let mut cand = min_fd.max(0);
        while cand < cap {
            if !fds.contains_key(&cand) && !self.fs_async.is_table_fd_reserved(table_id, cand) {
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
        let table_id = self.active_fd_table_id()?;
        let fd = self.alloc_proc_fd(0)?;
        self.fs_async.set_reserved_fd(tid, table_id, fd);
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
            if let Some(ofd) = self.open_files.get_mut(&ofd_id) {
                ofd.pins = ofd.pins.saturating_sub(1);
            }
            self.drop_ofd_ref(ofd_id, false);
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
            OpenFileKind::PtyMaster(_) => self.pty_release_unowned(kind),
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

    /// Takes a reference for every descriptor of `fds`, a copy of a table for a new process.
    /// On `ENOMEM` none is held.
    pub fn retain_fd_table(&mut self, fds: &BTreeMap<i32, FdEntry>) -> Result<(), Errno> {
        for (idx, entry) in fds.values().enumerate() {
            if let Err(e) = self.retain_ofd(entry.ofd_id) {
                for held in fds.values().take(idx) {
                    self.release_ofd(held.ofd_id);
                }
                return Err(e);
            }
        }
        Ok(())
    }

    pub fn release_fd_table(&mut self, fds: BTreeMap<i32, FdEntry>) {
        for entry in fds.into_values() {
            self.release_ofd(entry.ofd_id);
        }
    }

    /// Drops one charged reference to a description, and closes it with the last.
    pub fn release_ofd(&mut self, ofd_id: u64) {
        self.drop_ofd_ref(ofd_id, true);
    }

    fn drop_ofd_ref(&mut self, ofd_id: u64, charged: bool) {
        let mut closed_kind = None;
        if let Some(ofd) = self.open_files.get_mut(&ofd_id) {
            ofd.ref_count = ofd.ref_count.saturating_sub(1);
            if charged {
                ofd.charge.shrink(FD_BYTES);
            }
            if ofd.ref_count == 0 {
                let wrote = ofd.status_flags & O_ACCMODE != O_RDONLY;
                closed_kind = self.open_files.remove(&ofd_id).map(|o| (o.kind, wrote));
            }
        }
        let Some((kind, wrote)) = closed_kind else {
            return;
        };
        // As on Linux, an `epoll` entry lives as long as the open file description, not the
        // descriptor: closing a `dup` of it, or a `fork` child's copy, keeps the entry.
        for ep in self.net.epolls.values_mut() {
            ep.forget_ofd(ofd_id);
        }
        self.close_kind(kind, Some(wrote));
    }

    /// Closes what a description of `kind` named, once nothing refers to it. `wrote` is
    /// whether it was open for writing, for those who watch the file; `None` when the
    /// description was never made.
    fn close_kind(&mut self, kind: OpenFileKind, wrote: Option<bool>) {
        match kind {
            OpenFileKind::Socket(sock_id) => {
                for orphan in self.net.close_socket(sock_id) {
                    self.release_ofd(orphan);
                }
                self.flush_net_wakes();
            }
            OpenFileKind::Epoll(ep_id) => {
                if let Some(ep) = self.net.epolls.remove(&ep_id) {
                    ep.unsubscribe_all();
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
            OpenFileKind::VfsFile { target, .. } => match target {
                VfsFileTarget::Inode { ino, dentry } => {
                    if let Some(wrote) = wrote {
                        let mask = if wrote { IN_CLOSE_WRITE } else { IN_CLOSE_NOWRITE };
                        self.fsn_inode_event(ino, dentry, mask);
                    }
                    self.vfs.release_open_inode(ino, dentry);
                    self.gc_dropped_fifos();
                }
                VfsFileTarget::Path(path) => {
                    if let Some(wrote) = wrote {
                        self.fsn_event(&path, if wrote { IN_CLOSE_WRITE } else { IN_CLOSE_NOWRITE });
                    }
                }
            },
            OpenFileKind::Inotify(id) => {
                if let Some(wq) = self.inotify.close(id) {
                    let _ = self.notify_wq(&wq, POLLERR | POLLHUP | POLLNVAL);
                }
            }
            OpenFileKind::PipeRead(pipe_id) => self.close_pipe_endpoint(pipe_id, true),
            OpenFileKind::PipeWrite(pipe_id) => self.close_pipe_endpoint(pipe_id, false),
            OpenFileKind::PipeRdWr(pipe_id) => {
                self.close_pipe_endpoint(pipe_id, true);
                self.close_pipe_endpoint(pipe_id, false);
            }
            OpenFileKind::PtyMaster(_) | OpenFileKind::PtySlave(_) => self.pty_release(&kind),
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

        let tty_ofd = k.alloc_ofd(OpenFileKind::Tty, 0).unwrap_or_default();
        assert_eq!(poll_ofd_events(&k, tty_ofd), POLLOUT | EPOLLWRNORM);
        assert_eq!(fstat_ofd(&k, tty_ofd).map(|s| s.mode & S_IFMT), Ok(S_IFCHR));

        if let Ok((sock_id, _, _)) = k.net.create_socket(1, 1, 0) {
            let sock_ofd = k.alloc_ofd(OpenFileKind::Socket(sock_id), 0).unwrap_or_default();
            assert_eq!(fstat_ofd(&k, sock_ofd).map(|s| s.mode & S_IFMT), Ok(S_IFSOCK));
        }

        if let Ok(chan) = PipeChannel::new(&k.budget, 16) {
            k.pipes.insert(7, chan);
            let r_ofd = k.alloc_ofd(OpenFileKind::PipeRead(7), 0).unwrap_or_default();
            let w_ofd = k.alloc_ofd(OpenFileKind::PipeWrite(7), 1).unwrap_or_default();
            if let Some(fds) = k.proc_fds_mut(1) {
                fds.insert(3, FdEntry { ofd_id: r_ofd, cloexec: false });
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

            let w2 = k.alloc_ofd(OpenFileKind::PipeWrite(7), 1).unwrap_or_default();
            if let Some(pipe) = k.pipes.get_mut(&7) {
                pipe.writers = 1;
            }
            if let Some(fds) = k.proc_fds_mut(1) {
                fds.remove(&3);
            }
            k.release_ofd(r_ofd);
            assert_eq!(poll_ofd_events(&k, w2), POLLERR);
            k.release_ofd(w2);
            assert!(k.pipes.is_empty());
        }
    }
}
