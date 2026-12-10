//! Open file descriptions, per-process FD table helpers, and Open/Closed `FdOps` dispatch.

use std::collections::BTreeMap;
use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    EPOLLRDHUP, EPOLLRDNORM, EPOLLWRNORM, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT, S_IFCHR,
    S_IFIFO, S_IFREG, S_IFSOCK,
};
use wasmos_abi::wire::{DirEntry, KStat};

use crate::budget::BudgetGuard;
use crate::event::{EpollInstance, WaitQueue};
use crate::state::KernelState;
use crate::tty::pty::{PTY_HUNG_UP_EVENTS, PtyPair};
use crate::vfs::{CharDevice, DentryId, DirCursorState, HostNode, Ino, Vfs, pts_stat};

const SYNTHETIC_MTIME_SEC: i64 = 1_700_000_000;

/// Target behind an open [`OpenFileKind::VfsFile`] description (`docs/arch.md` §11.5; M6-04).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VfsFileTarget {
    /// An inode in the overlay/tmpfs inode table, opened via directory entry `dentry`.
    Inode {
        ino: Ino,
        dentry: DentryId,
    },
    /// A synthetic (`/proc`, `/sys`, `/dev`) or host bind-mounted path.
    Path(String),
}

/// Directory listing state held by an open [`OpenFileKind::VfsFile`] directory description.
#[derive(Clone, Debug, Default)]
pub enum DirStream {
    #[default]
    Fresh,
    /// Name-based cursor over an overlay directory inode's `BTreeMap` entries.
    Cursor(DirCursorState),
    /// Snapshot/index cursor for synthetic (`/proc`, `/sys`, `/dev`) and bind-mount directories.
    Snapshot {
        index: usize,
        held: Option<Arc<DirSnapshot>>,
    },
}

/// Size of a process's file descriptor table: Linux's default `fs.nr_open`. No descriptor can be
/// `>=` this, whatever `RLIMIT_NOFILE` says; each open descriptor is charged to the OS budget.
pub const MAX_FD_TABLE_SIZE: i32 = 1 << 20;

/// Open file description stored in the kernel-wide open-file table (so `dup` and
/// `fork` share file offsets and `O_APPEND` / `O_NONBLOCK` status flags).
#[derive(Clone, Debug)]
pub enum OpenFileKind {
    StdinPipe,
    StdoutCapture,
    StderrCapture,
    Tty,
    CharDev(CharDevice),
    /// The master of pseudo-terminal pair `n` (`tty/pty.rs`).
    PtyMaster(u32),
    /// The slave of pair `n`, `/dev/pts/<n>`.
    PtySlave(u32),
    PipeRead(u32),
    PipeWrite(u32),
    PipeRdWr(u32),
    Socket(u64),
    Epoll(u64),
    EventFd(u64),
    SignalFd(u64),
    TimerFd(u64),
    /// An `inotify_init1` instance (`inotify/`).
    Inotify(u64),
    VfsFile {
        target: VfsFileTarget,
        offset: u64,
        dir: DirStream,
    },
}

/// A directory's entries as one `getdents64` pass over an open file description sees them.
#[derive(Debug)]
pub struct DirSnapshot {
    pub entries: Vec<DirEntry>,
    _charge: Option<BudgetGuard>,
}

impl DirSnapshot {
    /// A listing, with the memory-budget charge it holds until dropped.
    #[must_use]
    pub fn new(entries: Vec<DirEntry>, charge: Option<BudgetGuard>) -> Self {
        Self { entries, _charge: charge }
    }
}

impl OpenFileKind {
    #[must_use]
    pub const fn vfs_inode(ino: Ino, dentry: DentryId) -> Self {
        Self::VfsFile {
            target: VfsFileTarget::Inode { ino, dentry },
            offset: 0,
            dir: DirStream::Fresh,
        }
    }

    #[must_use]
    pub const fn vfs_path(path: String) -> Self {
        Self::VfsFile {
            target: VfsFileTarget::Path(path),
            offset: 0,
            dir: DirStream::Fresh,
        }
    }

    /// Target of a `/proc/<pid>/fd/<n>` link to this description, in Linux's notation: the path
    /// of a file (with `" (deleted)"` when unlinked), else `pipe:[id]`, `socket:[id]` or `anon_inode:[kind]`.
    #[must_use]
    pub fn proc_link(&self, vfs: &Vfs) -> String {
        match self {
            Self::VfsFile { target: VfsFileTarget::Inode { dentry, .. }, .. } => {
                vfs.dentry_display_path(*dentry)
            }
            Self::VfsFile { target: VfsFileTarget::Path(path), .. } => path.clone(),
            Self::Tty | Self::CharDev(CharDevice::Tty) => "/dev/pts/0".to_string(),
            Self::CharDev(CharDevice::Null) => "/dev/null".to_string(),
            Self::CharDev(CharDevice::Zero) => "/dev/zero".to_string(),
            Self::CharDev(CharDevice::Full) => "/dev/full".to_string(),
            Self::CharDev(CharDevice::Urandom) => "/dev/urandom".to_string(),
            Self::CharDev(CharDevice::CurrentTty) => "/dev/tty".to_string(),
            Self::CharDev(CharDevice::Ptmx) | Self::PtyMaster(_) => "/dev/ptmx".to_string(),
            Self::CharDev(CharDevice::PtySlave(n)) | Self::PtySlave(n) => format!("/dev/pts/{n}"),
            Self::StdinPipe | Self::StdoutCapture | Self::StderrCapture => "pipe:[0]".to_string(),
            Self::PipeRead(id) | Self::PipeWrite(id) | Self::PipeRdWr(id) => format!("pipe:[{id}]"),
            Self::Socket(id) => format!("socket:[{id}]"),
            Self::Epoll(_) => "anon_inode:[eventpoll]".to_string(),
            Self::EventFd(_) => "anon_inode:[eventfd]".to_string(),
            Self::SignalFd(_) => "anon_inode:[signalfd]".to_string(),
            Self::TimerFd(_) => "anon_inode:[timerfd]".to_string(),
            Self::Inotify(_) => "anon_inode:inotify".to_string(),
        }
    }
}

/// `/proc/<pid>/fd` of a process: each descriptor with the target of its link.
#[must_use]
pub fn proc_fd_links(
    vfs: &Vfs,
    open_files: &BTreeMap<u64, OpenFileDesc>,
    fds: &BTreeMap<i32, FdEntry>,
) -> Vec<(i32, String)> {
    let link = |e: &FdEntry| open_files.get(&e.ofd_id).map(|o| o.proc_link(vfs));
    fds.iter()
        .map(|(&fd, e)| (fd, link(e).unwrap_or_else(|| format!("anon_inode:[{fd}]"))))
        .collect()
}

/// Kernel open file description entry.
#[derive(Clone)]
pub struct OpenFileDesc {
    pub kind: OpenFileKind,
    pub status_flags: i32,
    pub ref_count: u32,
    pub wq: WaitQueue,
    pub pos_owner: Option<i32>,
    pub pos_wq: WaitQueue,
    /// The inode of a bind-mounted file when it was opened (0 if not known), so
    /// `/proc/<pid>/fdinfo` can name it without asking the host.
    pub ino: u64,
    /// The host file or directory a description of a bind-mounted object holds: what its
    /// reads, writes, `fstat` and mappings act on, whatever became of the name it was opened
    /// by (`docs/arch.md` §12.5). `None` for everything else, and for the few bind-mounted
    /// descriptions that only name a path (`O_PATH` of what the host will not open, a
    /// directory made up above a nested mount point).
    pub host: Option<HostNode>,
    /// The name the bind-mounted object was opened by has been removed.
    pub unlinked: bool,
}

impl OpenFileDesc {
    /// [`OpenFileKind::proc_link`], with `" (deleted)"` for a bind-mounted file whose name
    /// is gone.
    #[must_use]
    pub fn proc_link(&self, vfs: &Vfs) -> String {
        let link = self.kind.proc_link(vfs);
        if self.unlinked { format!("{link} (deleted)") } else { link }
    }
}

/// Per-process file descriptor table slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FdEntry {
    pub ofd_id: u64,
    pub cloexec: bool,
}

/// Allocates the lowest unused descriptor number `>= min_fd.max(0)` below `limit.clamp(0, MAX_FD_TABLE_SIZE)`.
pub fn alloc_lowest_fd_below(
    fds: &BTreeMap<i32, FdEntry>,
    min_fd: i32,
    limit: i32,
) -> Result<i32, Errno> {
    let cap = limit.clamp(0, MAX_FD_TABLE_SIZE);
    let mut cand = min_fd.max(0);
    while cand < cap {
        if !fds.contains_key(&cand) {
            return Ok(cand);
        }
        cand = cand.saturating_add(1);
    }
    Err(Errno::Emfile)
}

/// Allocates the lowest unused descriptor number `>= min_fd.max(0)` below [`MAX_FD_TABLE_SIZE`].
pub fn alloc_lowest_fd(fds: &BTreeMap<i32, FdEntry>, min_fd: i32) -> Result<i32, Errno> {
    alloc_lowest_fd_below(fds, min_fd, MAX_FD_TABLE_SIZE)
}

/// Open/Closed capability dispatch over [`OpenFileKind`] for readiness polling and `fstat`.
#[allow(dead_code)]
pub trait FdOps {
    fn poll_events(&self, kernel: &KernelState) -> u32;
    fn fstat(&self, kernel: &KernelState) -> Result<KStat, Errno>;
    fn readable_bytes(&self, kernel: &KernelState) -> Option<usize>;
}

impl FdOps for OpenFileKind {
    fn poll_events(&self, kernel: &KernelState) -> u32 {
        match self {
            Self::Tty | Self::CharDev(CharDevice::Tty) => {
                let mut ev = kernel.console.output_events(false);
                if kernel.tty.can_read_immediately() {
                    ev |= POLLIN | EPOLLRDNORM;
                }
                if kernel.tty.host_eof {
                    ev |= EPOLLRDHUP;
                }
                ev
            }
            Self::PtyMaster(idx) => kernel.ptys.get(*idx).map_or(POLLERR | POLLHUP, PtyPair::master_poll),
            Self::PtySlave(idx) => kernel.ptys.get(*idx).map_or(PTY_HUNG_UP_EVENTS, PtyPair::slave_poll),
            Self::PipeRead(id) => {
                let mut ev = 0_u32;
                if let Some(pipe) = kernel.pipes.get(id) {
                    let has_data = !pipe.buf.is_empty();
                    if has_data {
                        ev |= POLLIN | EPOLLRDNORM;
                    }
                    if pipe.writers == 0 {
                        ev |= POLLIN | EPOLLRDHUP;
                        if !has_data {
                            ev |= POLLHUP;
                        }
                    }
                }
                ev
            }
            Self::PipeWrite(id) => match kernel.pipes.get(id) {
                Some(pipe) if pipe.readers == 0 => POLLERR,
                Some(pipe) if pipe.buf.free_space() > 0 => POLLOUT | EPOLLWRNORM,
                Some(_) => 0,
                None => POLLERR,
            },
            Self::PipeRdWr(id) => {
                let mut ev = 0_u32;
                if let Some(pipe) = kernel.pipes.get(id) {
                    if !pipe.buf.is_empty() {
                        ev |= POLLIN | EPOLLRDNORM;
                    }
                    if pipe.buf.free_space() > 0 {
                        ev |= POLLOUT | EPOLLWRNORM;
                    }
                }
                ev
            }
            Self::StdoutCapture => kernel.console.output_events(false),
            Self::StderrCapture => kernel.console.output_events(true),
            Self::StdinPipe => kernel.console.stdin_events(),
            Self::Socket(sock_id) => kernel.net.poll_socket(*sock_id),
            Self::EventFd(efd_id) => {
                let mut ev = 0_u32;
                if let Some(efd) = kernel.net.eventfds.get(efd_id) {
                    if efd.counter > 0 {
                        ev |= POLLIN | EPOLLRDNORM;
                    }
                    if efd.counter < u64::MAX.saturating_sub(1) {
                        ev |= POLLOUT | EPOLLWRNORM;
                    }
                }
                ev
            }
            Self::Epoll(ep_id) => {
                if kernel
                    .net
                    .epolls
                    .get(ep_id)
                    .is_some_and(EpollInstance::has_potentially_ready)
                {
                    POLLIN | EPOLLRDNORM
                } else {
                    0
                }
            }
            Self::SignalFd(sfd_id) => {
                let Some(sfd) = kernel.sig2.signalfds.get(sfd_id) else {
                    return POLLNVAL;
                };
                let tp = kernel
                    .threads
                    .get(&kernel.current_tid)
                    .map_or(0, |t| t.sig_pending.mask());
                let pp = kernel
                    .processes
                    .get(&kernel.current_pid)
                    .map_or(0, |p| p.sig_pending.mask());
                if ((tp | pp) & sfd.mask) != 0 {
                    POLLIN | EPOLLRDNORM
                } else {
                    0
                }
            }
            Self::TimerFd(tfd_id) => {
                let Some(tfd) = kernel.timer_objs.timerfds.get(tfd_id) else {
                    return POLLNVAL;
                };
                let ready = tfd.expirations > 0
                    || tfd
                        .next_expiry
                        .is_some_and(|dl| kernel.clock.now_instant() >= dl);
                if ready { POLLIN | EPOLLRDNORM } else { 0 }
            }
            Self::Inotify(id) => match kernel.inotify.get(*id) {
                Some(inst) if !inst.is_empty() => POLLIN | EPOLLRDNORM,
                Some(_) => 0,
                None => POLLNVAL,
            },
            Self::CharDev(_) | Self::VfsFile { .. } => {
                POLLIN | POLLOUT | EPOLLRDNORM | EPOLLWRNORM
            }
        }
    }

    fn fstat(&self, kernel: &KernelState) -> Result<KStat, Errno> {
        match self {
            // `/dev/pts/0`'s node, so `ttyname` finds the console by comparing the two.
            Self::Tty | Self::CharDev(CharDevice::Tty) => Ok(KStat::synthetic(
                38,
                S_IFCHR | 0o620,
                0,
                CharDevice::Tty.rdev(),
                SYNTHETIC_MTIME_SEC,
            )),
            Self::PtySlave(idx) | Self::CharDev(CharDevice::PtySlave(idx)) => Ok(pts_stat(*idx)),
            Self::PtyMaster(_) => Ok(KStat::synthetic(44, S_IFCHR | 0o666, 0, CharDevice::Ptmx.rdev(), SYNTHETIC_MTIME_SEC)),
            Self::CharDev(dev) => Ok(KStat::synthetic(
                4,
                S_IFCHR | 0o666,
                0,
                dev.rdev(),
                SYNTHETIC_MTIME_SEC,
            )),
            Self::VfsFile { target: VfsFileTarget::Inode { ino, .. }, .. } => {
                kernel.vfs.stat_inode(*ino)
            }
            Self::VfsFile { target: VfsFileTarget::Path(path), .. } => {
                let view = kernel.build_proc_view();
                kernel.vfs.stat(path, &view)
            }
            Self::Socket(sid) => Ok(KStat::synthetic(
                sid.saturating_add(10_000),
                S_IFSOCK | 0o777,
                0,
                0,
                SYNTHETIC_MTIME_SEC,
            )),
            Self::Epoll(eid) | Self::EventFd(eid) | Self::SignalFd(eid) | Self::TimerFd(eid) | Self::Inotify(eid) => Ok(KStat::synthetic(
                eid.saturating_add(20_000),
                S_IFREG | 0o600,
                0,
                0,
                SYNTHETIC_MTIME_SEC,
            )),
            Self::StdinPipe
            | Self::StdoutCapture
            | Self::StderrCapture
            | Self::PipeRead(_)
            | Self::PipeWrite(_)
            | Self::PipeRdWr(_) => Ok(KStat::synthetic(
                5,
                S_IFIFO | 0o600,
                0,
                0,
                SYNTHETIC_MTIME_SEC,
            )),
        }
    }

    fn readable_bytes(&self, kernel: &KernelState) -> Option<usize> {
        match self {
            Self::Tty | Self::CharDev(CharDevice::Tty) => Some(kernel.tty.readable_len()),
            Self::PtyMaster(idx) => Some(kernel.ptys.get(*idx).map_or(0, PtyPair::master_readable_len)),
            Self::PtySlave(idx) => Some(kernel.ptys.get(*idx).map_or(0, |p| p.term.readable_len())),
            Self::PipeRead(id) | Self::PipeRdWr(id) => {
                Some(kernel.pipes.get(id).map_or(0, |p| p.buf.len()))
            }
            Self::Socket(sid) => Some(kernel.net.readable_len(*sid)),
            Self::SignalFd(sfd_id) => kernel.sig2.signalfds.get(sfd_id).map(|sfd| {
                let tp = kernel
                    .threads
                    .get(&kernel.current_tid)
                    .map_or(0, |t| t.sig_pending.mask());
                let pp = kernel
                    .processes
                    .get(&kernel.current_pid)
                    .map_or(0, |p| p.sig_pending.mask());
                if ((tp | pp) & sfd.mask) != 0 {
                    wasmos_abi::signal::SigInfo::BYTES
                } else {
                    0
                }
            }),
            Self::TimerFd(tfd_id) => kernel.timer_objs.timerfds.get(tfd_id).map(|tfd| {
                let ready = tfd.expirations > 0
                    || tfd
                        .next_expiry
                        .is_some_and(|dl| kernel.clock.now_instant() >= dl);
                if ready { 8 } else { 0 }
            }),
            Self::StdinPipe => Some(kernel.console.stdin_readable()),
            Self::Inotify(id) => kernel.inotify.get(*id).map(crate::inotify::Instance::readable_bytes),
            _ => None,
        }
    }
}

/// Computes current readiness mask (`POLL*` / `EPOLL*`) for `ofd_id`.
#[allow(dead_code)]
pub fn poll_ofd_events(kernel: &KernelState, ofd_id: u64) -> u32 {
    kernel
        .open_files
        .get(&ofd_id)
        .map_or(POLLNVAL, |ofd| ofd.kind.poll_events(kernel))
}

/// Computes `pollfd.revents` for `fd` on the active process without arming background notifiers.
#[allow(dead_code)]
pub fn poll_fd_revents(kernel: &KernelState, fd: i32, events: i16) -> i16 {
    if fd < 0 {
        return 0;
    }
    let Ok(p) = kernel.active_proc() else {
        return i16::try_from(POLLNVAL).unwrap_or(0);
    };
    let Some(entry) = p.fds.get(&fd) else {
        return i16::try_from(POLLNVAL).unwrap_or(0);
    };
    let req_u32 = u32::from(u16::from_ne_bytes(events.to_ne_bytes()));
    let avail = poll_ofd_events(kernel, entry.ofd_id);
    let masked = (avail & (req_u32 | POLLERR | POLLHUP | POLLNVAL)) & 0xffff;
    u16::try_from(masked).map_or(0, |bits| i16::from_ne_bytes(bits.to_ne_bytes()))
}

/// Synthesizes or queries [`KStat`] metadata for open file description `ofd_id`.
#[allow(dead_code)]
pub fn fstat_ofd(kernel: &KernelState, ofd_id: u64) -> Result<KStat, Errno> {
    let kind = kernel
        .open_files
        .get(&ofd_id)
        .ok_or(Errno::Ebadf)?
        .kind
        .clone();
    kind.fstat(kernel)
}

/// Synthesizes or queries [`KStat`] metadata for descriptor `fd` of the active process.
#[allow(dead_code)]
pub fn fstat_fd(kernel: &KernelState, fd: i32) -> Result<KStat, Errno> {
    let ofd_id = kernel
        .active_proc()?
        .fds
        .get(&fd)
        .ok_or(Errno::Ebadf)?
        .ofd_id;
    fstat_ofd(kernel, ofd_id)
}
