//! Engine-free OS kernel state structures (`KernelState`, `ProcessEntry`, `ThreadEntry`).
//!
//! Holds all process, thread, descriptor, pipe, futex, signal, VFS, TTY, network, and
//! scheduling state with zero dependency on Wasmtime types (`docs/arch.md` §3.2, §5.1).

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::Instant;

use tokio::sync::mpsc;
use wasmos_abi::Errno;

use crate::budget::{BudgetedVec, MemoryBudget};
use crate::dylink::DlopenRequest;
use crate::entropy::Entropy;
use crate::net::{
    EPOLLRDHUP, EPOLLRDNORM, NetSubsystem, POLLERR, POLLHUP, POLLIN, POLLOUT, WaitQueue,
};
use crate::signal::{
    DefaultSignalAction, KSigAction, SA_RESTART, SIG_DFL, SIG_IGN, SIGCHLD, SIGCONT, SIGKILL,
    SIGSTOP, SignalActions, SignalsV2, default_action, sig_bit,
};
use crate::tty::{Tty, WinSize};
use crate::vfs::{CharDevice, ProcEntrySnapshot, ProcView, Vfs};

/// Open file description stored in the kernel-wide open-file table (so `dup` and
/// `fork` share file offsets and `O_APPEND` / `O_NONBLOCK` status flags).
#[derive(Clone, Debug)]
pub(crate) enum OpenFileKind {
    StdinPipe,
    StdoutCapture,
    StderrCapture,
    Tty,
    CharDev(CharDevice),
    PipeRead(u32),
    PipeWrite(u32),
    Socket(u64),
    Epoll(u64),
    EventFd(u64),
    VfsFile {
        path: String,
        offset: u64,
        dir_index: usize,
    },
}

#[derive(Clone)]
pub(crate) struct OpenFileDesc {
    pub(crate) kind: OpenFileKind,
    pub(crate) status_flags: i32,
    pub(crate) ref_count: u32,
    pub(crate) wq: WaitQueue,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct FdEntry {
    pub(crate) ofd_id: u64,
    pub(crate) cloexec: bool,
}

pub(crate) const PIPE_CAPACITY_BYTES: usize = 65_536;

/// Bounded ring buffer backed by a fixed [`BudgetedVec`] allocation.
pub(crate) struct PipeRingBuf {
    buf: BudgetedVec,
    head: usize,
    len: usize,
}

impl PipeRingBuf {
    pub(crate) fn new(budget: &Arc<MemoryBudget>, cap: usize) -> Result<Self, Errno> {
        Ok(Self {
            buf: budget.alloc_zeroed_vec(cap)?,
            head: 0,
            len: 0,
        })
    }

    pub(crate) fn capacity(&self) -> usize {
        self.buf.len()
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(crate) fn free_space(&self) -> usize {
        self.capacity().saturating_sub(self.len)
    }

    pub(crate) fn write(&mut self, src: &[u8]) -> usize {
        let cap = self.capacity();
        let to_write = src.len().min(self.free_space());
        if to_write == 0 || cap == 0 {
            return 0;
        }
        let tail = self
            .head
            .saturating_add(self.len)
            .checked_rem(cap)
            .unwrap_or(0);
        let first = to_write.min(cap.saturating_sub(tail));
        let second = to_write.saturating_sub(first);
        if let (Some(s), Some(d)) = (
            src.get(..first),
            self.buf
                .as_mut_slice()
                .get_mut(tail..tail.saturating_add(first)),
        ) {
            d.copy_from_slice(s);
        }
        if second > 0 {
            if let (Some(s), Some(d)) = (
                src.get(first..to_write),
                self.buf.as_mut_slice().get_mut(..second),
            ) {
                d.copy_from_slice(s);
            }
        }
        self.len = self.len.saturating_add(to_write);
        to_write
    }

    pub(crate) fn read(&mut self, max_len: usize) -> Vec<u8> {
        let cap = self.capacity();
        let to_read = self.len.min(max_len);
        let mut out = Vec::with_capacity(to_read);
        if to_read == 0 || cap == 0 {
            return out;
        }
        let first = to_read.min(cap.saturating_sub(self.head));
        let second = to_read.saturating_sub(first);
        if let Some(s) = self
            .buf
            .as_slice()
            .get(self.head..self.head.saturating_add(first))
        {
            out.extend_from_slice(s);
        }
        if second > 0 {
            if let Some(s) = self.buf.as_slice().get(..second) {
                out.extend_from_slice(s);
            }
        }
        self.head = self
            .head
            .saturating_add(to_read)
            .checked_rem(cap)
            .unwrap_or(0);
        self.len = self.len.saturating_sub(to_read);
        out
    }
}

pub(crate) struct PipeChannel {
    pub(crate) buf: PipeRingBuf,
    pub(crate) readers: u32,
    pub(crate) writers: u32,
    pub(crate) read_wq: WaitQueue,
    pub(crate) write_wq: WaitQueue,
}

pub(crate) type FutexKey = (u64, u64);

#[derive(Clone, Copy, Debug)]
pub(crate) struct FutexWaiter {
    pub(crate) tid: i32,
    pub(crate) key: FutexKey,
    pub(crate) bitset: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WaitReason {
    TtyRead,
    PipeRead(u32),
    PipeWrite(u32),
    NetIo,
    WaitChild,
    Sleep(Instant),
    Poll { deadline: Option<Instant> },
    Futex { key: FutexKey, deadline: Option<Instant> },
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ThreadCloneRequest {
    pub(crate) child_tid: i32,
    pub(crate) sp: u64,
    pub(crate) boot_ptr: i64,
    pub(crate) clear_child_tid: u64,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ForkRequest {
    pub(crate) parent_tid_ptr: Option<u64>,
    pub(crate) child_tid_ptr: Option<u64>,
    pub(crate) clear_child_tid: u64,
}

/// Engine-free image specification prepared by `execve` or `SYS_spawn`.
pub(crate) struct ExecRequest {
    pub(crate) exe_path: String,
    pub(crate) wasm_bytes: Arc<[u8]>,
    pub(crate) argv: Vec<String>,
    pub(crate) env: Vec<String>,
}

/// A `SYS_spawn` whose checks have passed (`docs/abi.md` section 9). The file actions have
/// already run on `fds` and `cwd`; what is left needs the scheduler: loading the image.
pub(crate) struct SpawnRequest {
    pub(crate) image: ExecRequest,
    /// The child's descriptor table. It holds references on its open file descriptions,
    /// which must be released if the image fails to load.
    pub(crate) fds: BTreeMap<i32, FdEntry>,
    pub(crate) cwd: String,
    pub(crate) umask: u32,
    pub(crate) sig_actions: SignalActions,
    pub(crate) sig_blocked: u64,
    pub(crate) pgid: SpawnPgid,
    pub(crate) sid: SpawnSid,
}

/// The child's process group: an existing one, or a new one whose id is the child's pid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SpawnPgid {
    Group(i32),
    Own,
}

/// The child's session: the parent's, or a new one led by the child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SpawnSid {
    Session(i32),
    New,
}

pub(crate) struct ZombieChild {
    pub(crate) ppid: i32,
    pub(crate) pgid: i32,
    pub(crate) wait_status: i32,
}

#[derive(Clone)]
pub(crate) struct SharedMmap {
    pub(crate) len: u64,
    pub(crate) path: String,
    pub(crate) offset: u64,
}

/// Kernel-side thread descriptor (`docs/arch.md` §3.2). Contains zero Wasmtime handles.
pub(crate) struct ThreadEntry {
    pub(crate) tid: i32,
    pub(crate) pid: i32,
    pub(crate) kb_addr: u64,
    pub(crate) frame_buf_addr: Option<u64>,
    pub(crate) extra_tls_vma: Option<(u64, u64)>,
    pub(crate) sig_blocked: u64,
    pub(crate) sig_pending: u64,
    pub(crate) clear_child_tid: u64,
    pub(crate) robust_list_head: u64,
    pub(crate) wait_reason: Option<WaitReason>,
    pub(crate) thread_exit_code: Option<i32>,
    pub(crate) fork_requested: Option<ForkRequest>,
    pub(crate) clone_thread_requested: Option<ThreadCloneRequest>,
    pub(crate) dlopen_requested: Option<DlopenRequest>,
    pub(crate) dlopen_result: Option<i64>,
    pub(crate) spawn_requested: Option<SpawnRequest>,
    pub(crate) spawn_result: Option<i64>,
}

/// Kernel-side process descriptor (`docs/arch.md` §3.2). Contains zero Wasmtime handles.
pub(crate) struct ProcessEntry {
    pub(crate) pid: i32,
    pub(crate) ppid: i32,
    pub(crate) pgid: i32,
    pub(crate) sid: i32,
    pub(crate) exe_path: String,
    pub(crate) argv: Vec<String>,
    pub(crate) env: Vec<String>,
    pub(crate) wasm_bytes: Arc<[u8]>,
    pub(crate) is_dynamic: bool,
    pub(crate) mem_id: u64,
    pub(crate) brk_pos: u64,
    pub(crate) free_vmas: BTreeMap<u64, u64>,
    pub(crate) mmap_tails: BTreeMap<u64, (u64, u64)>,
    pub(crate) shared_mmaps: BTreeMap<u64, SharedMmap>,
    pub(crate) fds: BTreeMap<i32, FdEntry>,
    pub(crate) cwd: String,
    pub(crate) umask: u32,
    pub(crate) sig_actions: SignalActions,
    pub(crate) sig_pending: u64,
    pub(crate) stopped: bool,
    pub(crate) stop_report: Option<u8>,
    pub(crate) continue_report: bool,
    pub(crate) threads: Vec<i32>,
    pub(crate) group_exit_status: Option<i32>,
    pub(crate) exec_requested: Option<ExecRequest>,
}

/// Engine-free OS kernel state (`docs/arch.md` §3.2, §5.1).
pub(crate) struct KernelState {
    pub(crate) budget: Arc<MemoryBudget>,
    pub(crate) boot_instant: Instant,
    pub(crate) vfs: Vfs,
    pub(crate) tty: Tty,
    pub(crate) tty_wq: WaitQueue,
    pub(crate) net: NetSubsystem,
    pub(crate) bin_bytes: BTreeMap<String, Arc<[u8]>>,
    pub(crate) current_pid: i32,
    pub(crate) current_tid: i32,
    pub(crate) next_pid: i32,
    pub(crate) next_mem_id: u64,
    pub(crate) next_pipe_id: u32,
    pub(crate) next_ofd_id: u64,
    pub(crate) open_files: BTreeMap<u64, OpenFileDesc>,
    pub(crate) processes: BTreeMap<i32, ProcessEntry>,
    pub(crate) threads: BTreeMap<i32, ThreadEntry>,
    pub(crate) futex_waiters: VecDeque<FutexWaiter>,
    pub(crate) zombies: BTreeMap<i32, ZombieChild>,
    pub(crate) pipes: BTreeMap<u32, PipeChannel>,
    pub(crate) run_queue: VecDeque<i32>,
    pub(crate) stdin_data: Vec<u8>,
    pub(crate) stdin_pos: usize,
    pub(crate) stdout_buf: BudgetedVec,
    pub(crate) stderr_buf: BudgetedVec,
    pub(crate) live_out_tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    pub(crate) entropy: Arc<dyn Entropy>,
    pub(crate) sig2: SignalsV2,
}

impl KernelState {
    pub(crate) fn alloc_task_id(&mut self) -> i32 {
        let id = self.next_pid;
        self.next_pid = self.next_pid.saturating_add(1);
        id
    }

    pub(crate) fn alloc_mem_id(&mut self) -> u64 {
        let id = self.next_mem_id;
        self.next_mem_id = self.next_mem_id.saturating_add(1);
        id
    }

    pub(crate) fn active_proc(&self) -> Result<&ProcessEntry, Errno> {
        self.processes.get(&self.current_pid).ok_or(Errno::Esrch)
    }

    pub(crate) fn active_proc_mut(&mut self) -> Result<&mut ProcessEntry, Errno> {
        self.processes
            .get_mut(&self.current_pid)
            .ok_or(Errno::Esrch)
    }

    pub(crate) fn active_thread(&self) -> Result<&ThreadEntry, Errno> {
        self.threads.get(&self.current_tid).ok_or(Errno::Esrch)
    }

    pub(crate) fn active_thread_mut(&mut self) -> Result<&mut ThreadEntry, Errno> {
        self.threads
            .get_mut(&self.current_tid)
            .ok_or(Errno::Esrch)
    }

    pub(crate) fn set_active_wait(&mut self, reason: WaitReason) {
        if let Ok(t) = self.active_thread_mut() {
            t.wait_reason = Some(reason);
        }
    }

    pub(crate) fn alloc_ofd(&mut self, kind: OpenFileKind, status_flags: i32) -> u64 {
        let wq = match &kind {
            OpenFileKind::Tty | OpenFileKind::CharDev(CharDevice::Tty) => self.tty_wq.clone(),
            OpenFileKind::PipeRead(pid) => self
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
            },
        );
        id
    }

    pub(crate) fn retain_ofd(&mut self, ofd_id: u64) {
        if let Some(ofd) = self.open_files.get_mut(&ofd_id) {
            ofd.ref_count = ofd.ref_count.saturating_add(1);
        }
    }

    pub(crate) fn release_fd_table(&mut self, fds: BTreeMap<i32, FdEntry>) {
        for entry in fds.into_values() {
            self.release_ofd(entry.ofd_id);
        }
    }

    pub(crate) fn release_ofd(&mut self, ofd_id: u64) {
        let mut closed_pipe_read = None;
        let mut closed_pipe_write = None;
        let mut closed_unlinked_path = None;
        let mut closed_socket = None;
        let mut closed_epoll = None;
        let mut closed_eventfd = None;
        if let Some(ofd) = self.open_files.get_mut(&ofd_id) {
            ofd.ref_count = ofd.ref_count.saturating_sub(1);
            if ofd.ref_count == 0 {
                match &ofd.kind {
                    OpenFileKind::PipeRead(pipe_id) => {
                        closed_pipe_read = Some(*pipe_id);
                    }
                    OpenFileKind::PipeWrite(pipe_id) => {
                        closed_pipe_write = Some(*pipe_id);
                    }
                    OpenFileKind::Socket(sock_id) => {
                        closed_socket = Some(*sock_id);
                    }
                    OpenFileKind::Epoll(ep_id) => {
                        closed_epoll = Some(*ep_id);
                    }
                    OpenFileKind::EventFd(efd_id) => {
                        closed_eventfd = Some(*efd_id);
                    }
                    OpenFileKind::VfsFile { path, .. } if path.starts_with("/.unlinked/") => {
                        closed_unlinked_path = Some(path.clone());
                    }
                    _ => {}
                }
                self.open_files.remove(&ofd_id);
            }
        }
        // Auto-remove closed open file description from any `epoll` instances.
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
        if let Some(sock_id) = closed_socket {
            let orphaned_ofds = self.net.close_socket(sock_id);
            for orphan in orphaned_ofds {
                self.release_ofd(orphan);
            }
            self.wake_matching(|r| matches!(r, WaitReason::NetIo | WaitReason::Poll { .. }));
        }
        if let Some(ep_id) = closed_epoll {
            if let Some(ep) = self.net.epolls.remove(&ep_id) {
                for (&k, reg) in &ep.regs {
                    reg.wait_queue.unsubscribe(ep_id, k);
                }
            }
        }
        if let Some(efd_id) = closed_eventfd {
            self.net.eventfds.remove(&efd_id);
        }
        if let Some(unlinked_path) = closed_unlinked_path {
            let still_open = self.open_files.values().any(|o| {
                o.ref_count > 0
                    && matches!(&o.kind, OpenFileKind::VfsFile { path, .. } if path == &unlinked_path)
            });
            if !still_open {
                self.vfs.purge_unlinked(&unlinked_path);
            }
        }
        if let Some(pipe_id) = closed_pipe_read {
            let mut w_wq = None;
            let mut remove_pipe = false;
            if let Some(pipe) = self.pipes.get_mut(&pipe_id) {
                pipe.readers = pipe.readers.saturating_sub(1);
                if pipe.readers == 0 {
                    w_wq = Some(pipe.write_wq.clone());
                }
                remove_pipe = pipe.readers == 0 && pipe.writers == 0;
            }
            if remove_pipe {
                self.pipes.remove(&pipe_id);
            }
            if let Some(wq) = w_wq {
                wq.notify(POLLERR | POLLHUP | POLLOUT);
            }
            self.wake_matching(|r| {
                matches!(r, WaitReason::PipeWrite(id) if id == pipe_id)
                    || matches!(r, WaitReason::Poll { .. })
            });
        }
        if let Some(pipe_id) = closed_pipe_write {
            let mut r_wq = None;
            let mut remove_pipe = false;
            if let Some(pipe) = self.pipes.get_mut(&pipe_id) {
                pipe.writers = pipe.writers.saturating_sub(1);
                if pipe.writers == 0 {
                    r_wq = Some(pipe.read_wq.clone());
                }
                remove_pipe = pipe.readers == 0 && pipe.writers == 0;
            }
            if remove_pipe {
                self.pipes.remove(&pipe_id);
            }
            if let Some(wq) = r_wq {
                wq.notify(POLLIN | POLLHUP | EPOLLRDHUP);
            }
            self.wake_matching(|r| {
                matches!(r, WaitReason::PipeRead(id) if id == pipe_id)
                    || matches!(r, WaitReason::Poll { .. })
            });
        }
    }

    pub(crate) fn enqueue_runnable(&mut self, tid: i32) {
        if !self.run_queue.contains(&tid) {
            self.run_queue.push_back(tid);
        }
    }

    pub(crate) fn wake_matching(&mut self, pred: impl Fn(WaitReason) -> bool) {
        let mut to_wake = Vec::new();
        for (&tid, thread_entry) in &mut self.threads {
            let is_stopped = self
                .processes
                .get(&thread_entry.pid)
                .is_none_or(|p| p.stopped);
            if is_stopped {
                continue;
            }
            if let Some(reason) = thread_entry.wait_reason {
                if pred(reason) {
                    thread_entry.wait_reason = None;
                    to_wake.push(tid);
                }
            }
        }
        for tid in to_wake {
            self.enqueue_runnable(tid);
        }
    }

    pub(crate) fn futex_wake(&mut self, key: FutexKey, bitset: u32, max_wake: u32) -> u32 {
        if max_wake == 0 || bitset == 0 {
            return 0;
        }
        let mut woken = 0_u32;
        let mut remaining = VecDeque::with_capacity(self.futex_waiters.len());
        let mut woken_tids = Vec::new();
        while let Some(w) = self.futex_waiters.pop_front() {
            if woken < max_wake && w.key == key && (w.bitset & bitset) != 0 {
                woken = woken.saturating_add(1);
                woken_tids.push(w.tid);
            } else {
                remaining.push_back(w);
            }
        }
        self.futex_waiters = remaining;
        for tid in woken_tids {
            let mut can_enqueue = false;
            if let Some(t) = self.threads.get_mut(&tid) {
                t.wait_reason = None;
                can_enqueue = self.processes.get(&t.pid).is_some_and(|p| !p.stopped);
            }
            if can_enqueue {
                self.enqueue_runnable(tid);
            }
        }
        woken
    }

    pub(crate) fn futex_requeue(&mut self, from: FutexKey, to: FutexKey, max_move: u32) -> u32 {
        if max_move == 0 || from == to {
            return 0;
        }
        let mut moved = 0_u32;
        for w in &mut self.futex_waiters {
            if moved >= max_move {
                break;
            }
            if w.key == from {
                w.key = to;
                moved = moved.saturating_add(1);
                if let Some(t) = self.threads.get_mut(&w.tid) {
                    if let Some(WaitReason::Futex { deadline, .. }) = t.wait_reason {
                        t.wait_reason = Some(WaitReason::Futex { key: to, deadline });
                    }
                }
            }
        }
        moved
    }

    pub(crate) fn send_signal_to_pid(&mut self, pid: i32, sig: u8) {
        if sig == 0 || sig > 64 {
            return;
        }
        let mut wake_parent = None;
        let mut tids_to_wake = Vec::new();
        if let Some(p) = self.processes.get_mut(&pid) {
            if sig == SIGCONT {
                p.stopped = false;
                p.continue_report = true;
                p.sig_pending &= !(sig_bit(SIGSTOP)
                    | sig_bit(crate::signal::SIGTSTP)
                    | sig_bit(crate::signal::SIGTTIN)
                    | sig_bit(crate::signal::SIGTTOU));
                for &tid in &p.threads {
                    if self
                        .threads
                        .get(&tid)
                        .is_some_and(|t| t.wait_reason.is_none())
                    {
                        tids_to_wake.push(tid);
                    }
                }
                wake_parent = Some(p.ppid);
            }
            let act = p.sig_actions.get(sig).unwrap_or_default();
            let ignored = act.handler == SIG_IGN
                || (act.handler == SIG_DFL && default_action(sig) == DefaultSignalAction::Ignore);
            if !ignored {
                p.sig_pending |= sig_bit(sig);
                for &tid in &p.threads {
                    let unmasked = self.threads.get(&tid).is_some_and(|t| {
                        (t.sig_blocked & sig_bit(sig)) == 0 || sig == SIGKILL || sig == SIGSTOP
                    });
                    if unmasked {
                        tids_to_wake.push(tid);
                        break;
                    }
                }
            }
        }
        for tid in tids_to_wake {
            if let Some(t) = self.threads.get_mut(&tid) {
                t.wait_reason = None;
            }
            self.enqueue_runnable(tid);
        }
        if let Some(ppid) = wake_parent {
            self.wake_wait4_parent(ppid);
        }
    }

    pub(crate) fn send_signal_to_tid(&mut self, tid: i32, sig: u8) {
        if sig == 0 || sig > 64 {
            return;
        }
        let Some(pid) = self.threads.get(&tid).map(|t| t.pid) else {
            return;
        };
        let mut wake_parent = None;
        let mut ignored = false;
        if let Some(p) = self.processes.get_mut(&pid) {
            if sig == SIGCONT {
                p.stopped = false;
                p.continue_report = true;
                p.sig_pending &= !(sig_bit(SIGSTOP)
                    | sig_bit(crate::signal::SIGTSTP)
                    | sig_bit(crate::signal::SIGTTIN)
                    | sig_bit(crate::signal::SIGTTOU));
                wake_parent = Some(p.ppid);
            }
            let act = p.sig_actions.get(sig).unwrap_or_default();
            ignored = act.handler == SIG_IGN
                || (act.handler == SIG_DFL && default_action(sig) == DefaultSignalAction::Ignore);
        }
        let mut should_wake = sig == SIGCONT;
        if !ignored {
            if let Some(t) = self.threads.get_mut(&tid) {
                t.sig_pending |= sig_bit(sig);
                if (t.sig_blocked & sig_bit(sig)) == 0 || sig == SIGKILL || sig == SIGSTOP {
                    t.wait_reason = None;
                    should_wake = true;
                }
            }
        }
        if should_wake {
            self.enqueue_runnable(tid);
        }
        if let Some(ppid) = wake_parent {
            self.wake_wait4_parent(ppid);
        }
    }

    pub(crate) fn send_signal_to_pgid(&mut self, pgid: i32, sig: u8) {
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

    pub(crate) fn wake_wait4_parent(&mut self, ppid: i32) {
        let mut tids_to_wake = Vec::new();
        if let Some(parent) = self.processes.get_mut(&ppid) {
            let chld_act = parent.sig_actions.get(SIGCHLD).unwrap_or_default();
            if chld_act.handler >= 2 {
                parent.sig_pending |= sig_bit(SIGCHLD);
            }
            for &tid in &parent.threads {
                if self.threads.get(&tid).is_some_and(|t| {
                    matches!(
                        t.wait_reason,
                        Some(WaitReason::WaitChild | WaitReason::Poll { .. })
                    ) || (chld_act.handler >= 2 && (t.sig_blocked & sig_bit(SIGCHLD)) == 0)
                }) {
                    tids_to_wake.push(tid);
                }
            }
        }
        for tid in tids_to_wake {
            if let Some(t) = self.threads.get_mut(&tid) {
                t.wait_reason = None;
            }
            self.enqueue_runnable(tid);
        }
    }

    /// The signals `pid` has a user-space handler for, as a bit set.
    pub(crate) fn caught_mask(&self, pid: i32) -> u64 {
        let Some(p) = self.processes.get(&pid) else {
            return 0;
        };
        let mut mask = 0_u64;
        for sig in 1..=64_u8 {
            if p.sig_actions
                .get(sig)
                .is_some_and(|act| act.handler > SIG_IGN)
            {
                mask |= sig_bit(sig);
            }
        }
        mask
    }

    /// Handled signals that could be delivered to `tid` right now.
    pub(crate) fn deliverable_signals(&self, pid: i32, tid: i32) -> u64 {
        let caught = self.caught_mask(pid);
        if caught == 0 {
            return 0;
        }
        let (thread_pending, blocked) = self
            .threads
            .get(&tid)
            .map_or((0, 0), |t| (t.sig_pending, t.sig_blocked));
        let process_pending = self.processes.get(&pid).map_or(0, |p| p.sig_pending);
        (thread_pending | process_pending) & !blocked & caught
    }

    pub(crate) fn signal_action(&self, pid: i32, sig: u8) -> KSigAction {
        self.processes
            .get(&pid)
            .and_then(|p| p.sig_actions.get(sig))
            .unwrap_or_default()
    }

    /// Decides whether a deliverable handled signal interrupts the active blocking wait,
    /// recording `SA_RESTART` on `self.sig2` when applicable (`docs/abi.md` §5.5).
    pub(crate) fn interrupts_wait(&mut self, in_blocking_wait: bool, always_interrupt: bool) -> bool {
        let (pid, tid) = (self.current_pid, self.current_tid);
        let set = self.deliverable_signals(pid, tid);
        if set == 0 || !in_blocking_wait {
            return false;
        }
        let first = u8::try_from(set.trailing_zeros().saturating_add(1)).unwrap_or(0);
        let restartable =
            !always_interrupt && (self.signal_action(pid, first).flags & SA_RESTART) != 0;
        if restartable {
            self.sig2.restart.insert(tid);
        } else {
            self.sig2.restart.remove(&tid);
        }
        true
    }

    pub(crate) fn stash_suspend_mask(&mut self, original: u64) {
        let tid = self.current_tid;
        self.sig2.suspend_saved.insert(tid, original);
    }

    pub(crate) fn build_proc_view(&self) -> ProcView {
        let mut procs = BTreeMap::new();
        for (&pid, p) in &self.processes {
            let any_running = p
                .threads
                .iter()
                .any(|tid| self.threads.get(tid).is_some_and(|t| t.wait_reason.is_none()));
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
                    vm_size_bytes: p.brk_pos.max(65_536),
                    num_threads: p.threads.len().max(1),
                    fds: p.fds.keys().copied().collect(),
                },
            );
        }
        ProcView {
            current_pid: self.current_pid,
            mem_total_bytes: self.budget.limit(),
            mem_used_bytes: self.budget.used(),
            uptime_secs: self.boot_instant.elapsed().as_secs(),
            procs,
        }
    }

    pub(crate) fn emit_live_output(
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

    pub(crate) fn apply_tty_input(&mut self, bytes: &[u8]) {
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
            self.tty_wq.notify(POLLIN | EPOLLRDNORM);
            self.wake_matching(|r| matches!(r, WaitReason::TtyRead | WaitReason::Poll { .. }));
        }
    }

    pub(crate) fn apply_tty_resize(&mut self, ws: WinSize) {
        if let Some((pgid, sig)) = self.tty.set_winsize(ws) {
            self.send_signal_to_pgid(pgid, sig);
        }
    }

    pub(crate) fn apply_tty_eof(&mut self) {
        self.tty.host_eof = true;
        self.tty_wq.notify(POLLIN | POLLHUP | EPOLLRDHUP);
        self.wake_matching(|r| matches!(r, WaitReason::TtyRead | WaitReason::Poll { .. }));
    }

    pub(crate) fn generate_random_bytes(&self, n: usize) -> Result<Vec<u8>, Errno> {
        let mut out = vec![0_u8; n];
        self.entropy.fill_bytes(&mut out)?;
        Ok(out)
    }
}

pub(crate) fn insert_free_vma(free_vmas: &mut BTreeMap<u64, u64>, start: u64, len: u64) {
    if len == 0 {
        return;
    }
    let mut new_start = start;
    let mut new_end = start.saturating_add(len);

    if let Some((&prev_start, &prev_len)) = free_vmas.range(..=start).next_back() {
        let prev_end = prev_start.saturating_add(prev_len);
        if prev_end >= new_start {
            new_start = prev_start;
            if prev_end > new_end {
                new_end = prev_end;
            }
            free_vmas.remove(&prev_start);
        }
    }

    loop {
        let next_opt = free_vmas
            .range(new_start..)
            .next()
            .map(|(&s, &l)| (s, l));
        let Some((next_start, next_len)) = next_opt else {
            break;
        };
        if next_start > new_end {
            break;
        };
        let next_end = next_start.saturating_add(next_len);
        if next_end > new_end {
            new_end = next_end;
        }
        free_vmas.remove(&next_start);
    }

    let merged_len = new_end.saturating_sub(new_start);
    if merged_len > 0 {
        free_vmas.insert(new_start, merged_len);
    }
}

pub(crate) fn take_free_vma(free_vmas: &mut BTreeMap<u64, u64>, needed: u64) -> Option<u64> {
    if needed == 0 {
        return None;
    }
    let (start, avail) = free_vmas
        .iter()
        .find(|(_, &avail)| avail >= needed)
        .map(|(&s, &l)| (s, l))?;
    free_vmas.remove(&start);
    let rem = avail.saturating_sub(needed);
    if rem > 0 {
        free_vmas.insert(start.saturating_add(needed), rem);
    }
    Some(start)
}

pub(crate) fn remove_free_vma_range(free_vmas: &mut BTreeMap<u64, u64>, start: u64, len: u64) {
    if len == 0 {
        return;
    }
    let end = start.saturating_add(len);
    if let Some((&prev_start, &prev_len)) = free_vmas.range(..start).next_back() {
        let prev_end = prev_start.saturating_add(prev_len);
        if prev_end > start {
            free_vmas.remove(&prev_start);
            let left_len = start.saturating_sub(prev_start);
            if left_len > 0 {
                free_vmas.insert(prev_start, left_len);
            }
            if prev_end > end {
                free_vmas.insert(end, prev_end.saturating_sub(end));
            }
        }
    }
    loop {
        let next_opt = free_vmas
            .range(start..)
            .next()
            .map(|(&s, &l)| (s, l));
        let Some((next_start, next_len)) = next_opt else {
            break;
        };
        if next_start >= end {
            break;
        }
        free_vmas.remove(&next_start);
        let next_end = next_start.saturating_add(next_len);
        if next_end > end {
            free_vmas.insert(end, next_end.saturating_sub(end));
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, VecDeque};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Instant;

    use tokio::sync::mpsc;

    use super::{
        FdEntry, FutexWaiter, KernelState, OpenFileKind, PIPE_CAPACITY_BYTES, PipeChannel,
        PipeRingBuf, ProcessEntry, ThreadEntry, WaitReason,
    };
    use crate::budget::{BudgetedVec, MemoryBudget};
    use crate::entropy::DeterministicEntropy;
    use crate::net::{NetSubsystem, NetworkConfig, WaitQueue};
    use crate::signal::{KSigAction, SA_RESTART, SIGUSR1, SignalActions, SignalsV2, sig_bit};
    use crate::tty::Tty;
    use crate::vfs::{BaseImage, Vfs};

    fn test_kernel_state() -> KernelState {
        let budget = MemoryBudget::new(16 << 20);
        let (net_tx, _net_rx) = mpsc::unbounded_channel();
        KernelState {
            budget: Arc::clone(&budget),
            boot_instant: Instant::now(),
            vfs: Vfs::from_base_image(&BaseImage::new(), Arc::clone(&budget)),
            tty: Tty::new(false, false),
            tty_wq: WaitQueue::new(),
            net: NetSubsystem::new(NetworkConfig::default(), Arc::clone(&budget), net_tx),
            bin_bytes: BTreeMap::new(),
            current_pid: 1,
            current_tid: 1,
            next_pid: 2,
            next_mem_id: 2,
            next_pipe_id: 1,
            next_ofd_id: 1,
            open_files: BTreeMap::new(),
            processes: BTreeMap::new(),
            threads: BTreeMap::new(),
            futex_waiters: VecDeque::new(),
            zombies: BTreeMap::new(),
            pipes: BTreeMap::new(),
            run_queue: VecDeque::new(),
            stdin_data: Vec::new(),
            stdin_pos: 0,
            stdout_buf: BudgetedVec::new(Arc::clone(&budget)),
            stderr_buf: BudgetedVec::new(budget),
            live_out_tx: None,
            entropy: Arc::new(DeterministicEntropy::new(42)),
            sig2: SignalsV2::default(),
        }
    }

    #[test]
    fn kernel_state_operates_without_engine() {
        let mut k = test_kernel_state();
        k.threads.insert(
            1,
            ThreadEntry {
                tid: 1,
                pid: 1,
                kb_addr: 0x2_0000,
                frame_buf_addr: None,
                extra_tls_vma: None,
                sig_blocked: 0,
                sig_pending: 0,
                clear_child_tid: 0,
                robust_list_head: 0,
                wait_reason: Some(WaitReason::WaitChild),
                thread_exit_code: None,
                fork_requested: None,
                clone_thread_requested: None,
                dlopen_requested: None,
                dlopen_result: None,
                spawn_requested: None,
                spawn_result: None,
            },
        );
        let mut sig_actions = SignalActions::default();
        let _ = sig_actions.set(
            SIGUSR1,
            KSigAction {
                handler: 4,
                flags: SA_RESTART,
                restorer: 0,
                mask: 0,
            },
        );
        k.processes.insert(
            1,
            ProcessEntry {
                pid: 1,
                ppid: 0,
                pgid: 1,
                sid: 1,
                exe_path: "/bin/sh".to_string(),
                argv: vec!["/bin/sh".to_string()],
                env: Vec::new(),
                wasm_bytes: Arc::from(&b"\0asm\x01\0\0\0"[..]),
                is_dynamic: false,
                mem_id: 1,
                brk_pos: 0x4_0000,
                free_vmas: BTreeMap::new(),
                mmap_tails: BTreeMap::new(),
                shared_mmaps: BTreeMap::new(),
                fds: BTreeMap::new(),
                cwd: "/".to_string(),
                umask: 0o022,
                sig_actions,
                sig_pending: 0,
                stopped: false,
                stop_report: None,
                continue_report: false,
                threads: vec![1],
                group_exit_status: None,
                exec_requested: None,
            },
        );

        // Sending a caught signal wakes the blocked thread and records SA_RESTART on wait check.
        k.send_signal_to_pid(1, SIGUSR1);
        assert_eq!(k.deliverable_signals(1, 1), sig_bit(SIGUSR1));
        assert!(k.run_queue.contains(&1));
        assert!(k.interrupts_wait(true, false));
        assert!(k.sig2.restart.contains(&1));

        // Pipe open-file-description reference counting releases the budgeted ring buffer at 0.
        let ring_res = PipeRingBuf::new(&k.budget, PIPE_CAPACITY_BYTES);
        assert!(ring_res.is_ok());
        if let Ok(ring) = ring_res {
            k.pipes.insert(
                1,
                PipeChannel {
                    buf: ring,
                    readers: 1,
                    writers: 1,
                    read_wq: WaitQueue::new(),
                    write_wq: WaitQueue::new(),
                },
            );
            let r_ofd = k.alloc_ofd(OpenFileKind::PipeRead(1), 0);
            let w_ofd = k.alloc_ofd(OpenFileKind::PipeWrite(1), 1);
            let mut fds = BTreeMap::new();
            fds.insert(
                3,
                FdEntry {
                    ofd_id: r_ofd,
                    cloexec: false,
                },
            );
            fds.insert(
                4,
                FdEntry {
                    ofd_id: w_ofd,
                    cloexec: false,
                },
            );
            assert_eq!(k.budget.used(), PIPE_CAPACITY_BYTES as u64);
            k.release_fd_table(fds);
            assert!(k.pipes.is_empty());
            assert_eq!(k.budget.used(), 0);
        }

        // Futex requeue + wake updates thread wait state and run queue without engine handles.
        if let Some(t) = k.threads.get_mut(&1) {
            t.wait_reason = Some(WaitReason::Futex {
                key: (1, 0x1000),
                deadline: None,
            });
        }
        k.run_queue.clear();
        k.futex_waiters.push_back(FutexWaiter {
            tid: 1,
            key: (1, 0x1000),
            bitset: u32::MAX,
        });
        assert_eq!(k.futex_requeue((1, 0x1000), (1, 0x2000), 1), 1);
        assert_eq!(k.futex_wake((1, 0x2000), u32::MAX, 1), 1);
        assert!(k.run_queue.contains(&1));

        let view = k.build_proc_view();
        assert_eq!(view.procs.len(), 1);
        assert_eq!(view.procs.get(&1).map(|p| p.comm.as_str()), Some("sh"));
    }

    #[test]
    fn kernel_modules_contain_no_engine_crate_references() {
        let src_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
        let forbidden = concat!("wasm", "time");
        let kernel_modules = [
            "budget.rs",
            "dylink.rs",
            "entropy.rs",
            "image.rs",
            "net.rs",
            "signal.rs",
            "state.rs",
            "tty.rs",
            "vfs.rs",
        ];
        for file in kernel_modules {
            let content = std::fs::read_to_string(src_dir.join(file)).unwrap_or_default();
            assert!(!content.is_empty(), "{file} must exist and be non-empty");
            for (line_no, line) in content.lines().enumerate() {
                let code = line.split("//").next().unwrap_or("");
                assert!(
                    !code.contains(forbidden),
                    "kernel module `{file}` line {} references `{forbidden}`: {line}",
                    line_no.saturating_add(1)
                );
            }
        }
    }
}
