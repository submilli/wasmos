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
use crate::event::WaitQueue;
use crate::net::NetSubsystem;
use crate::signal::{
    DefaultSignalAction, SIG_DFL, SIG_IGN, SIGCHLD, SIGCONT, SIGKILL, SIGSTOP, SIGTSTP, SIGTTIN,
    SIGTTOU, SignalActions, SignalsV2, default_action, sig_bit,
};
use crate::syscall::seam::SyscallBlockState;
use crate::tty::Tty;
use crate::vfs::Vfs;

#[allow(unused_imports)]
pub use crate::fd::{
    FdEntry, OpenFileDesc, OpenFileKind, PIPE_CAPACITY_BYTES, PipeChannel, PipeRingBuf,
};
#[allow(unused_imports)]
pub use crate::mm::{SharedMmap, insert_free_vma, remove_free_vma_range, take_free_vma};
#[allow(unused_imports)]
pub use crate::sync::{FutexKey, FutexWaiter};

const STOP_SIG_MASK: u64 =
    sig_bit(SIGSTOP) | sig_bit(SIGTSTP) | sig_bit(SIGTTIN) | sig_bit(SIGTTOU);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitReason {
    TtyRead,
    PipeRead(u32),
    PipeWrite(u32),
    FifoOpenRead(u32),
    FifoOpenWrite(u32),
    NetIo,
    WaitChild,
    Sleep(Instant),
    Poll { deadline: Option<Instant> },
    Futex { key: FutexKey, deadline: Option<Instant> },
    FileLock(u64, u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadCloneRequest {
    pub child_tid: i32,
    pub sp: u64,
    pub boot_ptr: i64,
    pub clear_child_tid: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ForkRequest {
    pub parent_tid_ptr: Option<u64>,
    pub child_tid_ptr: Option<u64>,
    pub clear_child_tid: u64,
}

/// Engine-free image specification prepared by `execve` or `SYS_spawn`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecRequest {
    pub exe_path: String,
    pub wasm_bytes: Arc<[u8]>,
    pub argv: Vec<String>,
    pub env: Vec<String>,
}

/// A `SYS_spawn` whose checks have passed (`docs/abi.md` section 9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpawnRequest {
    pub image: ExecRequest,
    pub fds: BTreeMap<i32, FdEntry>,
    pub rlim_nofile: (u64, u64),
    pub cwd: String,
    pub umask: u32,
    pub sig_actions: SignalActions,
    pub sig_blocked: u64,
    pub pgid: SpawnPgid,
    pub sid: SpawnSid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpawnPgid { Group(i32), Own }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpawnSid { Session(i32), New }

pub struct ZombieChild {
    pub ppid: i32,
    pub pgid: i32,
    pub wait_status: i32,
}

/// Kernel-side thread descriptor (`docs/arch.md` §3.2). Contains zero Wasmtime handles.
pub struct ThreadEntry {
    pub tid: i32,
    pub pid: i32,
    pub kb_addr: u64,
    pub frame_buf_addr: Option<u64>,
    pub extra_tls_vma: Option<(u64, u64)>,
    pub sig_blocked: u64,
    pub sig_pending: u64,
    pub clear_child_tid: u64,
    pub robust_list_head: u64,
    pub wait_reason: Option<WaitReason>,
    pub block_state: SyscallBlockState,
    pub thread_exit_code: Option<i32>,
    pub fork_requested: Option<ForkRequest>,
    pub clone_thread_requested: Option<ThreadCloneRequest>,
    pub clone_result: Option<i64>,
    pub dlopen_requested: Option<DlopenRequest>,
    pub dlopen_result: Option<i64>,
    pub spawn_requested: Option<SpawnRequest>,
    pub spawn_result: Option<i64>,
    pub exec_requested: Option<ExecRequest>,
    pub exec_result: Option<i64>,
}

/// Kernel-side process descriptor (`docs/arch.md` §3.2). Contains zero Wasmtime handles.
pub struct ProcessEntry {
    pub pid: i32,
    pub ppid: i32,
    pub pgid: i32,
    pub sid: i32,
    pub exe_path: String,
    pub argv: Vec<String>,
    pub env: Vec<String>,
    pub wasm_bytes: Arc<[u8]>,
    pub is_dynamic: bool,
    pub mem_id: u64,
    pub brk_pos: u64,
    pub free_vmas: BTreeMap<u64, u64>,
    pub mmap_tails: BTreeMap<u64, (u64, u64)>,
    pub shared_mmaps: BTreeMap<u64, SharedMmap>,
    pub fds: BTreeMap<i32, FdEntry>,
    pub rlim_nofile: (u64, u64),
    pub cwd: String,
    pub umask: u32,
    pub sig_actions: SignalActions,
    pub sig_pending: u64,
    pub stopped: bool,
    pub stop_report: Option<u8>,
    pub continue_report: bool,
    pub threads: Vec<i32>,
    pub group_exit_status: Option<i32>,
}

impl ProcessEntry {
    pub const DEFAULT_RLIMIT_NOFILE: (u64, u64) = (1024, 1024);

    #[must_use]
    pub fn fd_limit(&self) -> i32 {
        let cap = u64::try_from(crate::fd::MAX_FD_TABLE_SIZE).unwrap_or(1024);
        i32::try_from(self.rlim_nofile.0.min(cap)).unwrap_or(crate::fd::MAX_FD_TABLE_SIZE)
    }

    pub fn alloc_fd(&self, min_fd: i32) -> Result<i32, Errno> {
        crate::fd::alloc_lowest_fd_below(&self.fds, min_fd, self.fd_limit())
    }
}

/// Engine-free OS kernel state (`docs/arch.md` §3.2, §5.1).
pub struct KernelState {
    pub budget: Arc<MemoryBudget>,
    pub boot_instant: Instant,
    pub clock: Arc<dyn crate::clock::Clock>,
    pub vfs: Vfs,
    pub tty: Tty,
    pub tty_wq: WaitQueue,
    pub net: NetSubsystem,
    pub bin_bytes: BTreeMap<String, Arc<[u8]>>,
    pub current_pid: i32,
    pub current_tid: i32,
    pub next_pid: i32,
    pub next_mem_id: u64,
    pub next_pipe_id: u32,
    pub next_ofd_id: u64,
    pub open_files: BTreeMap<u64, OpenFileDesc>,
    pub file_locks: crate::fd::FileLockTable,
    pub processes: BTreeMap<i32, ProcessEntry>,
    pub threads: BTreeMap<i32, ThreadEntry>,
    pub futex_waiters: VecDeque<FutexWaiter>,
    pub zombies: BTreeMap<i32, ZombieChild>,
    pub pipes: BTreeMap<u32, PipeChannel>,
    pub run_queue: VecDeque<i32>,
    pub stdin_data: Vec<u8>,
    pub stdin_pos: usize,
    pub stdout_buf: BudgetedVec,
    pub stderr_buf: BudgetedVec,
    pub live_out_tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    pub entropy: Arc<dyn Entropy>,
    pub sig2: SignalsV2,
}

fn is_signal_ignored(proc_entry: &ProcessEntry, sig: u8) -> bool {
    let act = proc_entry.sig_actions.get(sig).unwrap_or_default();
    act.handler == SIG_IGN
        || (act.handler == SIG_DFL && default_action(sig) == DefaultSignalAction::Ignore)
}

fn resume_stopped_process(p: &mut ProcessEntry) -> i32 {
    p.stopped = false;
    p.continue_report = true;
    p.sig_pending &= !STOP_SIG_MASK;
    p.ppid
}

impl KernelState {
    pub fn alloc_task_id(&mut self) -> i32 {
        let id = self.next_pid;
        self.next_pid = self.next_pid.saturating_add(1);
        id
    }

    pub fn alloc_mem_id(&mut self) -> u64 {
        let id = self.next_mem_id;
        self.next_mem_id = self.next_mem_id.saturating_add(1);
        id
    }

    pub fn active_proc(&self) -> Result<&ProcessEntry, Errno> {
        self.processes.get(&self.current_pid).ok_or(Errno::Esrch)
    }

    pub fn active_proc_mut(&mut self) -> Result<&mut ProcessEntry, Errno> {
        self.processes.get_mut(&self.current_pid).ok_or(Errno::Esrch)
    }

    pub fn active_thread(&self) -> Result<&ThreadEntry, Errno> {
        self.threads.get(&self.current_tid).ok_or(Errno::Esrch)
    }

    pub fn active_thread_mut(&mut self) -> Result<&mut ThreadEntry, Errno> {
        self.threads.get_mut(&self.current_tid).ok_or(Errno::Esrch)
    }

    pub fn set_active_wait(&mut self, reason: WaitReason) {
        if let Ok(t) = self.active_thread_mut() {
            t.wait_reason = Some(reason);
        }
    }

    pub fn enqueue_runnable(&mut self, tid: i32) {
        if !self.run_queue.contains(&tid) {
            self.run_queue.push_back(tid);
        }
    }

    fn clear_wait_and_enqueue(&mut self, tid: i32) {
        if let Some(t) = self.threads.get_mut(&tid) {
            t.wait_reason = None;
        }
        self.enqueue_runnable(tid);
    }

    pub fn wake_matching(&mut self, pred: impl Fn(WaitReason) -> bool) {
        let mut to_wake = Vec::new();
        for (&tid, thread_entry) in &mut self.threads {
            let is_stopped = self.processes.get(&thread_entry.pid).is_none_or(|p| p.stopped);
            if !is_stopped && thread_entry.wait_reason.is_some_and(&pred) {
                thread_entry.wait_reason = None;
                to_wake.push(tid);
            }
        }
        for tid in to_wake {
            self.enqueue_runnable(tid);
        }
    }

    pub fn send_signal_to_pid(&mut self, pid: i32, sig: u8) {
        if sig == 0 || sig > 64 {
            return;
        }
        let mut wake_parent = None;
        let mut tids_to_wake = Vec::new();
        if let Some(p) = self.processes.get_mut(&pid) {
            if sig == SIGCONT {
                wake_parent = Some(resume_stopped_process(p));
                for &tid in &p.threads {
                    if self.threads.get(&tid).is_some_and(|t| t.wait_reason.is_none()) {
                        tids_to_wake.push(tid);
                    }
                }
            }
            if !is_signal_ignored(p, sig) {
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
            self.clear_wait_and_enqueue(tid);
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
        let mut wake_parent = None;
        let mut ignored = false;
        if let Some(p) = self.processes.get_mut(&pid) {
            if sig == SIGCONT {
                wake_parent = Some(resume_stopped_process(p));
            }
            ignored = is_signal_ignored(p, sig);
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

    pub fn send_signal_to_pgid(&mut self, pgid: i32, sig: u8) {
        let pids: Vec<i32> = self.processes.values().filter(|p| p.pgid == pgid).map(|p| p.pid).collect();
        for pid in pids {
            self.send_signal_to_pid(pid, sig);
        }
    }

    pub fn wake_wait4_parent(&mut self, ppid: i32) {
        let mut tids_to_wake = Vec::new();
        if let Some(parent) = self.processes.get_mut(&ppid) {
            let chld_caught = parent.sig_actions.get(SIGCHLD).is_some_and(|a| a.handler >= 2);
            if chld_caught {
                parent.sig_pending |= sig_bit(SIGCHLD);
            }
            for &tid in &parent.threads {
                if self.threads.get(&tid).is_some_and(|t| {
                    matches!(t.wait_reason, Some(WaitReason::WaitChild | WaitReason::Poll { .. }))
                        || (chld_caught && (t.sig_blocked & sig_bit(SIGCHLD)) == 0)
                }) {
                    tids_to_wake.push(tid);
                }
            }
        }
        for tid in tids_to_wake {
            self.clear_wait_and_enqueue(tid);
        }
    }

    pub fn generate_random_bytes(&self, n: usize) -> Result<Vec<u8>, Errno> {
        let mut out = vec![0_u8; n];
        self.entropy.fill_bytes(&mut out)?;
        Ok(out)
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
pub(crate) mod tests {
    use std::collections::{BTreeMap, VecDeque};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Instant;

    use tokio::sync::mpsc;

    use super::*;
    use crate::entropy::DeterministicEntropy;
    use crate::net::NetworkConfig;
    use crate::signal::{KSigAction, SA_RESTART, SIGUSR1};
    use crate::vfs::BaseImage;

    pub(crate) fn test_kernel_state() -> KernelState {
        let budget = MemoryBudget::new(16 << 20);
        let (net_tx, _net_rx) = mpsc::unbounded_channel();
        KernelState {
            budget: Arc::clone(&budget), boot_instant: Instant::now(),
            clock: Arc::new(crate::clock::HostClock::new()),
            vfs: Vfs::from_base_image(&BaseImage::new(), Arc::clone(&budget)),
            tty: Tty::new(false, false), tty_wq: WaitQueue::new(),
            net: NetSubsystem::new(NetworkConfig::default(), Arc::clone(&budget), net_tx),
            bin_bytes: BTreeMap::new(), current_pid: 1, current_tid: 1,
            next_pid: 2, next_mem_id: 2, next_pipe_id: 1, next_ofd_id: 1,
            open_files: BTreeMap::new(), file_locks: crate::fd::FileLockTable::default(), processes: BTreeMap::new(), threads: BTreeMap::new(),
            futex_waiters: VecDeque::new(), zombies: BTreeMap::new(), pipes: BTreeMap::new(),
            run_queue: VecDeque::new(), stdin_data: Vec::new(), stdin_pos: 0,
            stdout_buf: BudgetedVec::new(Arc::clone(&budget)), stderr_buf: BudgetedVec::new(budget),
            live_out_tx: None, entropy: Arc::new(DeterministicEntropy::new(42)),
            sig2: SignalsV2::default(),
        }
    }

    pub(crate) fn insert_test_proc_and_thread(k: &mut KernelState, pid: i32, tid: i32, kb_addr: u64) {
        k.threads.insert(
            tid,
            ThreadEntry {
                tid, pid, kb_addr, frame_buf_addr: None, extra_tls_vma: None,
                sig_blocked: 0, sig_pending: 0, clear_child_tid: 0, robust_list_head: 0,
                wait_reason: None, block_state: SyscallBlockState::Fresh,
                thread_exit_code: None, fork_requested: None,
                clone_thread_requested: None, clone_result: None,
                dlopen_requested: None, dlopen_result: None,
                spawn_requested: None, spawn_result: None,
                exec_requested: None, exec_result: None,
            },
        );
        k.processes.entry(pid).and_modify(|p| p.threads.push(tid)).or_insert_with(|| ProcessEntry {
            pid, ppid: 0, pgid: pid, sid: pid,
            exe_path: "/bin/sh".to_string(), argv: vec!["/bin/sh".to_string()], env: Vec::new(),
            wasm_bytes: Arc::from(&b"\0asm\x01\0\0\0"[..]), is_dynamic: false,
            mem_id: u64::try_from(pid).unwrap_or(1), brk_pos: 0x4_0000,
            free_vmas: BTreeMap::new(), mmap_tails: BTreeMap::new(), shared_mmaps: BTreeMap::new(),
            fds: BTreeMap::new(), rlim_nofile: ProcessEntry::DEFAULT_RLIMIT_NOFILE, cwd: "/".to_string(), umask: 0o022,
            sig_actions: SignalActions::default(), sig_pending: 0, stopped: false,
            stop_report: None, continue_report: false, threads: vec![tid],
            group_exit_status: None,
        });
    }

    #[test]
    fn kernel_state_operates_without_engine() {
        let mut k = test_kernel_state();
        insert_test_proc_and_thread(&mut k, 1, 1, 0x2_0000);
        if let Some(t) = k.threads.get_mut(&1) { t.wait_reason = Some(WaitReason::WaitChild); }
        if let Some(p) = k.processes.get_mut(&1) {
            let _ = p.sig_actions.set(SIGUSR1, KSigAction { handler: 4, flags: SA_RESTART, restorer: 0, mask: 0 });
        }

        k.send_signal_to_pid(1, SIGUSR1);
        assert_eq!(k.deliverable_signals(1, 1), sig_bit(SIGUSR1));
        assert!(k.run_queue.contains(&1));
        assert!(k.interrupts_wait(true, false));
        assert!(k.sig2.restart.contains(&1));

        if let Ok(chan) = PipeChannel::new(&k.budget, PIPE_CAPACITY_BYTES) {
            k.pipes.insert(1, chan);
            let (r_ofd, w_ofd) = (k.alloc_ofd(OpenFileKind::PipeRead(1), 0), k.alloc_ofd(OpenFileKind::PipeWrite(1), 1));
            let fds = BTreeMap::from([(3, FdEntry { ofd_id: r_ofd, cloexec: false }), (4, FdEntry { ofd_id: w_ofd, cloexec: false })]);
            assert_eq!(k.budget.used(), PIPE_CAPACITY_BYTES as u64);
            k.release_fd_table(fds);
            assert!(k.pipes.is_empty() && k.budget.used() == 0);
        }

        if let Some(t) = k.threads.get_mut(&1) {
            t.wait_reason = Some(WaitReason::Futex { key: (1, 0x1000), deadline: None });
        }
        k.run_queue.clear();
        k.futex_waiters.push_back(FutexWaiter { tid: 1, key: (1, 0x1000), bitset: u32::MAX });
        assert_eq!(k.futex_requeue((1, 0x1000), (1, 0x2000), 1), 1);
        assert_eq!(k.futex_wake((1, 0x2000), u32::MAX, 1), 1);
        assert!(k.run_queue.contains(&1));
        assert_eq!(k.build_proc_view().procs.get(&1).map(|p| p.comm.as_str()), Some("sh"));
    }

    fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for p in entries.flatten().map(|e| e.path()) {
            if p.is_dir() { collect_rs_files(&p, out); }
            else if p.extension().is_some_and(|e| e == "rs") { out.push(p); }
        }
    }

    #[test]
    fn kernel_modules_contain_no_engine_crate_references() {
        let src_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
        let forbidden = concat!("wasm", "time");
        let required_roots = [
            "budget.rs", "clock.rs", "dylink.rs", "entropy.rs", "event.rs", "fd", "lib.rs",
            "mem.rs", "mm.rs", "net", "signal", "state.rs", "sync.rs", "syscall", "tty", "vfs",
        ];
        for req in required_roots {
            assert!(src_dir.join(req).exists(), "expected `{req}` in src/");
        }

        let mut rs_files = Vec::new();
        collect_rs_files(&src_dir, &mut rs_files);
        rs_files.sort();

        for path in rs_files {
            let rel = path.strip_prefix(&src_dir).unwrap_or(&path).to_string_lossy().replace('\\', "/");
            let content = std::fs::read_to_string(&path).unwrap_or_default();
            assert!(!content.is_empty(), "{rel} must exist and be non-empty");
            for (line_no, line) in content.lines().enumerate() {
                let code = line.split("//").next().unwrap_or("");
                assert!(
                    !code.contains(forbidden),
                    "kernel module `{rel}` line {} references `{forbidden}`: {line}",
                    line_no.saturating_add(1)
                );
            }
        }
    }
}
