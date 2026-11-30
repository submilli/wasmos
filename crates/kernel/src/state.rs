//! Engine-free OS kernel state structures (`KernelState`, `ProcessEntry`, `ThreadEntry`).
//!
//! Holds all process, thread, descriptor, pipe, futex, signal, VFS, TTY, network, and
//! scheduling state with zero dependency on Wasmtime types (`docs/arch.md` §3.2, §4.3, §5.1).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::Instant;

use tokio::sync::mpsc;
use wasmos_abi::Errno;

use crate::budget::{BudgetedVec, MemoryBudget};
use crate::crash::CrashLog;
use crate::dylink::DlopenRequest;
use crate::entropy::Entropy;
use crate::event::WaitQueue;
use crate::net::NetSubsystem;
use crate::signal::{SignalActions, SignalsV2};
use crate::syscall::seam::SyscallBlockState;
use crate::tty::Tty;
use crate::vfs::Vfs;

#[allow(unused_imports)]
pub use crate::fd::{
    FdEntry, OpenFileDesc, OpenFileKind, PIPE_CAPACITY_BYTES, PipeChannel, PipeRingBuf,
};
#[allow(unused_imports)]
pub use crate::mm::{SharedMmap, insert_free_vma, remove_free_vma_range, take_free_vma};
pub use crate::sched::{ProcRunState, ThreadState, VmSchedHook};
#[allow(unused_imports)]
pub use crate::sync::{FutexKey, FutexTable, FutexWaiter};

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
pub enum SpawnPgid {
    Group(i32),
    Own,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpawnSid {
    Session(i32),
    New,
}

pub struct ZombieChild {
    pub ppid: i32,
    pub pgid: i32,
    pub wait_status: i32,
}

/// Kernel-side thread descriptor (`docs/arch.md` §3.2, §4.3). Contains zero Wasmtime handles.
pub struct ThreadEntry {
    pub tid: i32,
    pub pid: i32,
    pub state: ThreadState,
    pub woken_while_running: bool,
    pub kb_addr: u64,
    pub frame_buf_addr: Option<u64>,
    pub extra_tls_vma: Option<(u64, u64)>,
    pub sig_blocked: u64,
    pub sig_pending: u64,
    pub clear_child_tid: u64,
    pub robust_list_head: u64,
    pub(crate) wait_queues: Vec<WaitQueue>,
    pub(crate) wait_deadline: Option<Instant>,
    pub(crate) wait_futex_key: Option<FutexKey>,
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

impl ThreadEntry {
    #[must_use]
    pub fn new(tid: i32, pid: i32, kb_addr: u64) -> Self {
        Self {
            tid,
            pid,
            state: ThreadState::Runnable,
            woken_while_running: false,
            kb_addr,
            frame_buf_addr: None,
            extra_tls_vma: None,
            sig_blocked: 0,
            sig_pending: 0,
            clear_child_tid: 0,
            robust_list_head: 0,
            wait_queues: Vec::new(),
            wait_deadline: None,
            wait_futex_key: None,
            block_state: SyscallBlockState::Fresh,
            thread_exit_code: None,
            fork_requested: None,
            clone_thread_requested: None,
            clone_result: None,
            dlopen_requested: None,
            dlopen_result: None,
            spawn_requested: None,
            spawn_result: None,
            exec_requested: None,
            exec_result: None,
        }
    }

    /// Returns `true` if this thread is currently [`ThreadState::Blocked`] on `wq`.
    #[must_use]
    pub fn is_waiting_on(&self, wq: &WaitQueue) -> bool {
        self.state == ThreadState::Blocked && self.wait_queues.iter().any(|w| w.same(wq))
    }

    #[must_use]
    pub const fn wait_deadline(&self) -> Option<Instant> {
        self.wait_deadline
    }

    #[must_use]
    pub const fn wait_futex_key(&self) -> Option<FutexKey> {
        self.wait_futex_key
    }
}

/// Kernel-side process descriptor (`docs/arch.md` §3.2, §4.2). Contains zero Wasmtime handles.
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
    pub run_state: ProcRunState,
    pub runnable_threads: VecDeque<i32>,
    pub child_wq: WaitQueue,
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

/// Engine-free OS kernel state (`docs/arch.md` §3.2, §4.3, §5.1).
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
    pub futex_queues: FutexTable,
    pub timer_waiters: BTreeSet<(Instant, i32)>,
    pub zombies: BTreeMap<i32, ZombieChild>,
    pub pipes: BTreeMap<u32, PipeChannel>,
    pub proc_run_queue: VecDeque<i32>,
    pub sched_hook: Option<Arc<dyn VmSchedHook>>,
    pub stdin_data: Vec<u8>,
    pub stdin_pos: usize,
    pub stdout_buf: BudgetedVec,
    pub stderr_buf: BudgetedVec,
    pub live_out_tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    pub entropy: Arc<dyn Entropy>,
    pub sig2: SignalsV2,
    pub crashes: CrashLog,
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
        self.processes
            .get_mut(&self.current_pid)
            .ok_or(Errno::Esrch)
    }

    pub fn active_thread(&self) -> Result<&ThreadEntry, Errno> {
        self.threads.get(&self.current_tid).ok_or(Errno::Esrch)
    }

    pub fn active_thread_mut(&mut self) -> Result<&mut ThreadEntry, Errno> {
        self.threads.get_mut(&self.current_tid).ok_or(Errno::Esrch)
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
    use std::collections::{BTreeMap, BTreeSet, VecDeque};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Instant;

    use wasmos_abi::linux::POLLIN;

    use super::*;
    use crate::entropy::DeterministicEntropy;
    use crate::event::NetWakeQueue;
    use crate::net::NetworkConfig;
    use crate::signal::{KSigAction, SA_RESTART, SIGUSR1, sig_bit};
    use crate::vfs::BaseImage;

    pub(crate) fn test_kernel_state() -> KernelState {
        let budget = MemoryBudget::new(16 << 20);
        let net_wakes = NetWakeQueue::new();
        KernelState {
            budget: Arc::clone(&budget),
            boot_instant: Instant::now(),
            clock: Arc::new(crate::clock::HostClock::new()),
            vfs: Vfs::from_base_image(&BaseImage::new(), Arc::clone(&budget)),
            tty: Tty::new(false, false),
            tty_wq: WaitQueue::new(),
            net: NetSubsystem::new(NetworkConfig::default(), Arc::clone(&budget), net_wakes),
            bin_bytes: BTreeMap::new(),
            current_pid: 1,
            current_tid: 1,
            next_pid: 2,
            next_mem_id: 2,
            next_pipe_id: 1,
            next_ofd_id: 1,
            open_files: BTreeMap::new(),
            file_locks: crate::fd::FileLockTable::default(),
            processes: BTreeMap::new(),
            threads: BTreeMap::new(),
            futex_queues: FutexTable::new(),
            timer_waiters: BTreeSet::new(),
            zombies: BTreeMap::new(),
            pipes: BTreeMap::new(),
            proc_run_queue: VecDeque::new(),
            sched_hook: None,
            stdin_data: Vec::new(),
            stdin_pos: 0,
            stdout_buf: BudgetedVec::new(Arc::clone(&budget)),
            stderr_buf: BudgetedVec::new(budget),
            live_out_tx: None,
            entropy: Arc::new(DeterministicEntropy::new(42)),
            sig2: SignalsV2::default(),
            crashes: CrashLog::new(),
        }
    }

    pub(crate) fn insert_test_proc_and_thread(
        k: &mut KernelState,
        pid: i32,
        tid: i32,
        kb_addr: u64,
    ) {
        k.threads.insert(tid, ThreadEntry::new(tid, pid, kb_addr));
        k.processes
            .entry(pid)
            .and_modify(|p| p.threads.push(tid))
            .or_insert_with(|| ProcessEntry {
                pid,
                ppid: 0,
                pgid: pid,
                sid: pid,
                exe_path: "/bin/sh".to_string(),
                argv: vec!["/bin/sh".to_string()],
                env: Vec::new(),
                wasm_bytes: Arc::from(&b"\0asm\x01\0\0\0"[..]),
                is_dynamic: false,
                mem_id: u64::try_from(pid).unwrap_or(1),
                brk_pos: 0x4_0000,
                free_vmas: BTreeMap::new(),
                mmap_tails: BTreeMap::new(),
                shared_mmaps: BTreeMap::new(),
                fds: BTreeMap::new(),
                rlim_nofile: ProcessEntry::DEFAULT_RLIMIT_NOFILE,
                cwd: "/".to_string(),
                umask: 0o022,
                sig_actions: SignalActions::default(),
                sig_pending: 0,
                stopped: false,
                stop_report: None,
                continue_report: false,
                threads: vec![tid],
                run_state: ProcRunState::Parked,
                runnable_threads: VecDeque::new(),
                child_wq: WaitQueue::new(),
                group_exit_status: None,
            });
        k.enqueue_runnable(tid);
    }

    #[test]
    fn kernel_state_operates_without_engine() {
        let mut k = test_kernel_state();
        insert_test_proc_and_thread(&mut k, 1, 1, 0x2_0000);
        let child_wq = k
            .processes
            .get(&1)
            .map_or_else(WaitQueue::new, |p| p.child_wq.clone());
        let _ = k.pop_next_runnable_step();
        k.block_thread(1, &[(child_wq, POLLIN)], None);
        k.finish_process_step(1, 1);
        assert_eq!(k.threads.get(&1).map(|t| t.state), Some(ThreadState::Blocked));

        if let Some(p) = k.processes.get_mut(&1) {
            let _ = p.sig_actions.set(
                SIGUSR1,
                KSigAction {
                    handler: 4,
                    flags: SA_RESTART,
                    restorer: 0,
                    mask: 0,
                },
            );
        }

        k.send_signal_to_pid(1, SIGUSR1);
        assert_eq!(k.deliverable_signals(1, 1), sig_bit(SIGUSR1));
        assert!(k.is_thread_runnable(1));
        assert!(k.interrupts_wait(true, false));
        assert!(k.sig2.restart.contains(&1));

        if let Ok(chan) = PipeChannel::new(&k.budget, PIPE_CAPACITY_BYTES) {
            k.pipes.insert(1, chan);
            let (r_ofd, w_ofd) = (
                k.alloc_ofd(OpenFileKind::PipeRead(1), 0),
                k.alloc_ofd(OpenFileKind::PipeWrite(1), 1),
            );
            let fds = BTreeMap::from([
                (3, FdEntry { ofd_id: r_ofd, cloexec: false }),
                (4, FdEntry { ofd_id: w_ofd, cloexec: false }),
            ]);
            assert_eq!(k.budget.used(), PIPE_CAPACITY_BYTES as u64);
            k.release_fd_table(fds);
            assert!(k.pipes.is_empty() && k.budget.used() == 0);
        }

        let _ = k.pop_next_runnable_step();
        k.block_thread_futex(1, (1, 0x1000), u32::MAX, None);
        k.finish_process_step(1, 1);
        assert_eq!(k.futex_requeue((1, 0x1000), (1, 0x2000), 1), 1);
        assert_eq!(k.futex_wake((1, 0x2000), u32::MAX, 1), 1);
        assert!(k.is_thread_runnable(1));
        assert_eq!(k.build_proc_view().procs.get(&1).map(|p| p.comm.as_str()), Some("sh"));
    }

    fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for p in entries.flatten().map(|e| e.path()) {
            if p.is_dir() {
                collect_rs_files(&p, out);
            } else if p.extension().is_some_and(|e| e == "rs") {
                out.push(p);
            }
        }
    }

    #[test]
    fn kernel_modules_contain_no_engine_crate_references() {
        let src_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
        let forbidden = concat!("wasm", "time");
        let required_roots = [
            "budget.rs", "clock.rs", "dylink.rs", "entropy.rs", "event.rs", "fd", "lib.rs",
            "mem.rs", "mm.rs", "net", "sched", "signal", "state.rs", "sync.rs", "syscall",
            "tty", "vfs",
        ];
        for req in required_roots {
            assert!(src_dir.join(req).exists(), "expected `{req}` in src/");
        }

        let mut rs_files = Vec::new();
        collect_rs_files(&src_dir, &mut rs_files);
        rs_files.sort();

        for path in rs_files {
            let rel = path
                .strip_prefix(&src_dir)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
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
