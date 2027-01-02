//! Engine-free OS kernel state structures (`KernelState`, `ProcessEntry`, `ThreadEntry`).
//!
//! Holds all process, thread, descriptor, pipe, futex, signal, VFS, TTY, network, and
//! scheduling state with zero dependency on the engine's types (`docs/arch.md` §3.2, §4.3, §5.1).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::Instant;

use wasmos_abi::Errno;
use wasmos_abi::wire::IoVec;

use crate::budget::{BudgetGuard, MemoryBudget, SharedBudgetGuard};
use crate::charge::{PROCESS_BYTES, THREAD_BYTES, strs_bytes};
use crate::console::ConsoleState;
use crate::cputime::{ChildExitUsage, ProcessCpuTime, ThreadCpuTime};
use crate::crash::CrashLog;
use crate::dylink::{DlopenRequest, PreloadedDsoCache};
use crate::dyncall_counts::DyncallCounts;
use crate::entropy::Entropy;
use crate::event::WaitQueue;
use crate::fork_policy::{ForkRefusalLog, ProcessForkInfo};
use crate::inotify::InotifyTable;
use crate::net::NetSubsystem;
use crate::pidfd::PidFdTable;
use crate::rlimit::Rlimits;
use crate::signal::{SigPending, SignalActions, SignalsV2};
use crate::syscall::seam::SyscallBlockState;
use crate::timers::KernelTimers;
use crate::tty::Tty;
use crate::tty::pty::PtyTable;
use crate::vfs::{FsAsyncQueue, Vfs};

#[allow(unused_imports)]
pub use crate::fd::{
    FdEntry, FdTable, FdTableId, OpenFileDesc, OpenFileKind, PIPE_CAPACITY_BYTES, PipeChannel,
    PipeRingBuf,
};
#[allow(unused_imports)]
pub use crate::mm::{
    AddressSpace, AddressSpaceMode, InitialRegion, KernelVmaKind, SharedWritebackSpan, Vma,
    VmaBacking, VmaProt, VmaSharing,
};
pub use crate::sched::{ProcRunState, ThreadState, TimerHeap, VmSchedHook};
#[allow(unused_imports)]
pub use crate::sync::{FutexKey, FutexTable, FutexWaiter};

/// Default per-OS maximum number of live processes and threads (`pids.max`, `docs/arch.md` §6.5,
/// §9.6, §12.2).
pub const DEFAULT_PIDS_MAX: u64 = 4_096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadCloneRequest {
    pub child_tid: i32,
    pub sp: u64,
    pub boot_ptr: i64,
    pub share_files: bool,
    pub clear_child_tid: u64,
    pub rollback_ptid: Option<(u64, i32)>,
    pub rollback_ctid: Option<(u64, i32)>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ForkRequest {
    pub parent_tid_ptr: Option<u64>,
    pub child_tid_ptr: Option<u64>,
    pub clear_child_tid: u64,
    pub pidfd_ptr: Option<u64>,
}

/// Engine-free image specification prepared by `execve` or `SYS_spawn`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecRequest {
    pub exe_path: String,
    pub cwd: String,
    pub wasm_bytes: Arc<[u8]>,
    pub wasm_budget: Option<SharedBudgetGuard>,
    pub argv: Vec<String>,
    pub env: Vec<String>,
    pub preloaded_dsos: PreloadedDsoCache,
    /// What the process this image becomes is charged for its kernel entry and for `argv` and
    /// `env` ([`KernelState::charge_process`]), reserved while the request can still fail.
    pub charge: Option<SharedBudgetGuard>,
}

/// A `SYS_spawn` whose checks have passed (`docs/abi.md` section 9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpawnRequest {
    pub image: ExecRequest,
    pub fds: BTreeMap<i32, FdEntry>,
    pub rlimits: Rlimits,
    pub cwd: String,
    pub umask: u32,
    pub sig_actions: SignalActions,
    pub sig_blocked: u64,
    pub pgid: SpawnPgid,
    pub sid: SpawnSid,
    /// Pty slave that becomes the controlling terminal of the child's new session.
    pub ctty: Option<u32>,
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
    pub usage: ChildExitUsage,
    /// What `/proc/<pid>` shows of the process until it is reaped.
    pub shown: ExitedProc,
}

/// What `/proc/<pid>` shows of a process that has exited and is not yet reaped (state `Z`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExitedProc {
    pub comm: String,
    pub sid: i32,
    /// Monotonic time since boot at which the process was created.
    pub started_ns: u64,
}

/// Kernel-side thread descriptor (`docs/arch.md` §3.2, §4.3). Contains no handle of the engine's.
pub struct ThreadEntry {
    pub tid: i32,
    pub pid: i32,
    pub fd_table: FdTableId,
    pub state: ThreadState,
    pub woken_while_running: bool,
    pub cpu: ThreadCpuTime,
    pub kb_addr: u64,
    pub frame_buf_addr: Option<u64>,
    pub dyncall_depth: u32,
    /// How many of those frames were entered from a module without `DYNCALL_MAY_FORK`, whose
    /// frames below the code cannot unwind: `fork` is refused while there is one
    /// (`docs/abi.md` §8.3).
    pub dyncall_without_flag: u32,
    pub tls_vmas: Vec<(u64, u64)>,
    pub sig_blocked: u64,
    pub sig_pending: SigPending,
    pub clear_child_tid: u64,
    pub robust_list_head: u64,
    pub(crate) wait_queues: Vec<WaitQueue>,
    pub(crate) wait_deadline: Option<Instant>,
    pub(crate) wait_futex_key: Option<FutexKey>,
    pub block_state: SyscallBlockState,
    /// What the thread's kernel entry is charged ([`KernelState::admit_task`]); `None` for a
    /// thread the kernel made itself.
    pub charge: Option<BudgetGuard>,
    /// The running system call met `RLIMIT_FSIZE` (`rlimit_enforce.rs`).
    pub fsize_refused: bool,
    pub syscall_iovs: Option<Vec<IoVec>>,
    pub spawn_draft: Option<Box<crate::syscall::spawn_async::PendingSpawnDraft>>,
    pub dlopen_draft: Option<Box<crate::syscall::dso_preload::PendingDlopenDraft>>,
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
            fd_table: FdTableId::NONE,
            state: ThreadState::Runnable,
            woken_while_running: false,
            cpu: ThreadCpuTime::default(),
            kb_addr,
            frame_buf_addr: None,
            dyncall_depth: 0,
            dyncall_without_flag: 0,
            tls_vmas: Vec::new(),
            sig_blocked: 0,
            sig_pending: SigPending::default(),
            clear_child_tid: 0,
            robust_list_head: 0,
            wait_queues: Vec::new(),
            wait_deadline: None,
            wait_futex_key: None,
            block_state: SyscallBlockState::Fresh,
            charge: None,
            fsize_refused: false,
            syscall_iovs: None,
            spawn_draft: None,
            dlopen_draft: None,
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

/// Kernel-side process descriptor (`docs/arch.md` §3.2, §4.2). Contains no handle of the engine's.
pub struct ProcessEntry {
    pub pid: i32,
    pub ppid: i32,
    pub pgid: i32,
    pub sid: i32,
    pub exe_path: String,
    pub argv: Vec<String>,
    pub env: Vec<String>,
    pub wasm_bytes: Arc<[u8]>,
    pub wasm_budget: Option<SharedBudgetGuard>,
    /// What the process is charged for its kernel entry and for `argv` and `env`
    /// ([`KernelState::charge_process`]); `None` for a process the kernel made itself.
    pub charge: Option<SharedBudgetGuard>,
    pub is_dynamic: bool,
    pub loaded_dsos: Vec<(String, String)>,
    pub fork_info: ProcessForkInfo,
    pub mem_id: u64,
    pub mm: AddressSpace,
    /// Descriptor tables of dying threads kept alive across off-thread `MAP_SHARED` writeback.
    pub dying_fd_tables: Vec<FdTableId>,
    /// `getrlimit(2)`. A new process takes its parent's, a forked or spawned child included,
    /// and `execve` keeps them, as on Linux.
    pub rlimits: Rlimits,
    pub cwd: String,
    pub umask: u32,
    pub sig_actions: SignalActions,
    pub sig_pending: SigPending,
    pub stopped: bool,
    pub stop_report: Option<u8>,
    pub continue_report: bool,
    pub threads: Vec<i32>,
    pub run_state: ProcRunState,
    pub runnable_threads: VecDeque<i32>,
    pub child_wq: WaitQueue,
    pub group_exit_status: Option<i32>,
    /// `PR_SET_CHILD_SUBREAPER`: orphaned descendants are re-parented to this process rather
    /// than to PID 1 (`docs/arch.md` §12.4). Kept across `execve`; a new process starts without
    /// it, a forked child included, as on Linux.
    pub child_subreaper: bool,
    /// What the process did in RV64 code (`/proc/<pid>/dyncall`). Zero in a new process, a
    /// forked child included.
    pub dyncall_counts: DyncallCounts,
    pub cpu: ProcessCpuTime,
    /// `/proc/<pid>/oom_score_adj`, `-1000..=1000`. A new process takes its parent's, a forked
    /// or spawned child included, and `execve` keeps it, as on Linux.
    pub oom_score_adj: i32,
}

impl ProcessEntry {
    /// The process's name in `/proc` (`comm`): the last component of `argv[0]`.
    #[must_use]
    pub fn comm(&self) -> String {
        let name = self.argv.first().and_then(|s| s.rsplit('/').next()).filter(|s| !s.is_empty());
        name.unwrap_or("wasm").to_string()
    }

    /// What `/proc/<pid>` keeps showing of the process once it has exited.
    #[must_use]
    pub fn exited(&self) -> ExitedProc {
        ExitedProc { comm: self.comm(), sid: self.sid, started_ns: self.cpu.started_ns }
    }

    #[must_use]
    pub fn fd_limit(&self) -> i32 {
        let cap = u64::try_from(crate::fd::MAX_FD_TABLE_SIZE).unwrap_or(1024);
        i32::try_from(self.rlimits.nofile().0.min(cap)).unwrap_or(crate::fd::MAX_FD_TABLE_SIZE)
    }

    /// Latches the process's group-exit wait status (first-writer-wins, matching Linux
    /// `SIGNAL_GROUP_EXIT`), returning the winning wait status.
    pub fn latch_group_exit(&mut self, wait_status: i32) -> i32 {
        *self.group_exit_status.get_or_insert(wait_status)
    }
}

/// Engine-free OS kernel state (`docs/arch.md` §3.2, §4.3, §5.1).
pub struct KernelState {
    pub budget: Arc<MemoryBudget>,
    /// Per-OS shared-memory object factory and live-byte accounting (`docs/arch.md` §11.1).
    pub shm: crate::mm::SharedObjectTable,
    /// System V shared memory segments, message queues and semaphore sets (`ipc/`).
    pub ipc: crate::ipc::SysvIpc,
    pub vcpu_count: usize,
    pub pids_max: u64,
    pub pids_max_events: u64,
    pub fiber_stack_bytes: u64,
    pub clock: Arc<dyn crate::clock::Clock>,
    pub vfs: Vfs,
    pub fs_async: FsAsyncQueue,
    pub tty: Tty,
    pub tty_wq: WaitQueue,
    /// Pseudo-terminal pairs (`/dev/ptmx`, `/dev/pts/<n>`; `tty/pty.rs`).
    pub ptys: PtyTable,
    pub net: NetSubsystem,
    pub current_pid: i32,
    pub current_tid: i32,
    pub next_pid: i32,
    /// The process whose exit ends the run and whose status is its outcome: PID 1, or PID 2
    /// under the built-in init (`sched/init.rs`).
    pub main_pid: i32,
    pub next_mem_id: u64,
    pub next_pipe_id: u32,
    pub next_ofd_id: u64,
    pub next_fd_table_id: u64,
    pub open_files: BTreeMap<u64, OpenFileDesc>,
    pub fd_tables: BTreeMap<FdTableId, FdTable>,
    pub processes: BTreeMap<i32, ProcessEntry>,
    pub threads: BTreeMap<i32, ThreadEntry>,
    pub futex_queues: FutexTable,
    pub timers: TimerHeap,
    pub timer_objs: KernelTimers,
    /// `inotify` instances and their watches (`inotify/`).
    pub inotify: InotifyTable,
    pub pidfds: PidFdTable,
    pub zombies: BTreeMap<i32, ZombieChild>,
    pub pipes: BTreeMap<u32, PipeChannel>,
    pub proc_run_queue: VecDeque<i32>,
    pub sched_hook: Option<Arc<dyn VmSchedHook>>,
    /// Standard input, output and error of the main process (`console/`).
    pub console: ConsoleState,
    pub entropy: Arc<dyn Entropy>,
    pub sig2: SignalsV2,
    pub crashes: CrashLog,
    pub fork_refusals: ForkRefusalLog,
    /// The host and domain name `uname` gives (`uts.rs`).
    pub uts: crate::uts::Uts,
}

impl KernelState {
    /// Where a panic in one of this OS's tasks is recorded (`docs/arch.md` §13.3).
    #[must_use]
    pub fn fault(&self) -> &crate::fault::FaultLatch {
        self.net.task_registry().fault()
    }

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

    /// Records entry into an interpreter frame of generated code on `tid` (`docs/abi.md`
    /// §8.3; `docs/arch.md` §8.7). `may_fork` says whether the module that called into the
    /// code has `DYNCALL_MAY_FORK`, so that its frames below the code can unwind.
    pub fn enter_dyncall_frame(&mut self, tid: i32, may_fork: bool) -> Result<u32, Errno> {
        let t = self.threads.get_mut(&tid).ok_or(Errno::Esrch)?;
        t.dyncall_depth = t.dyncall_depth.saturating_add(1);
        if !may_fork {
            t.dyncall_without_flag = t.dyncall_without_flag.saturating_add(1);
        }
        Ok(t.dyncall_depth)
    }

    /// Records return from an interpreter frame of generated code on `tid`, entered with the
    /// same `may_fork`, and adds what the frame did to the counts of its process, `pid`.
    pub fn leave_dyncall_frame(
        &mut self,
        pid: i32,
        tid: i32,
        may_fork: bool,
        counts: &DyncallCounts,
    ) -> Result<u32, Errno> {
        if let Some(p) = self.processes.get_mut(&pid) {
            p.dyncall_counts.add(counts);
        }
        let t = self.threads.get_mut(&tid).ok_or(Errno::Esrch)?;
        t.dyncall_depth = t.dyncall_depth.saturating_sub(1);
        if !may_fork {
            t.dyncall_without_flag = t.dyncall_without_flag.saturating_sub(1);
        }
        Ok(t.dyncall_depth)
    }

    /// Returns the total number of queued `SigInfo` entries owned by `pid` and its threads.
    #[must_use]
    pub fn queued_signal_count(&self, pid: i32) -> u64 {
        let Some(p) = self.processes.get(&pid) else {
            return 0;
        };
        p.threads.iter().fold(p.sig_pending.queued_len(), |acc, tid| {
            let n = self.threads.get(tid).map_or(0, |t| t.sig_pending.queued_len());
            acc.saturating_add(n)
        })
    }

    /// Current task count counted toward `pids.max` and `RLIMIT_NPROC`: all live threads
    /// across all processes plus unreaped zombie processes (`docs/arch.md` §6.5, §9.6).
    #[must_use]
    pub fn task_count(&self) -> u64 {
        u64::try_from(self.threads.len().saturating_add(self.zombies.len())).unwrap_or(u64::MAX)
    }

    /// Charges a process's kernel entry and its argument and environment strings to the OS
    /// (`charge.rs`), `ENOMEM` if the budget cannot hold them. The strings are bounded
    /// (`ARG_MAX_BYTES`) but a guest can have `pids.max` processes hold that much each.
    pub fn charge_process(&self, argv: &[String], env: &[String]) -> Result<SharedBudgetGuard, Errno> {
        let bytes = PROCESS_BYTES.saturating_add(strs_bytes(argv)).saturating_add(strs_bytes(env));
        Ok(SharedBudgetGuard(Arc::new(self.budget.try_reserve(bytes)?)))
    }

    /// [`Self::check_task_limits`], then the charge of the new thread's kernel entry: what
    /// `fork`, `clone`, `SYS_spawn` and `SYS_thread_clone` ask before a task exists.
    pub fn admit_task(&mut self, pid: i32) -> Result<BudgetGuard, Errno> {
        self.check_task_limits(pid)?;
        self.charge_thread()
    }

    /// Charges a thread's kernel entry to the OS, `ENOMEM` if the budget cannot hold it.
    pub fn charge_thread(&self) -> Result<BudgetGuard, Errno> {
        self.budget.try_reserve(THREAD_BYTES)
    }

    /// Enforces the per-OS `pids.max` ceiling and `pid`'s soft `RLIMIT_NPROC` before creating
    /// a new process or thread (`fork`, `clone`, `clone3`, `SYS_spawn`, `SYS_thread_clone`).
    pub fn check_task_limits(&mut self, pid: i32) -> Result<(), Errno> {
        let current = self.task_count();
        if current >= self.pids_max {
            self.pids_max_events = self.pids_max_events.saturating_add(1);
            return Err(Errno::Eagain);
        }
        let rlim_cur = self.processes.get(&pid).ok_or(Errno::Esrch)?.rlimits.nproc().0;
        if current >= rlim_cur {
            return Err(Errno::Eagain);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "state_tests.rs"]
pub(crate) mod tests;
