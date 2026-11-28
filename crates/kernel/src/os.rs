//! Clean-slate `1 OS = 1 vCPU = 1 wasmtime::Store` cooperative fiber kernel.
//!
//! Hosts `wasm64-submilli-linux-musl` userland binaries and OCI/tar rootfs images with:
//! - Cooperative per-process `Store` task fibers (`Store::spawn_task_fiber` /
//!   `Store::step_task_fiber` / `Caller::suspend_fiber`) so multiple processes
//!   block concurrently in `wait4`, `read(tty)`, `read(pipe)`, `ppoll`, `pselect6`,
//!   and `nanosleep` inside **one `wasmtime::Store`**.
//! - Recycled `Memory` slot pool (`Memory::reset_and_decommit`) returning physical
//!   pages to the host OS on `exit` / `execve` while keeping `MemoryBudget` exact.
//! - Layered CoW [`Vfs`], `/dev`, `/proc`, interactive [`Tty`] line discipline,
//!   POSIX process groups / sessions, and C signal handlers via `__indirect_function_table`.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use wasmos_abi::linux::{
    AT_EGID, AT_EMPTY_PATH, AT_EUID, AT_FDCWD, AT_GID, AT_HWCAP, AT_NULL, AT_PAGESZ, AT_RANDOM,
    AT_REMOVEDIR, AT_SECURE, AT_SYMLINK_NOFOLLOW, AT_UID, CLONE_CHILD_CLEARTID,
    CLONE_CHILD_SETTID, CLONE_FILES, CLONE_FS, CLONE_PARENT_SETTID, CLONE_SIGHAND, CLONE_THREAD,
    CLONE_VFORK, CLONE_VM, CSIGNAL, EFD_SEMAPHORE,
    FIONBIO, FUTEX_CLOCK_REALTIME, FUTEX_CMP_REQUEUE, FUTEX_OWNER_DIED, FUTEX_PRIVATE_FLAG,
    FUTEX_REQUEUE, FUTEX_TID_MASK, FUTEX_WAIT, FUTEX_WAITERS, FUTEX_WAIT_BITSET, FUTEX_WAKE,
    FUTEX_WAKE_BITSET, FUTEX_WAKE_OP, GRND_INSECURE, GRND_NONBLOCK, GRND_RANDOM, MAP_ANONYMOUS,
    MAP_FIXED, O_ACCMODE, O_APPEND, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL, O_NOFOLLOW,
    O_NONBLOCK, O_RDWR, O_TRUNC, O_WRONLY, SIOCGIFADDR, SIOCGIFCONF, SIOCGIFFLAGS, SIOCGIFINDEX,
    SIOCGIFNETMASK, THREAD_CLONE_FLAGS, TIMER_ABSTIME, WCONTINUED, WNOHANG, WUNTRACED,
};
use wasmos_abi::spawn::{
    SpawnAction, SpawnArgs, POSIX_SPAWN_SETPGROUP, POSIX_SPAWN_SETSID, POSIX_SPAWN_SETSIGDEF,
    POSIX_SPAWN_SETSIGMASK, SPAWN_ACTION_CHDIR, SPAWN_ACTION_CLOSE, SPAWN_ACTION_DUP2,
    SPAWN_ACTION_FCHDIR, SPAWN_ACTION_OPEN,
};
use wasmos_abi::syscalls::{lookup_by_import_name, nr, WasmScalar, LINUX_MODULE, SYSCALL_SPECS};
use wasmos_abi::{
    kernel_block, Errno, GuestAddr, TargetHeader, AT_HWCAP_RV64GC, DEFAULT_FORK_FRAME_BUF_BYTES,
    DYN_BASE, EXPORT_SIGNAL_POLL, PAGE_SIZE, SUBMILLI_DYNCALL_PREFIX,
    SUBMILLI_KERNEL_BLOCK_IMPORT, SUBMILLI_MEMORY_IMPORT, SUBMILLI_MODULE,
    SYS_RISCV_FLUSH_ICACHE_LOCAL, TARGET_SECTION_NAME,
};
use wasmtime::{
    AsContextMut, Cache, CacheConfig, Caller, Config, Engine, Extern, ExternType, FiberStep, Func,
    FuncType, Global, GlobalType, Instance, Linker, Memory, MemoryType, MemoryTypeBuilder, Module,
    Mutability, Ref, RefType, ResourceLimiterAsync, Store, Table, TableType, Tag, TypedFunc, Val,
    ValType,
};

use crate::budget::{BudgetedVec, MemoryBudget};
use crate::dylink::{
    basename_of, has_dylink_section, parent_dir_of, parse_dylink0, parse_module_soname,
    resolve_shared_library, DlopenRequest, DylinkMetadata, DynamicProcessState, LoadedDso,
    RTLD_DEFAULT_HANDLE, RTLD_GLOBAL, RTLD_NEXT_HANDLE, RTLD_NOLOAD, RTLD_NOW,
};
use crate::entropy::{Entropy, HostEntropy};
use crate::net::{
    EpollReg, GuestSockAddr, NetSubsystem, NetworkConfig, WaitQueue, EPOLLONESHOT, EPOLLRDHUP,
    EPOLLRDNORM, EPOLLWRNORM, EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD, EPOLLET,
    MSG_CMSG_CLOEXEC, MSG_DONTWAIT, MSG_NOSIGNAL, MSG_TRUNC, POLLERR, POLLHUP, POLLIN, POLLNVAL,
    POLLOUT, SOL_SOCKET,
};
use crate::signal::{
    apply_sigprocmask, default_action, dequeue_unmasked, sig_bit, DefaultSignalAction, KSigAction,
    SignalActions, SA_NOCLDSTOP, SIGCHLD, SIGCONT, SIGILL, SIGKILL, SIGPIPE, SIGSTOP, SIG_DFL,
    SIG_IGN,
};
use crate::tty::{
    Tty, WinSize, FIONREAD, TCGETS, TCSETS, TCSETSF, TCSETSW, TIOCGPGRP, TIOCGSID, TIOCGWINSZ,
    TIOCOUTQ, TIOCSCTTY, TIOCSPGRP, TIOCSWINSZ,
};
use crate::vfs::{
    encode_dirent64, normalize_lexical, BaseImage, BindMount, CharDevice, KStat, ProcEntrySnapshot,
    ProcView, ResolvedTarget, Vfs, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFMT, S_IFREG, S_IFSOCK,
};

const WASM_PAGE_SIZE: u64 = PAGE_SIZE;
const FORK_FRAME_BUF_BYTES: u64 = DEFAULT_FORK_FRAME_BUF_BYTES;
const INITIAL_STACK_RESERVE: u64 = 16_384;
const SLOT_IDLE_PAGES: u64 = 1;
const MAX_EXEC_ARGS: usize = 4_096;
const MAX_SHEBANG_DEPTH: usize = 4;

#[path = "os_signals.rs"]
mod signals_v2;

#[derive(Debug)]
pub enum KernelError {
    Wasmtime(wasmtime::Error),
    InvalidBinary(Errno),
    MissingExport(&'static str),
    OutOfMemory,
    ProcessFault(String),
}

impl fmt::Display for KernelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wasmtime(e) => write!(f, "wasmtime error: {e:#}"),
            Self::InvalidBinary(errno) => write!(f, "invalid submilli binary: {errno:?}"),
            Self::MissingExport(name) => write!(f, "missing required guest export `{name}`"),
            Self::OutOfMemory => write!(f, "OS memory budget exhausted"),
            Self::ProcessFault(msg) => write!(f, "guest process fault: {msg}"),
        }
    }
}

impl From<wasmtime::Error> for KernelError {
    fn from(value: wasmtime::Error) -> Self {
        Self::Wasmtime(value)
    }
}

impl From<wasmtime::MemoryAccessError> for KernelError {
    fn from(_value: wasmtime::MemoryAccessError) -> Self {
        Self::InvalidBinary(Errno::Efault)
    }
}

/// Bridges Wasmtime's `ResourceLimiterAsync` into our unified per-OS [`MemoryBudget`],
/// supporting exact reclamation when recycled `Memory` slots shrink via `reset_and_decommit`.
struct StoreBudgetLimiter {
    budget: Arc<MemoryBudget>,
    held_bytes: u64,
    /// Only kernel-initiated memory creation and growth may grow linear memory;
    /// guest `memory.grow` instructions fail and return `-1` (`docs/abi.md` §2.1).
    allow_memory_grow: bool,
}

impl StoreBudgetLimiter {
    fn new(budget: Arc<MemoryBudget>) -> Self {
        Self {
            budget,
            held_bytes: 0,
            allow_memory_grow: false,
        }
    }

    fn release_shrunk_bytes(&mut self, bytes: u64) {
        let actual = bytes.min(self.held_bytes);
        if actual > 0 {
            self.held_bytes = self.held_bytes.saturating_sub(actual);
            self.budget.release_raw(actual);
        }
    }
}

impl Drop for StoreBudgetLimiter {
    fn drop(&mut self) {
        if self.held_bytes > 0 {
            self.budget.release_raw(self.held_bytes);
            self.held_bytes = 0;
        }
    }
}

#[async_trait::async_trait]
impl ResourceLimiterAsync for StoreBudgetLimiter {
    async fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        // Guest linear memories (`submilli.memory`) are 64-bit (`maximum` is `None` or > 4 GiB),
        // whereas Wasmtime's internal GC heap (backing `exnref` for `setjmp`/exceptions) is a
        // 32-bit memory (`maximum <= 4 GiB`). Reject guest `memory.grow` while still allowing
        // kernel-initiated growth and Wasmtime's budgeted GC heap (`docs/abi.md` §2.1).
        let is_guest_linear_memory = maximum.is_none_or(|m| m > (1_usize << 32));
        if !self.allow_memory_grow && is_guest_linear_memory {
            return Ok(false);
        }
        if let Some(max) = maximum {
            if desired > max {
                return Ok(false);
            }
        }
        let cur_u64 = u64::try_from(current).unwrap_or(u64::MAX);
        let des_u64 = u64::try_from(desired).unwrap_or(u64::MAX);
        let Some(delta) = des_u64.checked_sub(cur_u64) else {
            return Ok(true);
        };
        if let Ok(guard) = self.budget.try_reserve(delta) {
            // Transfer ownership into `self.held_bytes` so shrinking recycled slots can release slices.
            std::mem::forget(guard);
            self.held_bytes = self.held_bytes.saturating_add(delta);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if let Some(max) = maximum {
            if desired > max {
                return Ok(false);
            }
        }
        let cur_u64 = u64::try_from(current).unwrap_or(u64::MAX);
        let des_u64 = u64::try_from(desired).unwrap_or(u64::MAX);
        // Function-table indices must stay strictly below `DYN_BASE` (`docs/abi.md` §1, §2.2, §13.2).
        if des_u64 >= DYN_BASE {
            return Ok(false);
        }
        let delta_elems = des_u64.saturating_sub(cur_u64);
        let Some(delta_bytes) = delta_elems.checked_mul(8) else {
            return Ok(false);
        };
        if let Ok(guard) = self.budget.try_reserve(delta_bytes) {
            std::mem::forget(guard);
            self.held_bytes = self.held_bytes.saturating_add(delta_bytes);
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

/// Interactive input event sent from the host CLI into a running VM.
#[derive(Clone, Debug)]
pub enum VmInputEvent {
    Input(Vec<u8>),
    Resize(WinSize),
    Eof,
}

/// Launch configuration for [`WasmOs::run_vm`].
#[derive(Clone)]
pub struct VmRunConfig {
    pub base_image: BaseImage,
    pub binds: Vec<BindMount>,
    pub argv: Vec<String>,
    pub env: Vec<String>,
    pub workdir: String,
    pub interactive_tty: bool,
    pub raw_host_tty: bool,
    pub initial_winsize: WinSize,
    pub initial_stdin: Vec<u8>,
    pub network: NetworkConfig,
}

/// Result of running a command or VM session in [`WasmOs`].
#[derive(Debug)]
pub struct RunOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Open file description stored in the kernel-wide open-file table (so `dup` and
/// `fork` share file offsets and `O_APPEND` / `O_NONBLOCK` status flags!).
#[derive(Clone, Debug)]
enum OpenFileKind {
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
struct OpenFileDesc {
    kind: OpenFileKind,
    status_flags: i32,
    ref_count: u32,
    wq: WaitQueue,
}

#[derive(Clone, Copy, Debug)]
struct FdEntry {
    ofd_id: u64,
    cloexec: bool,
}

const PIPE_CAPACITY_BYTES: usize = 65_536;

/// Bounded ring buffer backed by a fixed [`BudgetedVec`] allocation.
struct PipeRingBuf {
    buf: BudgetedVec,
    head: usize,
    len: usize,
}

impl PipeRingBuf {
    fn new(budget: &Arc<MemoryBudget>, cap: usize) -> Result<Self, Errno> {
        Ok(Self {
            buf: budget.alloc_zeroed_vec(cap)?,
            head: 0,
            len: 0,
        })
    }

    fn capacity(&self) -> usize {
        self.buf.len()
    }

    fn len(&self) -> usize {
        self.len
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn free_space(&self) -> usize {
        self.capacity().saturating_sub(self.len)
    }

    fn write(&mut self, src: &[u8]) -> usize {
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

    fn read(&mut self, max_len: usize) -> Vec<u8> {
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

struct PipeChannel {
    buf: PipeRingBuf,
    readers: u32,
    writers: u32,
    read_wq: WaitQueue,
    write_wq: WaitQueue,
}

type FutexKey = (u64, u64);

#[derive(Clone, Copy, Debug)]
struct FutexWaiter {
    tid: i32,
    key: FutexKey,
    bitset: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WaitReason {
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
struct ThreadCloneRequest {
    child_tid: i32,
    sp: u64,
    boot_ptr: i64,
    clear_child_tid: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct ForkRequest {
    parent_tid_ptr: Option<u64>,
    child_tid_ptr: Option<u64>,
    clear_child_tid: u64,
}

struct ExecRequest {
    exe_path: String,
    wasm_bytes: Arc<[u8]>,
    module: Module,
    argv: Vec<String>,
    env: Vec<String>,
}

/// A `SYS_spawn` whose checks have passed (`docs/abi.md` section 9). The file actions have
/// already run on `fds` and `cwd`; what is left needs the scheduler: loading the image.
struct SpawnRequest {
    image: ExecRequest,
    /// The child's descriptor table. It holds references on its open file descriptions,
    /// which must be released if the image fails to load.
    fds: BTreeMap<i32, FdEntry>,
    cwd: String,
    umask: u32,
    sig_actions: SignalActions,
    sig_blocked: u64,
    pgid: SpawnPgid,
    sid: SpawnSid,
}

/// The child's process group: an existing one, or a new one whose id is the child's pid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SpawnPgid {
    Group(i32),
    Own,
}

/// The child's session: the parent's, or a new one led by the child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SpawnSid {
    Session(i32),
    New,
}

struct ZombieChild {
    ppid: i32,
    pgid: i32,
    wait_status: i32,
}

struct ThreadEntry {
    tid: i32,
    pid: i32,
    entry_boot_ptr: Option<i64>,
    frame_buf_addr: Option<u64>,
    extra_tls_vma: Option<(u64, u64)>,
    tls_base: Option<Global>,
    stack_pointer: Global,
    saved_sp: i64,
    kb_addr: u64,
    dso_tls_bases: Vec<i64>,
    sig_blocked: u64,
    sig_pending: u64,
    clear_child_tid: u64,
    robust_list_head: u64,
    fiber_id: Option<u64>,
    wait_reason: Option<WaitReason>,
    thread_exit_code: Option<i32>,
    fork_requested: Option<ForkRequest>,
    clone_thread_requested: Option<ThreadCloneRequest>,
    dlopen_requested: Option<DlopenRequest>,
    dlopen_result: Option<i64>,
    spawn_requested: Option<SpawnRequest>,
    spawn_result: Option<i64>,
}

#[derive(Clone)]
struct SharedMmap {
    len: u64,
    path: String,
    offset: u64,
}

struct ProcessEntry {
    pid: i32,
    ppid: i32,
    pgid: i32,
    sid: i32,
    exe_path: String,
    argv: Vec<String>,
    env: Vec<String>,
    wasm_bytes: Arc<[u8]>,
    module: Module,
    memory: Memory,
    mem_id: u64,
    brk_pos: u64,
    free_vmas: BTreeMap<u64, u64>,
    mmap_tails: BTreeMap<u64, (u64, u64)>,
    shared_mmaps: BTreeMap<u64, SharedMmap>,
    fds: BTreeMap<i32, FdEntry>,
    cwd: String,
    umask: u32,
    sig_actions: SignalActions,
    sig_pending: u64,
    stopped: bool,
    stop_report: Option<u8>,
    continue_report: bool,
    threads: Vec<i32>,
    group_exit_status: Option<i32>,
    exec_requested: Option<ExecRequest>,
    dyn_state: Option<DynamicProcessState>,
}

struct StoreState {
    engine: Engine,
    limiter: StoreBudgetLimiter,
    budget: Arc<MemoryBudget>,
    boot_instant: Instant,
    vfs: Vfs,
    tty: Tty,
    tty_wq: WaitQueue,
    net: NetSubsystem,
    bins: BTreeMap<String, Module>,
    bin_bytes: BTreeMap<String, Arc<[u8]>>,
    module_cache: BTreeMap<[u8; 32], Module>,
    free_memories: Vec<Memory>,
    current_pid: i32,
    current_tid: i32,
    next_pid: i32,
    next_mem_id: u64,
    next_pipe_id: u32,
    next_ofd_id: u64,
    open_files: BTreeMap<u64, OpenFileDesc>,
    processes: BTreeMap<i32, ProcessEntry>,
    threads: BTreeMap<i32, ThreadEntry>,
    futex_waiters: VecDeque<FutexWaiter>,
    zombies: BTreeMap<i32, ZombieChild>,
    pipes: BTreeMap<u32, PipeChannel>,
    run_queue: VecDeque<i32>,
    stdin_data: Vec<u8>,
    stdin_pos: usize,
    stdout_buf: BudgetedVec,
    stderr_buf: BudgetedVec,
    live_out_tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    entropy: Arc<dyn Entropy>,
    /// ABI v2 signal delivery state (`os_signals.rs`).
    sig2: signals_v2::SignalsV2,
}

impl StoreState {
    fn alloc_task_id(&mut self) -> i32 {
        let id = self.next_pid;
        self.next_pid = self.next_pid.saturating_add(1);
        id
    }

    fn alloc_mem_id(&mut self) -> u64 {
        let id = self.next_mem_id;
        self.next_mem_id = self.next_mem_id.saturating_add(1);
        id
    }

    fn active_proc(&self) -> Result<&ProcessEntry, Errno> {
        self.processes.get(&self.current_pid).ok_or(Errno::Esrch)
    }

    fn active_proc_mut(&mut self) -> Result<&mut ProcessEntry, Errno> {
        self.processes
            .get_mut(&self.current_pid)
            .ok_or(Errno::Esrch)
    }

    fn active_thread(&self) -> Result<&ThreadEntry, Errno> {
        self.threads.get(&self.current_tid).ok_or(Errno::Esrch)
    }

    fn active_thread_mut(&mut self) -> Result<&mut ThreadEntry, Errno> {
        self.threads
            .get_mut(&self.current_tid)
            .ok_or(Errno::Esrch)
    }

    fn set_active_wait(&mut self, reason: WaitReason) {
        if let Ok(t) = self.active_thread_mut() {
            t.wait_reason = Some(reason);
        }
    }

    fn alloc_ofd(&mut self, kind: OpenFileKind, status_flags: i32) -> u64 {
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

    fn retain_ofd(&mut self, ofd_id: u64) {
        if let Some(ofd) = self.open_files.get_mut(&ofd_id) {
            ofd.ref_count = ofd.ref_count.saturating_add(1);
        }
    }

    fn release_ofd(&mut self, ofd_id: u64) {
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
        // Auto-remove closed open file description from any `epoll` instances!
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

    fn enqueue_runnable(&mut self, tid: i32) {
        if !self.run_queue.contains(&tid) {
            self.run_queue.push_back(tid);
        }
    }

    fn wake_matching(&mut self, pred: impl Fn(WaitReason) -> bool) {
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

    fn futex_wake(&mut self, key: FutexKey, bitset: u32, max_wake: u32) -> u32 {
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

    fn futex_requeue(&mut self, from: FutexKey, to: FutexKey, max_move: u32) -> u32 {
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

    fn send_signal_to_pid(&mut self, pid: i32, sig: u8) {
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
                    if self.threads.get(&tid).is_some_and(|t| t.wait_reason.is_none()) {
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

    fn send_signal_to_tid(&mut self, tid: i32, sig: u8) {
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

    fn send_signal_to_pgid(&mut self, pgid: i32, sig: u8) {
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

    fn wake_wait4_parent(&mut self, ppid: i32) {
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

    fn build_proc_view(&self) -> ProcView {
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

    fn compile_cached(&mut self, wasm_bytes: &[u8]) -> Result<Module, Errno> {
        let _hdr = extract_target_header(wasm_bytes).map_err(|_| Errno::Enoexec)?;
        let mut hasher = Sha256::new();
        hasher.update(wasm_bytes);
        let mut key = [0_u8; 32];
        key.copy_from_slice(&hasher.finalize());
        if let Some(m) = self.module_cache.get(&key) {
            return Ok(m.clone());
        }
        let compiled = Module::new(&self.engine, wasm_bytes).map_err(|_| Errno::Enoexec)?;
        validate_v2_module(wasm_bytes, &compiled).map_err(|_| Errno::Enoexec)?;
        self.module_cache.insert(key, compiled.clone());
        Ok(compiled)
    }

    fn emit_live_output(&mut self, bytes: &[u8], is_stderr: bool, through_tty: bool) -> Result<(), Errno> {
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
}

struct EpochTickerInner {
    state: Mutex<EpochTickerState>,
    cvar: Condvar,
}

struct EpochTickerState {
    active_runs: usize,
    shutdown: bool,
}

struct EpochRunGuard {
    ticker: Arc<EpochTickerInner>,
}

impl EpochRunGuard {
    fn enter(ticker: Arc<EpochTickerInner>) -> Self {
        if let Ok(mut st) = ticker.state.lock() {
            st.active_runs = st.active_runs.saturating_add(1);
            ticker.cvar.notify_one();
        }
        Self { ticker }
    }
}

impl Drop for EpochRunGuard {
    fn drop(&mut self) {
        if let Ok(mut st) = self.ticker.state.lock() {
            st.active_runs = st.active_runs.saturating_sub(1);
        }
    }
}

/// Single OS runtime factory (`1 VM run = 1 vCPU = 1 wasmtime::Store`).
pub struct WasmOs {
    engine: Engine,
    cache: Option<Cache>,
    budget: Arc<MemoryBudget>,
    ticker: Arc<EpochTickerInner>,
    bins: BTreeMap<String, Module>,
    bin_bytes: BTreeMap<String, Arc<[u8]>>,
    entropy: Arc<dyn Entropy>,
}

impl Drop for WasmOs {
    fn drop(&mut self) {
        if let Ok(mut st) = self.ticker.state.lock() {
            st.shutdown = true;
            self.ticker.cvar.notify_all();
        }
    }
}

impl WasmOs {
    pub fn new(memory_limit_bytes: u64) -> Result<Self, KernelError> {
        Self::with_cache_dir(memory_limit_bytes, None)
    }

    /// Create a [`WasmOs`] instance optionally backed by an on-disk Wasmtime
    /// compilation cache at `cache_dir` (speeds up cold starts across runs).
    pub fn with_cache_dir(
        memory_limit_bytes: u64,
        cache_dir: Option<&std::path::Path>,
    ) -> Result<Self, KernelError> {
        let mut cfg = Config::new();
        cfg.wasm_memory64(true);
        cfg.wasm_exceptions(true);
        cfg.wasm_function_references(true);
        cfg.wasm_gc(true);
        cfg.wasm_tail_call(true);
        cfg.wasm_extended_const(true);
        cfg.wasm_bulk_memory(true);
        cfg.wasm_multi_value(true);
        cfg.wasm_reference_types(true);
        cfg.wasm_simd(true);
        cfg.wasm_threads(true);
        cfg.epoch_interruption(true);
        cfg.max_wasm_stack(8 << 20);
        cfg.async_stack_size(16 << 20);
        cfg.memory_reservation(512 << 20);
        cfg.memory_may_move(false);

        let cache = if let Some(dir) = cache_dir {
            let abs_dir = if dir.is_absolute() {
                dir.to_path_buf()
            } else {
                std::env::current_dir()
                    .map(|cwd| cwd.join(dir))
                    .unwrap_or_else(|_| dir.to_path_buf())
            };
            let mut cache_cfg = CacheConfig::new();
            cache_cfg.with_directory(abs_dir);
            cache_cfg.with_baseline_compression_level(1);
            let c = Cache::new(cache_cfg)?;
            cfg.cache(Some(c.clone()));
            Some(c)
        } else {
            None
        };

        let engine = Engine::new(&cfg)?;
        let budget = MemoryBudget::new(memory_limit_bytes);
        let ticker = Arc::new(EpochTickerInner {
            state: Mutex::new(EpochTickerState {
                active_runs: 0,
                shutdown: false,
            }),
            cvar: Condvar::new(),
        });
        let ticker_bg = Arc::clone(&ticker);
        let engine_bg = engine.clone();
        let _ = std::thread::Builder::new()
            .name("wasmos-epoch".into())
            .spawn(move || loop {
                let should_tick = {
                    let Ok(mut guard) = ticker_bg.state.lock() else {
                        break;
                    };
                    while !guard.shutdown && guard.active_runs == 0 {
                        let Ok(next) = ticker_bg.cvar.wait(guard) else {
                            return;
                        };
                        guard = next;
                    }
                    if guard.shutdown {
                        break;
                    }
                    guard.active_runs > 0
                };
                if should_tick {
                    std::thread::sleep(Duration::from_millis(2));
                    engine_bg.increment_epoch();
                }
            });
        Ok(Self {
            engine,
            cache,
            budget,
            ticker,
            bins: BTreeMap::new(),
            bin_bytes: BTreeMap::new(),
            entropy: Arc::new(HostEntropy),
        })
    }

    /// Override the entropy provider used for `getrandom`, `/dev/urandom`,
    /// `/dev/random`, and `AT_RANDOM`.
    ///
    /// Defaults to [`HostEntropy`] (the host CSPRNG).
    #[must_use]
    pub fn with_entropy(mut self, entropy: Arc<dyn Entropy>) -> Self {
        self.entropy = entropy;
        self
    }

    /// Returns `(hits, misses)` for the on-disk compilation cache, if enabled.
    #[must_use]
    pub fn cache_stats(&self) -> Option<(usize, usize)> {
        self.cache.as_ref().map(|c| (c.cache_hits(), c.cache_misses()))
    }

    #[must_use]
    pub fn budget(&self) -> &Arc<MemoryBudget> {
        &self.budget
    }

    /// Parse and validate the `submilli.target` section and compile the Wasm module.
    pub fn compile(&self, wasm_bytes: &[u8]) -> Result<(Module, TargetHeader), KernelError> {
        let header = extract_target_header(wasm_bytes)?;
        let module = Module::new(&self.engine, wasm_bytes)?;
        validate_v2_module(wasm_bytes, &module)?;
        Ok((module, header))
    }

    /// Register an executable at `path` for `execve` and `run_registered`.
    pub fn register_binary(&mut self, path: &str, wasm_bytes: &[u8]) -> Result<TargetHeader, KernelError> {
        let (module, hdr) = self.compile(wasm_bytes)?;
        let shared: Arc<[u8]> = Arc::from(wasm_bytes.to_vec());
        self.bins.insert(path.to_string(), module);
        self.bin_bytes.insert(path.to_string(), shared);
        Ok(hdr)
    }

    /// Compile `wasm_bytes` once and mount it at `primary_path` plus `symlinks` (e.g. BusyBox applets).
    pub fn register_multicall_binary(
        &mut self,
        primary_path: &str,
        symlinks: &[&str],
        wasm_bytes: &[u8],
    ) -> Result<TargetHeader, KernelError> {
        let (module, hdr) = self.compile(wasm_bytes)?;
        let shared: Arc<[u8]> = Arc::from(wasm_bytes.to_vec());
        for &sym in symlinks {
            self.bins.insert(sym.to_string(), module.clone());
            self.bin_bytes.insert(sym.to_string(), Arc::clone(&shared));
        }
        self.bins.insert(primary_path.to_string(), module);
        self.bin_bytes.insert(primary_path.to_string(), shared);
        Ok(hdr)
    }

    /// Execute a previously registered VFS binary inside one `wasmtime::Store`.
    pub async fn run_registered(
        &self,
        path: &str,
        argv: &[&str],
        env: &[&str],
        stdin: &[u8],
    ) -> Result<RunOutput, KernelError> {
        let module = self
            .bins
            .get(path)
            .cloned()
            .ok_or(KernelError::InvalidBinary(Errno::Enoent))?;
        let wasm_bytes = self
            .bin_bytes
            .get(path)
            .cloned()
            .ok_or(KernelError::InvalidBinary(Errno::Enoent))?;
        self.run_module_with_vfs(
            path,
            wasm_bytes,
            module,
            BaseImage::new(),
            Vec::new(),
            argv,
            env,
            "/",
            false,
            false,
            WinSize::default(),
            stdin,
            NetworkConfig::default(),
            None,
            None,
        )
        .await
    }

    /// Execute `wasm_bytes` with `argv`, `env`, and `stdin` inside one `wasmtime::Store`.
    pub async fn run_command(
        &self,
        wasm_bytes: &[u8],
        argv: &[&str],
        env: &[&str],
        stdin: &[u8],
    ) -> Result<RunOutput, KernelError> {
        let (module, _target_hdr) = self.compile(wasm_bytes)?;
        let exe_path = argv.first().copied().unwrap_or("/bin/app");
        let shared: Arc<[u8]> = Arc::from(wasm_bytes.to_vec());
        self.run_module_with_vfs(
            exe_path,
            shared,
            module,
            BaseImage::new(),
            Vec::new(),
            argv,
            env,
            "/",
            false,
            false,
            WinSize::default(),
            stdin,
            NetworkConfig::default(),
            None,
            None,
        )
        .await
    }

    /// Boots a full interactive or batch VM from [`VmRunConfig`] inside a single `wasmtime::Store`.
    pub async fn run_vm(
        &self,
        mut config: VmRunConfig,
        input_rx: Option<mpsc::UnboundedReceiver<VmInputEvent>>,
        output_tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    ) -> Result<RunOutput, KernelError> {
        for (p, bytes) in &self.bin_bytes {
            config.base_image.insert_file(p, 0o755, Arc::clone(bytes));
        }

        let mut vfs_probe = Vfs::from_base_image(&config.base_image, Arc::clone(&self.budget));
        for b in &config.binds {
            vfs_probe.add_bind_mount(&b.guest_prefix, b.host_root.clone(), b.read_only);
        }

        let raw_prog = config
            .argv
            .first()
            .cloned()
            .unwrap_or_else(|| "/bin/sh".to_string());
        let empty_view = ProcView {
            current_pid: 1,
            mem_total_bytes: self.budget.limit(),
            mem_used_bytes: 0,
            uptime_secs: 0,
            procs: BTreeMap::new(),
        };

        let (resolved_exe, final_argv, wasm_bytes) = resolve_executable_or_shebang(
            &vfs_probe,
            &config.workdir,
            &raw_prog,
            &config.argv,
            &config.env,
            &empty_view,
        )
        .map_err(KernelError::InvalidBinary)?;

        let (root_module, _) = self.compile(&wasm_bytes)?;
        let shared_root: Arc<[u8]> = Arc::from(wasm_bytes);
        let argv_refs: Vec<&str> = final_argv.iter().map(String::as_str).collect();
        let env_refs: Vec<&str> = config.env.iter().map(String::as_str).collect();

        self.run_module_with_vfs(
            &resolved_exe,
            shared_root,
            root_module,
            config.base_image,
            config.binds,
            &argv_refs,
            &env_refs,
            &config.workdir,
            config.interactive_tty,
            config.raw_host_tty,
            config.initial_winsize,
            &config.initial_stdin,
            config.network,
            input_rx,
            output_tx,
        )
        .await
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn run_module_with_vfs(
        &self,
        exe_path: &str,
        wasm_bytes: Arc<[u8]>,
        module: Module,
        mut base_image: BaseImage,
        binds: Vec<BindMount>,
        argv: &[&str],
        env: &[&str],
        workdir: &str,
        interactive_tty: bool,
        raw_host_tty: bool,
        initial_winsize: WinSize,
        stdin: &[u8],
        network: NetworkConfig,
        mut input_rx: Option<mpsc::UnboundedReceiver<VmInputEvent>>,
        output_tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    ) -> Result<RunOutput, KernelError> {
        for (p, bytes) in &self.bin_bytes {
            base_image.insert_file(p, 0o755, Arc::clone(bytes));
        }

        // Seed `/etc/resolv.conf` when external networking is enabled if not overridden in VFS!
        if network.mode.allows_external() {
            let mut resolv = String::from("# Generated by WasmOS\noptions timeout:2 attempts:2\n");
            if network.dns_servers.is_empty() {
                resolv.push_str("nameserver 1.1.1.1\nnameserver 8.8.8.8\n");
            } else {
                for ns in &network.dns_servers {
                    resolv.push_str(&format!("nameserver {ns}\n"));
                }
            }
            base_image.insert_file("/etc/resolv.conf", 0o644, resolv.into_bytes());
        }

        let mut vfs = Vfs::from_base_image(&base_image, Arc::clone(&self.budget));
        for b in binds {
            vfs.add_bind_mount(&b.guest_prefix, b.host_root, b.read_only);
        }

        let mut tty = Tty::new(interactive_tty, raw_host_tty);
        tty.winsize = initial_winsize;
        if interactive_tty {
            if !stdin.is_empty() {
                let _ = tty.feed_input(stdin);
            }
            if input_rx.is_none() {
                tty.host_eof = true;
            }
        }

        let _epoch_guard = EpochRunGuard::enter(Arc::clone(&self.ticker));
        let mut linker: Linker<StoreState> = Linker::new(&self.engine);
        register_syscalls(&mut linker)?;

        let (net_wake_tx, mut net_wake_rx) = mpsc::unbounded_channel::<()>();
        let tty_wq = WaitQueue::new();
        let net = NetSubsystem::new(network, Arc::clone(&self.budget), net_wake_tx);

        let mut state = StoreState {
            engine: self.engine.clone(),
            limiter: StoreBudgetLimiter::new(Arc::clone(&self.budget)),
            budget: Arc::clone(&self.budget),
            boot_instant: Instant::now(),
            vfs,
            tty,
            tty_wq,
            net,
            bins: self.bins.clone(),
            bin_bytes: self.bin_bytes.clone(),
            module_cache: BTreeMap::new(),
            free_memories: Vec::new(),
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
            stdin_data: stdin.to_vec(),
            stdin_pos: 0,
            stdout_buf: BudgetedVec::new(Arc::clone(&self.budget)),
            stderr_buf: BudgetedVec::new(Arc::clone(&self.budget)),
            live_out_tx: output_tx,
            entropy: Arc::clone(&self.entropy),
            sig2: signals_v2::SignalsV2::default(),
        };

        let mut root_fds = BTreeMap::new();
        if interactive_tty {
            let tty_ofd = state.alloc_ofd(OpenFileKind::Tty, O_RDWR);
            state.retain_ofd(tty_ofd);
            state.retain_ofd(tty_ofd);
            root_fds.insert(
                0,
                FdEntry {
                    ofd_id: tty_ofd,
                    cloexec: false,
                },
            );
            root_fds.insert(
                1,
                FdEntry {
                    ofd_id: tty_ofd,
                    cloexec: false,
                },
            );
            root_fds.insert(
                2,
                FdEntry {
                    ofd_id: tty_ofd,
                    cloexec: false,
                },
            );
        } else {
            let in_ofd = state.alloc_ofd(OpenFileKind::StdinPipe, 0);
            let out_ofd = state.alloc_ofd(OpenFileKind::StdoutCapture, O_WRONLY);
            let err_ofd = state.alloc_ofd(OpenFileKind::StderrCapture, O_WRONLY);
            root_fds.insert(
                0,
                FdEntry {
                    ofd_id: in_ofd,
                    cloexec: false,
                },
            );
            root_fds.insert(
                1,
                FdEntry {
                    ofd_id: out_ofd,
                    cloexec: false,
                },
            );
            root_fds.insert(
                2,
                FdEntry {
                    ofd_id: err_ofd,
                    cloexec: false,
                },
            );
        }

        let mut store = Store::new(&self.engine, state);
        store.limiter_async(|s| &mut s.limiter);
        store.set_epoch_deadline(1_000_000);
        store.epoch_deadline_release_task_fiber(1);

        let norm_exe = normalize_lexical(exe_path);
        let norm_cwd = normalize_lexical(workdir);
        let spawned = spawn_fresh_image(
            &mut linker,
            &mut store,
            &norm_exe,
            &norm_cwd,
            Arc::clone(&wasm_bytes),
            &module,
            argv,
            env,
        )
        .await?;
        let start_fn = spawned
            .instance
            .get_typed_func::<(), ()>(&mut store, "_start")
            .map_err(|_| KernelError::MissingExport("_start"))?;
        let root_fiber = store.spawn_task_fiber(start_fn, ())?;

        store.data_mut().threads.insert(
            1,
            ThreadEntry {
                tid: 1,
                pid: 1,
                entry_boot_ptr: None,
                frame_buf_addr: None,
                extra_tls_vma: None,
                tls_base: spawned.tls_base,
                stack_pointer: spawned.stack_pointer,
                saved_sp: spawned.saved_sp,
                kb_addr: spawned.kb_addr,
                dso_tls_bases: spawned.dso_tls_bases,
                sig_blocked: 0,
                sig_pending: 0,
                clear_child_tid: 0,
                robust_list_head: 0,
                fiber_id: Some(root_fiber),
                wait_reason: None,
                thread_exit_code: None,
                fork_requested: None,
                clone_thread_requested: None,
                dlopen_requested: None,
                dlopen_result: None,
                spawn_requested: None,
                spawn_result: None,
            },
        );
        store.data_mut().processes.insert(
            1,
            ProcessEntry {
                pid: 1,
                ppid: 0,
                pgid: 1,
                sid: 1,
                exe_path: norm_exe,
                argv: argv.iter().map(|&s| s.to_string()).collect(),
                env: env.iter().map(|&s| s.to_string()).collect(),
                wasm_bytes,
                module,
                memory: spawned.memory,
                mem_id: 1,
                brk_pos: spawned.brk_start,
                free_vmas: BTreeMap::new(),
                mmap_tails: BTreeMap::new(),
                shared_mmaps: BTreeMap::new(),
                fds: root_fds,
                cwd: norm_cwd,
                umask: 0o022,
                sig_actions: SignalActions::default(),
                sig_pending: 0,
                stopped: false,
                stop_report: None,
                continue_report: false,
                threads: vec![1],
                group_exit_status: None,
                exec_requested: None,
                dyn_state: spawned.dyn_state,
            },
        );
        store.data_mut().enqueue_runnable(1);

        // 1-vCPU cooperative & 2ms-epoch-preemptive fiber scheduler loop inside our single `wasmtime::Store`!
        while !store.data().processes.is_empty() {
            // 1. Drain non-blocking host TTY / resize events.
            if let Some(rx) = &mut input_rx {
                loop {
                    match rx.try_recv() {
                        Ok(ev) => apply_host_event(store.data_mut(), ev)?,
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            apply_host_event(store.data_mut(), VmInputEvent::Eof)?;
                            input_rx = None;
                            break;
                        }
                    }
                }
            }

            // 1b. Drain non-blocking async network readiness wakeups (`fdnotifier`).
            let mut had_net_wake = false;
            while net_wake_rx.try_recv().is_ok() {
                had_net_wake = true;
            }
            if had_net_wake {
                store
                    .data_mut()
                    .wake_matching(|r| matches!(r, WaitReason::NetIo | WaitReason::Poll { .. }));
            }

            // 2. Wake any expired `nanosleep` / `ppoll` / `pselect6` / `epoll_pwait` / `futex` timers.
            let now = Instant::now();
            store.data_mut().wake_matching(|r| match r {
                WaitReason::Sleep(dl) => now >= dl,
                WaitReason::Poll {
                    deadline: Some(dl),
                }
                | WaitReason::Futex {
                    deadline: Some(dl),
                    ..
                } => now >= dl,
                _ => false,
            });

            // 3. Step next runnable thread fiber on our single vCPU!
            if let Some(tid) = store.data_mut().run_queue.pop_front() {
                let pre_step = {
                    let s = store.data_mut();
                    if let Some(t) = s.threads.get(&tid) {
                        let pid = t.pid;
                        s.current_tid = tid;
                        s.current_pid = pid;
                        let sig_blocked = t.sig_blocked;
                        let fiber_id = t.fiber_id;
                        if let Some(p) = s.processes.get(&pid) {
                            if p.stopped {
                                None
                            } else {
                                Some((pid, fiber_id, sig_blocked))
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };
                let Some((pid, fiber_opt, sig_blocked)) = pre_step else {
                    continue;
                };

                // Preemptive fatal/stop signal check (handles `SIGINT` / `SIGKILL` / `SIGSTOP` even in tight `while (1) {}` loops!)
                let preempt_action = {
                    let s = store.data_mut();
                    let combined = s.threads.get(&tid).map_or(0, |t| t.sig_pending)
                        | s.processes.get(&pid).map_or(0, |p| p.sig_pending);
                    let deliverable = combined & !sig_blocked;
                    let mut chosen: Option<(u8, bool)> = None; // (sig, is_fatal_terminate)
                    if (combined & sig_bit(SIGKILL)) != 0 {
                        chosen = Some((SIGKILL, true));
                    } else if (combined & sig_bit(SIGSTOP)) != 0 {
                        chosen = Some((SIGSTOP, false));
                    } else if deliverable != 0 {
                        let mut rem = deliverable;
                        while rem != 0 {
                            let bit_idx = rem.trailing_zeros();
                            let Ok(cand) = u8::try_from(bit_idx.saturating_add(1)) else {
                                break;
                            };
                            rem &= !sig_bit(cand);
                            let act = s
                                .processes
                                .get(&pid)
                                .and_then(|p| p.sig_actions.get(cand))
                                .unwrap_or_default();
                            if act.handler == SIG_DFL {
                                match default_action(cand) {
                                    DefaultSignalAction::Terminate => {
                                        chosen = Some((cand, true));
                                        break;
                                    }
                                    DefaultSignalAction::Stop => {
                                        chosen = Some((cand, false));
                                        break;
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                    if let Some((sig, false)) = chosen {
                        if let Some(t) = s.threads.get_mut(&tid) {
                            t.sig_pending &= !sig_bit(sig);
                        }
                        if let Some(p) = s.processes.get_mut(&pid) {
                            p.sig_pending &= !sig_bit(sig);
                            p.stopped = true;
                            p.stop_report = Some(sig);
                            let ppid = p.ppid;
                            s.wake_wait4_parent(ppid);
                        }
                    }
                    chosen
                };
                if let Some((sig, is_fatal)) = preempt_action {
                    if is_fatal {
                        finish_process(&mut store, pid, i32::from(sig)).await?;
                        if pid == 1 {
                            break;
                        }
                    }
                    continue;
                }

                let Some(fiber_id) = fiber_opt else {
                    continue;
                };

                activate_thread_before_step(&mut store, pid, tid).await?;
                signals_v2::prepare_step(&self.engine, &mut store, tid);
                let step_res = store.step_task_fiber(fiber_id).await;
                store.clear_signal_poll();
                store.set_epoch_deadline(1_000_000);
                save_thread_after_step(&mut store, pid, tid);

                // Inspect post-step transition (`exit_group`, `exit`, `execve`, `dlopen`, `thread_clone`, `fork`, `Suspended`, or `Completed`).
                let (group_exit, thread_exit, exec_req, dlopen_req, clone_req, fork_req, spawn_req) = {
                    let s = store.data_mut();
                    if let Some(t) = s.threads.get_mut(&tid) {
                        if matches!(step_res, Ok(FiberStep::Completed) | Err(_)) {
                            t.fiber_id = None;
                        }
                    }
                    let (g_exit, e_req) = if let Some(p) = s.processes.get_mut(&pid) {
                        (p.group_exit_status, p.exec_requested.take())
                    } else {
                        (None, None)
                    };
                    let (t_exit, dl_req, c_req, f_req, s_req) = if let Some(t) = s.threads.get_mut(&tid) {
                        (
                            t.thread_exit_code.take(),
                            t.dlopen_requested.take(),
                            t.clone_thread_requested.take(),
                            if matches!(step_res, Ok(FiberStep::Completed)) {
                                t.fork_requested.take()
                            } else {
                                None
                            },
                            t.spawn_requested.take(),
                        )
                    } else {
                        (None, None, None, None, None)
                    };
                    (g_exit, t_exit, e_req, dl_req, c_req, f_req, s_req)
                };

                if let Some(req) = spawn_req {
                    if group_exit.is_none() && thread_exit.is_none() && exec_req.is_none() {
                        let _ = step_res?;
                        spawn_new_process(&mut linker, &mut store, pid, tid, req).await?;
                        continue;
                    }
                    // The caller is gone; so is the child it asked for.
                    release_fd_table(store.data_mut(), req.fds);
                }

                if let Some(wstatus) = group_exit {
                    finish_process(&mut store, pid, wstatus).await?;
                    if pid == 1 {
                        break;
                    }
                    continue;
                }

                if let Some(code) = thread_exit {
                    let proc_exited = finish_single_thread(&mut store, tid, code).await?;
                    if proc_exited && pid == 1 {
                        break;
                    }
                    continue;
                }

                if let Some(req) = exec_req {
                    exec_replace_process(&mut linker, &mut store, pid, req).await?;
                    continue;
                }

                if let Some(dl_req) = dlopen_req {
                    let _ = step_res?;
                    handle_dlopen_request(&mut linker, &mut store, pid, tid, dl_req).await?;
                    continue;
                }

                if let Some(c_req) = clone_req {
                    let _ = step_res?;
                    spawn_cloned_thread(&mut linker, &mut store, pid, tid, c_req).await?;
                    continue;
                }

                if let Some(f_req) = fork_req {
                    let _ = step_res?;
                    clone_forked_process(&mut linker, &mut store, pid, tid, f_req).await?;
                    continue;
                }

                match step_res {
                    Ok(FiberStep::Suspended) => {
                        let still_runnable = {
                            let s = store.data();
                            s.threads.get(&tid).is_some_and(|t| {
                                t.wait_reason.is_none()
                                    && s.processes.get(&t.pid).is_some_and(|p| !p.stopped)
                            })
                        };
                        if still_runnable {
                            store.data_mut().enqueue_runnable(tid);
                        }
                    }
                    Ok(FiberStep::Completed) => {
                        let proc_exited = finish_single_thread(&mut store, tid, 0).await?;
                        if proc_exited && pid == 1 {
                            break;
                        }
                    }
                    Err(err) => return Err(KernelError::Wasmtime(err)),
                }
                continue;
            }

            // 4. All live threads are blocked! Determine next wakeup event asynchronously.
            let earliest_deadline = store
                .data()
                .threads
                .values()
                .filter(|t| {
                    store
                        .data()
                        .processes
                        .get(&t.pid)
                        .is_some_and(|p| !p.stopped)
                })
                .filter_map(|t| match t.wait_reason {
                    Some(WaitReason::Sleep(dl)) => Some(dl),
                    Some(
                        WaitReason::Poll {
                            deadline: Some(dl),
                        }
                        | WaitReason::Futex {
                            deadline: Some(dl),
                            ..
                        },
                    ) => Some(dl),
                    _ => None,
                })
                .min();

            let has_net_waiters = store.data().threads.values().any(|t| {
                store
                    .data()
                    .processes
                    .get(&t.pid)
                    .is_some_and(|p| !p.stopped)
                    && matches!(t.wait_reason, Some(WaitReason::NetIo | WaitReason::Poll { .. }))
            }) && !store.data().net.sockets.is_empty();

            match (&mut input_rx, earliest_deadline) {
                (Some(rx), Some(dl)) => {
                    let sleep_dur = dl.saturating_duration_since(Instant::now());
                    tokio::select! {
                        ev = rx.recv() => {
                            if let Some(ev) = ev {
                                apply_host_event(store.data_mut(), ev)?;
                            } else {
                                apply_host_event(store.data_mut(), VmInputEvent::Eof)?;
                                input_rx = None;
                            }
                        }
                        _ = net_wake_rx.recv() => {
                            store.data_mut().wake_matching(|r| matches!(r, WaitReason::NetIo | WaitReason::Poll { .. }));
                        }
                        () = tokio::time::sleep(sleep_dur) => {}
                    }
                }
                (Some(rx), None) => {
                    tokio::select! {
                        ev = rx.recv() => {
                            if let Some(ev) = ev {
                                apply_host_event(store.data_mut(), ev)?;
                            } else {
                                apply_host_event(store.data_mut(), VmInputEvent::Eof)?;
                                input_rx = None;
                            }
                        }
                        _ = net_wake_rx.recv() => {
                            store.data_mut().wake_matching(|r| matches!(r, WaitReason::NetIo | WaitReason::Poll { .. }));
                        }
                    }
                }
                (None, Some(dl)) => {
                    let sleep_dur = dl.saturating_duration_since(Instant::now());
                    tokio::select! {
                        _ = net_wake_rx.recv() => {
                            store.data_mut().wake_matching(|r| matches!(r, WaitReason::NetIo | WaitReason::Poll { .. }));
                        }
                        () = tokio::time::sleep(sleep_dur) => {}
                    }
                }
                (None, None) => {
                    if has_net_waiters && net_wake_rx.recv().await.is_some() {
                        store.data_mut().wake_matching(|r| {
                            matches!(r, WaitReason::NetIo | WaitReason::Poll { .. })
                        });
                        continue;
                    }
                    // Deadlock safeguard: no external input channel, no active socket waiter, and no timer.
                    break;
                }
            }
        }

        // Abort any remaining background fibers (`sleep 100 &`) cleanly before dropping `Store`.
        let leftover_fibers: Vec<u64> = store
            .data_mut()
            .threads
            .values_mut()
            .filter_map(|t| t.fiber_id.take())
            .collect();
        for fid in leftover_fibers {
            store.abort_task_fiber(fid);
        }

        let root_wstatus = store
            .data()
            .zombies
            .get(&1)
            .map_or(0, |z| z.wait_status);
        let exit_code = if (root_wstatus & 0x7f) != 0 {
            128_i32.saturating_add(root_wstatus & 0x7f)
        } else {
            (root_wstatus >> 8) & 0xff
        };
        let stdout = store.data().stdout_buf.as_slice().to_vec();
        let stderr = store.data().stderr_buf.as_slice().to_vec();
        Ok(RunOutput {
            exit_code,
            stdout,
            stderr,
        })
    }
}

fn apply_host_event(state: &mut StoreState, ev: VmInputEvent) -> Result<(), KernelError> {
    match ev {
        VmInputEvent::Input(bytes) => {
            let feed = state.tty.feed_input(&bytes);
            if !feed.echo_bytes.is_empty() {
                if let Some(tx) = &state.live_out_tx {
                    let _ = tx.send(feed.echo_bytes);
                } else {
                    let _ = state.stdout_buf.try_extend_from_slice(&feed.echo_bytes);
                }
            }
            for (pgid, sig) in feed.pgid_signals {
                state.send_signal_to_pgid(pgid, sig);
            }
            if state.tty.can_read_immediately() {
                state.tty_wq.notify(POLLIN | EPOLLRDNORM);
                state.wake_matching(|r| matches!(r, WaitReason::TtyRead | WaitReason::Poll { .. }));
            }
        }
        VmInputEvent::Resize(ws) => {
            if let Some((pgid, sig)) = state.tty.set_winsize(ws) {
                state.send_signal_to_pgid(pgid, sig);
            }
        }
        VmInputEvent::Eof => {
            state.tty.host_eof = true;
            state.tty_wq.notify(POLLIN | POLLHUP | EPOLLRDHUP);
            state.wake_matching(|r| matches!(r, WaitReason::TtyRead | WaitReason::Poll { .. }));
        }
    }
    Ok(())
}

struct SpawnedImage {
    memory: Memory,
    instance: Instance,
    tls_base: Option<Global>,
    stack_pointer: Global,
    saved_sp: i64,
    kb_addr: u64,
    dso_tls_bases: Vec<i64>,
    brk_start: u64,
    dyn_state: Option<DynamicProcessState>,
}

const WASM_PAGE_SHIFT: u32 = 16;
const DYNAMIC_MAIN_STACK_BYTES: u64 = 8 << 20;
const DYNAMIC_KB_BYTES: u64 = kernel_block::BYTES;

fn align_up_pow2(val: u64, align: u64) -> u64 {
    let eff = align.max(1);
    let mask = eff.saturating_sub(1);
    val.saturating_add(mask) & !mask
}

fn bytes_to_pages(bytes: u64) -> u64 {
    align_up_pow2(bytes, WASM_PAGE_SIZE) >> WASM_PAGE_SHIFT
}

fn init_kernel_block_at(
    store: &mut Store<StoreState>,
    mem: Memory,
    kb_addr: u64,
    buf_start: u64,
    buf_end: u64,
) -> Result<(), KernelError> {
    let init = kernel_block::KernelBlock {
        state: kernel_block::STATE_RUNNING,
        signal_pending: 0,
        frame_buf_start: buf_start,
        frame_buf_end: buf_end,
        frame_buf_top: buf_start,
        fork_result: 0,
        sig_depth: 0,
    }
    .encode();
    let off = usize::try_from(kb_addr).map_err(|_| KernelError::InvalidBinary(Errno::Efault))?;
    mem.write(&mut *store, off, &init)?;
    Ok(())
}

async fn kernel_memory_new(
    store: &mut Store<StoreState>,
    ty: MemoryType,
) -> wasmtime::Result<Memory> {
    store.data_mut().limiter.allow_memory_grow = true;
    let res = Memory::new_async(&mut *store, ty).await;
    store.data_mut().limiter.allow_memory_grow = false;
    res
}

async fn kernel_memory_grow_async(
    store: &mut Store<StoreState>,
    mem: Memory,
    delta: u64,
) -> wasmtime::Result<u64> {
    store.data_mut().limiter.allow_memory_grow = true;
    let res = mem.grow_async(&mut *store, delta).await;
    store.data_mut().limiter.allow_memory_grow = false;
    res
}

async fn kernel_memory_reset_and_decommit(
    store: &mut Store<StoreState>,
    mem: Memory,
    target_pages: u64,
) -> wasmtime::Result<()> {
    store.data_mut().limiter.allow_memory_grow = true;
    let res = mem.reset_and_decommit(&mut *store, target_pages).await;
    store.data_mut().limiter.allow_memory_grow = false;
    res
}

fn kernel_memory_grow_on_fiber(
    caller: &mut Caller<'_, StoreState>,
    mem: Memory,
    delta: u64,
) -> wasmtime::Result<u64> {
    caller.data_mut().limiter.allow_memory_grow = true;
    let res = mem.grow_on_fiber(&mut *caller, delta);
    caller.data_mut().limiter.allow_memory_grow = false;
    res
}

async fn allocate_or_reuse_memory(
    store: &mut Store<StoreState>,
    init_pages: u64,
) -> Result<Memory, KernelError> {
    if let Some(mem) = store.data_mut().free_memories.pop() {
        kernel_memory_reset_and_decommit(store, mem, init_pages).await?;
        return Ok(mem);
    }
    let mut mem_ty = MemoryTypeBuilder::default();
    mem_ty.memory64(true);
    mem_ty.min(SLOT_IDLE_PAGES);
    let mem = kernel_memory_new(store, mem_ty.build()?).await?;
    if init_pages > SLOT_IDLE_PAGES {
        kernel_memory_grow_async(store, mem, init_pages.saturating_sub(SLOT_IDLE_PAGES)).await?;
    }
    Ok(mem)
}

async fn recycle_memory_slot(store: &mut Store<StoreState>, mem: Memory) -> Result<(), KernelError> {
    let old_pages = mem.size(&*store);
    kernel_memory_reset_and_decommit(store, mem, SLOT_IDLE_PAGES).await?;
    if old_pages > SLOT_IDLE_PAGES {
        let shrunk_bytes = old_pages
            .saturating_sub(SLOT_IDLE_PAGES)
            .saturating_mul(WASM_PAGE_SIZE);
        store.data_mut().limiter.release_shrunk_bytes(shrunk_bytes);
    }
    store.data_mut().free_memories.push(mem);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn spawn_fresh_image(
    linker: &mut Linker<StoreState>,
    store: &mut Store<StoreState>,
    exe_path: &str,
    cwd: &str,
    wasm_bytes: Arc<[u8]>,
    module: &Module,
    argv: &[&str],
    env: &[&str],
) -> Result<SpawnedImage, KernelError> {
    if has_dylink_section(&wasm_bytes) {
        return spawn_dynamic_image(linker, store, exe_path, cwd, wasm_bytes, module, argv, env)
            .await;
    }

    let min_pages = find_imported_memory_min(module)?;
    let fb_pages = bytes_to_pages(FORK_FRAME_BUF_BYTES).max(1);
    let extra_pages = 1_u64.saturating_add(fb_pages);
    let init_pages = min_pages.saturating_add(extra_pages);
    let mem = allocate_or_reuse_memory(store, init_pages).await?;
    let loaded = load_static_image(linker, store, module, mem, min_pages, init_pages, argv, env).await;
    if loaded.is_err() {
        // A failed `SYS_spawn` reports the error to its caller; it must not keep the slot.
        recycle_memory_slot(store, mem).await?;
    }
    loaded
}

#[allow(clippy::too_many_arguments)]
async fn load_static_image(
    linker: &mut Linker<StoreState>,
    store: &mut Store<StoreState>,
    module: &Module,
    mem: Memory,
    min_pages: u64,
    init_pages: u64,
    argv: &[&str],
    env: &[&str],
) -> Result<SpawnedImage, KernelError> {
    let (instance, kb_global) = instantiate_with_memory(linker, &mut *store, module, mem).await?;
    let (tls_base, stack_pointer) = extract_process_globals(&mut *store, &instance)?;

    let aux_page_base = min_pages.saturating_mul(WASM_PAGE_SIZE);
    let frame_buf_start = aux_page_base.saturating_add(WASM_PAGE_SIZE);
    let frame_buf_end = frame_buf_start.saturating_add(FORK_FRAME_BUF_BYTES);
    let brk_start = init_pages.saturating_mul(WASM_PAGE_SIZE);

    let sp_val = write_initial_stack(&mut *store, mem, &stack_pointer, argv, env, aux_page_base)?;
    let sp_i64 = i64::try_from(sp_val).unwrap_or(0);
    stack_pointer.set(&mut *store, Val::I64(sp_i64))?;

    let kb_addr = frame_buf_start;
    init_kernel_block_at(
        &mut *store,
        mem,
        kb_addr,
        frame_buf_start.saturating_add(DYNAMIC_KB_BYTES),
        frame_buf_end,
    )?;
    if let Some(kb_global) = kb_global {
        kb_global.set(&mut *store, Val::I64(i64::from_ne_bytes(kb_addr.to_ne_bytes())))?;
    }
    Ok(SpawnedImage {
        memory: mem,
        instance,
        tls_base: Some(tls_base),
        stack_pointer,
        saved_sp: sp_i64,
        kb_addr,
        dso_tls_bases: Vec::new(),
        brk_start,
        dyn_state: None,
    })
}

async fn exec_replace_process(
    linker: &mut Linker<StoreState>,
    store: &mut Store<StoreState>,
    pid: i32,
    req: ExecRequest,
) -> Result<(), KernelError> {
    let (old_mem, old_tids, cur_cwd) = {
        let p = store
            .data()
            .processes
            .get(&pid)
            .ok_or_else(|| KernelError::ProcessFault("missing process on execve".into()))?;
        (p.memory, p.threads.clone(), p.cwd.clone())
    };
    let mut fibers_to_abort = Vec::new();
    {
        let s = store.data_mut();
        s.run_queue.retain(|t| !old_tids.contains(t));
        s.futex_waiters.retain(|w| !old_tids.contains(&w.tid));
        s.sig2.forget_process(pid);
        for old_tid in old_tids {
            s.sig2.forget_thread(old_tid);
            if let Some(mut t) = s.threads.remove(&old_tid) {
                if let Some(fid) = t.fiber_id.take() {
                    fibers_to_abort.push(fid);
                }
            }
        }
    }
    for fid in fibers_to_abort {
        store.abort_task_fiber(fid);
    }
    recycle_memory_slot(store, old_mem).await?;

    let argv_refs: Vec<&str> = req.argv.iter().map(String::as_str).collect();
    let env_refs: Vec<&str> = req.env.iter().map(String::as_str).collect();
    let spawned = spawn_fresh_image(
        linker,
        store,
        &req.exe_path,
        &cur_cwd,
        Arc::clone(&req.wasm_bytes),
        &req.module,
        &argv_refs,
        &env_refs,
    )
    .await?;
    let start_fn = spawned
        .instance
        .get_typed_func::<(), ()>(&mut *store, "_start")
        .map_err(|_| KernelError::MissingExport("_start"))?;
    let new_fiber = store.spawn_task_fiber(start_fn, ())?;

    let state = store.data_mut();
    let new_mem_id = state.alloc_mem_id();
    let cloexec_fds: Vec<(i32, u64)> = {
        let p = state
            .processes
            .get(&pid)
            .ok_or_else(|| KernelError::ProcessFault("missing process on execve".into()))?;
        p.fds
            .iter()
            .filter(|(_, e)| e.cloexec)
            .map(|(&fd, e)| (fd, e.ofd_id))
            .collect()
    };
    for (_, ofd_id) in &cloexec_fds {
        state.release_ofd(*ofd_id);
    }
    state.threads.insert(
        pid,
        ThreadEntry {
            tid: pid,
            pid,
            entry_boot_ptr: None,
            frame_buf_addr: None,
            extra_tls_vma: None,
            tls_base: spawned.tls_base,
            stack_pointer: spawned.stack_pointer,
            saved_sp: spawned.saved_sp,
            kb_addr: spawned.kb_addr,
            dso_tls_bases: spawned.dso_tls_bases,
            sig_blocked: 0,
            sig_pending: 0,
            clear_child_tid: 0,
            robust_list_head: 0,
            fiber_id: Some(new_fiber),
            wait_reason: None,
            thread_exit_code: None,
            fork_requested: None,
            clone_thread_requested: None,
            dlopen_requested: None,
            dlopen_result: None,
            spawn_requested: None,
            spawn_result: None,
        },
    );
    let p = state
        .processes
        .get_mut(&pid)
        .ok_or_else(|| KernelError::ProcessFault("missing process on execve".into()))?;
    for (fd, _) in cloexec_fds {
        p.fds.remove(&fd);
    }
    p.exe_path = req.exe_path;
    p.argv = req.argv;
    p.env = req.env;
    p.wasm_bytes = req.wasm_bytes;
    p.module = req.module;
    p.memory = spawned.memory;
    p.mem_id = new_mem_id;
    p.brk_pos = spawned.brk_start;
    p.free_vmas.clear();
    p.mmap_tails.clear();
    p.shared_mmaps.clear();
    p.sig_actions.reset_on_exec();
    p.threads = vec![pid];
    p.group_exit_status = None;
    p.exec_requested = None;
    p.dyn_state = spawned.dyn_state;
    state.enqueue_runnable(pid);
    Ok(())
}

/// The errno a `SYS_spawn` returns when the image cannot be loaded.
fn spawn_load_errno(err: &KernelError) -> Errno {
    match err {
        KernelError::InvalidBinary(errno) => *errno,
        KernelError::OutOfMemory => Errno::Enomem,
        // A trap while instantiating (a data segment out of bounds) means a bad binary; any
        // other engine error comes from allocating memory, tables or globals for it.
        KernelError::Wasmtime(e) if e.downcast_ref::<wasmtime::Trap>().is_some() => Errno::Enoexec,
        KernelError::Wasmtime(_) => Errno::Enomem,
        KernelError::MissingExport(_) | KernelError::ProcessFault(_) => Errno::Enoexec,
    }
}

/// Finishes a `SYS_spawn` (`docs/abi.md` section 9): loads the image prepared by `sys_spawn`
/// into a new process, and resumes the caller with the child's pid, or with an errno and no
/// process created.
async fn spawn_new_process(
    linker: &mut Linker<StoreState>,
    store: &mut Store<StoreState>,
    parent_pid: i32,
    tid: i32,
    req: SpawnRequest,
) -> Result<(), KernelError> {
    let finish = |s: &mut StoreState, ret: i64| {
        if let Some(t) = s.threads.get_mut(&tid) {
            t.spawn_result = Some(ret);
        }
        s.enqueue_runnable(tid);
    };
    let SpawnRequest {
        image,
        fds,
        cwd,
        umask,
        sig_actions,
        sig_blocked,
        pgid,
        sid,
    } = req;

    let argv_refs: Vec<&str> = image.argv.iter().map(String::as_str).collect();
    let env_refs: Vec<&str> = image.env.iter().map(String::as_str).collect();
    let loaded = match spawn_fresh_image(
        linker,
        store,
        &image.exe_path,
        &cwd,
        Arc::clone(&image.wasm_bytes),
        &image.module,
        &argv_refs,
        &env_refs,
    )
    .await
    {
        Ok(spawned) => match spawned.instance.get_typed_func::<(), ()>(&mut *store, "_start") {
            Ok(start_fn) => Ok((spawned, start_fn)),
            Err(_) => {
                recycle_memory_slot(store, spawned.memory).await?;
                Err(Errno::Enoexec)
            }
        },
        Err(e) => Err(spawn_load_errno(&e)),
    };
    let (spawned, start_fn) = match loaded {
        Ok(v) => v,
        Err(errno) => {
            let s = store.data_mut();
            release_fd_table(s, fds);
            finish(s, errno.to_syscall_ret());
            return Ok(());
        }
    };
    let fiber = store.spawn_task_fiber(start_fn, ())?;

    let s = store.data_mut();
    let child = s.alloc_task_id();
    let mem_id = s.alloc_mem_id();
    s.threads.insert(
        child,
        ThreadEntry {
            tid: child,
            pid: child,
            entry_boot_ptr: None,
            frame_buf_addr: None,
            extra_tls_vma: None,
            tls_base: spawned.tls_base,
            stack_pointer: spawned.stack_pointer,
            saved_sp: spawned.saved_sp,
            kb_addr: spawned.kb_addr,
            dso_tls_bases: spawned.dso_tls_bases,
            sig_blocked,
            sig_pending: 0,
            clear_child_tid: 0,
            robust_list_head: 0,
            fiber_id: Some(fiber),
            wait_reason: None,
            thread_exit_code: None,
            fork_requested: None,
            clone_thread_requested: None,
            dlopen_requested: None,
            dlopen_result: None,
            spawn_requested: None,
            spawn_result: None,
        },
    );
    s.processes.insert(
        child,
        ProcessEntry {
            pid: child,
            ppid: parent_pid,
            pgid: match pgid {
                SpawnPgid::Group(g) => g,
                SpawnPgid::Own => child,
            },
            sid: match sid {
                SpawnSid::Session(id) => id,
                SpawnSid::New => child,
            },
            exe_path: image.exe_path,
            argv: image.argv,
            env: image.env,
            wasm_bytes: image.wasm_bytes,
            module: image.module,
            memory: spawned.memory,
            mem_id,
            brk_pos: spawned.brk_start,
            free_vmas: BTreeMap::new(),
            mmap_tails: BTreeMap::new(),
            shared_mmaps: BTreeMap::new(),
            fds,
            cwd,
            umask,
            sig_actions,
            sig_pending: 0,
            stopped: false,
            stop_report: None,
            continue_report: false,
            threads: vec![child],
            group_exit_status: None,
            exec_requested: None,
            dyn_state: spawned.dyn_state,
        },
    );
    finish(s, i64::from(child));
    s.enqueue_runnable(child);
    Ok(())
}

fn store_read_u32(store: &Store<StoreState>, mem: Memory, addr: u64) -> Option<u32> {
    let data = mem.data(store);
    let limit = u64::try_from(data.len()).ok()?;
    let end = GuestAddr::new(addr).validate_range(4, limit).ok()?;
    let s = usize::try_from(addr).ok()?;
    let e = usize::try_from(end).ok()?;
    let slice = data.get(s..e)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

fn store_read_u64(store: &Store<StoreState>, mem: Memory, addr: u64) -> Option<u64> {
    let data = mem.data(store);
    let limit = u64::try_from(data.len()).ok()?;
    let end = GuestAddr::new(addr).validate_range(8, limit).ok()?;
    let s = usize::try_from(addr).ok()?;
    let e = usize::try_from(end).ok()?;
    let slice = data.get(s..e)?;
    let arr: [u8; 8] = slice.try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}

fn store_write_bytes(store: &mut Store<StoreState>, mem: Memory, addr: u64, bytes: &[u8]) -> bool {
    let Ok(len_u64) = u64::try_from(bytes.len()) else {
        return false;
    };
    let limit = u64::try_from(mem.data(&*store).len()).unwrap_or(0);
    if GuestAddr::new(addr).validate_range(len_u64, limit).is_err() {
        return false;
    }
    let Ok(off) = usize::try_from(addr) else {
        return false;
    };
    mem.write(store, off, bytes).is_ok()
}

fn walk_robust_list(
    store: &mut Store<StoreState>,
    mem: Memory,
    mem_id: u64,
    tid: i32,
    head: u64,
) {
    if head == 0 {
        return;
    }
    let Some(first_entry) = store_read_u64(&*store, mem, head) else {
        return;
    };
    let Some(off_u64) = store_read_u64(&*store, mem, head.saturating_add(8)) else {
        return;
    };
    let Some(pending) = store_read_u64(&*store, mem, head.saturating_add(16)) else {
        return;
    };
    let futex_offset = i64::from_ne_bytes(off_u64.to_ne_bytes());
    let tid_u32 = u32::from_ne_bytes(tid.to_ne_bytes());

    let mark_dead = |store: &mut Store<StoreState>, entry: u64| {
        let entry_addr = entry & !1_u64;
        if entry_addr == 0 {
            return;
        }
        let futex_addr = entry_addr.wrapping_add_signed(futex_offset);
        if (futex_addr & 3) != 0 {
            return;
        }
        let Some(word) = store_read_u32(&*store, mem, futex_addr) else {
            return;
        };
        if (word & FUTEX_TID_MASK) == tid_u32 {
            let new_word = (word & FUTEX_WAITERS) | FUTEX_OWNER_DIED;
            if store_write_bytes(store, mem, futex_addr, &new_word.to_le_bytes()) {
                let _ = store.data_mut().futex_wake((mem_id, futex_addr), u32::MAX, 1);
            }
        }
    };

    if pending != 0 && (pending & !1_u64) != head {
        mark_dead(store, pending);
    }

    let mut cur = first_entry;
    for _ in 0..1024 {
        let cur_addr = cur & !1_u64;
        if cur_addr == 0 || cur_addr == head {
            break;
        }
        let next_opt = store_read_u64(&*store, mem, cur_addr);
        if cur_addr != (pending & !1_u64) {
            mark_dead(store, cur);
        }
        let Some(next) = next_opt else {
            break;
        };
        cur = next;
    }
}

/// Terminates a single thread (`SYS_exit` or returning from thread entry).
/// Returns `Ok(true)` if this was the last thread in the process (triggering `finish_process`).
async fn finish_single_thread(
    store: &mut Store<StoreState>,
    tid: i32,
    exit_code: i32,
) -> Result<bool, KernelError> {
    let removed_thread = {
        let s = store.data_mut();
        s.run_queue.retain(|&t| t != tid);
        s.futex_waiters.retain(|w| w.tid != tid);
        s.sig2.forget_thread(tid);
        s.threads.remove(&tid)
    };
    let Some(mut thread_entry) = removed_thread else {
        return Ok(false);
    };
    if let Some(fid) = thread_entry.fiber_id.take() {
        store.abort_task_fiber(fid);
    }

    let pid = thread_entry.pid;
    let proc_info = {
        let s = store.data_mut();
        if let Some(p) = s.processes.get_mut(&pid) {
            p.threads.retain(|&t| t != tid);
            Some((p.memory, p.mem_id, p.threads.is_empty()))
        } else {
            None
        }
    };
    let Some((mem, mem_id, is_last_thread)) = proc_info else {
        return Ok(false);
    };

    walk_robust_list(store, mem, mem_id, tid, thread_entry.robust_list_head);

    if is_last_thread {
        let wstatus = (exit_code & 0xff) << 8;
        finish_process(store, pid, wstatus).await?;
        return Ok(true);
    }

    // Recycle this thread's 64 KiB `fork` rewind `frame_buf` page and any extra DSO TLS VMA!
    if let Some(p) = store.data_mut().processes.get_mut(&pid) {
        if let Some(fb_addr) = thread_entry.frame_buf_addr {
            insert_free_vma(&mut p.free_vmas, fb_addr, FORK_FRAME_BUF_BYTES);
        }
        if let Some((vma_addr, vma_len)) = thread_entry.extra_tls_vma {
            insert_free_vma(&mut p.free_vmas, vma_addr, vma_len);
        }
    }

    // Wake `pthread_join` waiter via `CLONE_CHILD_CLEARTID` (`*clear_child_tid = 0` + `futex_wake`)!
    if thread_entry.clear_child_tid != 0
        && store_write_bytes(store, mem, thread_entry.clear_child_tid, &0_u32.to_le_bytes())
    {
        let _ = store
            .data_mut()
            .futex_wake((mem_id, thread_entry.clear_child_tid), u32::MAX, 1);
    }
    Ok(false)
}

async fn finish_process(
    store: &mut Store<StoreState>,
    pid: i32,
    wait_status: i32,
) -> Result<(), KernelError> {
    let removed = store.data_mut().processes.remove(&pid);
    let Some(proc_entry) = removed else {
        return Ok(());
    };
    let mut fibers_to_abort = Vec::new();
    {
        let s = store.data_mut();
        s.run_queue.retain(|t| !proc_entry.threads.contains(t));
        s.futex_waiters.retain(|w| !proc_entry.threads.contains(&w.tid));
        for tid in &proc_entry.threads {
            if let Some(mut t) = s.threads.remove(tid) {
                if let Some(fid) = t.fiber_id.take() {
                    fibers_to_abort.push(fid);
                }
            }
        }
    }
    for fid in fibers_to_abort {
        store.abort_task_fiber(fid);
    }
    recycle_memory_slot(store, proc_entry.memory).await?;

    let state = store.data_mut();
    let ofds: Vec<u64> = proc_entry.fds.values().map(|e| e.ofd_id).collect();
    for ofd_id in ofds {
        state.release_ofd(ofd_id);
    }
    // Reparent any orphaned children to PID 1.
    for child in state.processes.values_mut() {
        if child.ppid == pid {
            child.ppid = 1;
        }
    }
    state.zombies.insert(
        pid,
        ZombieChild {
            ppid: proc_entry.ppid,
            pgid: proc_entry.pgid,
            wait_status,
        },
    );
    state.wake_wait4_parent(proc_entry.ppid);
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn spawn_cloned_thread(
    linker: &mut Linker<StoreState>,
    store: &mut Store<StoreState>,
    pid: i32,
    parent_tid: i32,
    req: ThreadCloneRequest,
) -> Result<(), KernelError> {
    let (module, mem, parent_blocked, is_dynamic) = {
        let s = store.data();
        let p = s
            .processes
            .get(&pid)
            .ok_or_else(|| KernelError::ProcessFault("missing process on thread clone".into()))?;
        let sig_blocked = s.threads.get(&parent_tid).map_or(0, |t| t.sig_blocked);
        (
            p.module.clone(),
            p.memory,
            sig_blocked,
            p.dyn_state.is_some(),
        )
    };

    let boot_u64 = u64::from_ne_bytes(req.boot_ptr.to_ne_bytes());
    let wasm_tls = store_read_u64(&*store, mem, boot_u64.saturating_add(16)).unwrap_or(0);
    if wasm_tls != 0 {
        let _ = store_write_bytes(store, mem, boot_u64.saturating_add(16), &0_u64.to_le_bytes());
    }

    let reused_fb = store
        .data_mut()
        .processes
        .get_mut(&pid)
        .and_then(|p| take_free_vma(&mut p.free_vmas, FORK_FRAME_BUF_BYTES));
    let frame_buf_start = if let Some(addr) = reused_fb {
        let _ = zero_dirty_range(&mut *store, mem, addr, FORK_FRAME_BUF_BYTES);
        addr
    } else {
        let fb_pages = bytes_to_pages(FORK_FRAME_BUF_BYTES).max(1);
        let old_pages = kernel_memory_grow_async(store, mem, fb_pages).await?;
        old_pages.saturating_mul(WASM_PAGE_SIZE)
    };
    let frame_buf_end = frame_buf_start.saturating_add(FORK_FRAME_BUF_BYTES);
    let sp_i64 = i64::from_ne_bytes(req.sp.to_ne_bytes());

    if is_dynamic {
        let kb_addr = frame_buf_start;
        let kb_buf_start = frame_buf_start.saturating_add(DYNAMIC_KB_BYTES);
        init_kernel_block_at(&mut *store, mem, kb_addr, kb_buf_start, frame_buf_end)?;

        let (
            stack_pointer,
            kernel_block_ptr,
            thread_entry_idx,
            dso_tls_specs,
            libc_instance,
        ) = {
            let p = store
                .data()
                .processes
                .get(&pid)
                .ok_or_else(|| KernelError::ProcessFault("missing process on thread clone".into()))?;
            let ds = p
                .dyn_state
                .as_ref()
                .ok_or_else(|| KernelError::ProcessFault("missing dynamic state".into()))?;
            let entry_idx = ds
                .find_thread_entry_dso()
                .ok_or(KernelError::MissingExport("__submilli_thread_start"))?;
            let libc_inst = ds
                .modules
                .get(entry_idx)
                .map(|m| m.instance)
                .ok_or(KernelError::MissingExport("__submilli_thread_start"))?;
            let specs: Vec<DsoTlsInitSpec> = ds
                .modules
                .iter()
                .map(|m| (m.tls_base, m.tls_size, m.tls_align, m.init_tls_fn.clone()))
                .collect();
            (
                ds.stack_pointer,
                ds.kernel_block_ptr,
                entry_idx,
                specs,
                libc_inst,
            )
        };

        let mut total_extra_tls = 0_u64;
        for (idx, &(_, tls_sz, tls_al, _)) in dso_tls_specs.iter().enumerate() {
            if tls_sz > 0 && (idx != thread_entry_idx || wasm_tls == 0) {
                total_extra_tls = align_up_pow2(total_extra_tls, tls_al.max(16)).saturating_add(tls_sz);
            }
        }

        let (mut extra_cursor, extra_tls_vma) = if total_extra_tls > 0 {
            let pages = bytes_to_pages(total_extra_tls).max(1);
            let alloc_bytes = pages.saturating_mul(WASM_PAGE_SIZE);
            let reused = store
                .data_mut()
                .processes
                .get_mut(&pid)
                .and_then(|p| take_free_vma(&mut p.free_vmas, alloc_bytes));
            let base = if let Some(addr) = reused {
                let _ = zero_dirty_range(&mut *store, mem, addr, alloc_bytes);
                addr
            } else {
                let old_pages = kernel_memory_grow_async(store, mem, pages).await?;
                old_pages.saturating_mul(WASM_PAGE_SIZE)
            };
            (base, Some((base, alloc_bytes)))
        } else {
            (0, None)
        };

        let mut dso_tls_bases = Vec::with_capacity(dso_tls_specs.len());
        for (idx, (tls_global_opt, tls_sz, tls_al, init_fn_opt)) in
            dso_tls_specs.into_iter().enumerate()
        {
            if tls_sz == 0 {
                dso_tls_bases.push(0);
                continue;
            }
            let target_u64 = if idx == thread_entry_idx && wasm_tls != 0 {
                wasm_tls
            } else {
                extra_cursor = align_up_pow2(extra_cursor, tls_al.max(16));
                let cur = extra_cursor;
                extra_cursor = extra_cursor.saturating_add(tls_sz);
                cur
            };
            let target_i64 = i64::from_ne_bytes(target_u64.to_ne_bytes());
            if let Some(g) = tls_global_opt {
                g.set(&mut *store, Val::I64(target_i64))?;
            }
            if let Some(init_fn) = init_fn_opt {
                init_fn.call_async(&mut *store, target_i64).await?;
            }
            dso_tls_bases.push(target_i64);
        }

        stack_pointer.set(&mut *store, Val::I64(sp_i64))?;
        kernel_block_ptr.set(&mut *store, Val::I64(i64::from_ne_bytes(kb_addr.to_ne_bytes())))?;

        let thread_start_fn = libc_instance
            .get_typed_func::<i64, ()>(&mut *store, "__submilli_thread_start")
            .map_err(|_| KernelError::MissingExport("__submilli_thread_start"))?;
        let child_fiber = store.spawn_task_fiber(thread_start_fn, req.boot_ptr)?;

        let s = store.data_mut();
        s.threads.insert(
            req.child_tid,
            ThreadEntry {
                tid: req.child_tid,
                pid,
                entry_boot_ptr: Some(req.boot_ptr),
                frame_buf_addr: Some(frame_buf_start),
                extra_tls_vma,
                tls_base: None,
                stack_pointer,
                saved_sp: sp_i64,
                kb_addr,
                dso_tls_bases,
                sig_blocked: parent_blocked,
                sig_pending: 0,
                clear_child_tid: req.clear_child_tid,
                robust_list_head: 0,
                fiber_id: Some(child_fiber),
                wait_reason: None,
                thread_exit_code: None,
                fork_requested: None,
                clone_thread_requested: None,
                dlopen_requested: None,
                dlopen_result: None,
                spawn_requested: None,
                spawn_result: None,
            },
        );
        if let Some(p) = s.processes.get_mut(&pid) {
            p.threads.push(req.child_tid);
        }
        s.enqueue_runnable(req.child_tid);
        s.enqueue_runnable(parent_tid);
        return Ok(());
    }

    let (instance, kb_global) = instantiate_with_memory(linker, &mut *store, &module, mem).await?;
    let (tls_base, stack_pointer) = extract_process_globals(&mut *store, &instance)?;
    stack_pointer.set(&mut *store, Val::I64(sp_i64))?;
    let static_kb_addr = frame_buf_start;
    init_kernel_block_at(
        &mut *store,
        mem,
        static_kb_addr,
        frame_buf_start.saturating_add(DYNAMIC_KB_BYTES),
        frame_buf_end,
    )?;
    if let Some(g) = kb_global {
        g.set(&mut *store, Val::I64(i64::from_ne_bytes(static_kb_addr.to_ne_bytes())))?;
    }

    if wasm_tls != 0 {
        let init_tls_fn = instance
            .get_typed_func::<i64, ()>(&mut *store, "__wasm_init_tls")
            .map_err(|_| KernelError::MissingExport("__wasm_init_tls"))?;
        let wasm_tls_i64 = i64::from_ne_bytes(wasm_tls.to_ne_bytes());
        init_tls_fn.call_async(&mut *store, wasm_tls_i64).await?;
    }

    let thread_start_fn = instance
        .get_typed_func::<i64, ()>(&mut *store, "__submilli_thread_start")
        .map_err(|_| KernelError::MissingExport("__submilli_thread_start"))?;
    let child_fiber = store.spawn_task_fiber(thread_start_fn, req.boot_ptr)?;

    let s = store.data_mut();
    s.threads.insert(
        req.child_tid,
        ThreadEntry {
            tid: req.child_tid,
            pid,
            entry_boot_ptr: Some(req.boot_ptr),
            frame_buf_addr: Some(frame_buf_start),
            extra_tls_vma: None,
            tls_base: Some(tls_base),
            stack_pointer,
            saved_sp: sp_i64,
            kb_addr: static_kb_addr,
            dso_tls_bases: Vec::new(),
            sig_blocked: parent_blocked,
            sig_pending: 0,
            clear_child_tid: req.clear_child_tid,
            robust_list_head: 0,
            fiber_id: Some(child_fiber),
            wait_reason: None,
            thread_exit_code: None,
            fork_requested: None,
            clone_thread_requested: None,
            dlopen_requested: None,
            dlopen_result: None,
            spawn_requested: None,
            spawn_result: None,
        },
    );
    if let Some(p) = s.processes.get_mut(&pid) {
        p.threads.push(req.child_tid);
    }
    s.enqueue_runnable(req.child_tid);
    s.enqueue_runnable(parent_tid);
    Ok(())
}

fn spawn_entry_fiber(
    store: &mut Store<StoreState>,
    instance: &Instance,
    entry_boot_ptr: Option<i64>,
) -> Result<u64, KernelError> {
    if let Some(boot_ptr) = entry_boot_ptr {
        let f = instance
            .get_typed_func::<i64, ()>(&mut *store, "__submilli_thread_start")
            .map_err(|_| KernelError::MissingExport("__submilli_thread_start"))?;
        Ok(store.spawn_task_fiber(f, boot_ptr)?)
    } else {
        let f = instance
            .get_typed_func::<(), ()>(&mut *store, "_start")
            .map_err(|_| KernelError::MissingExport("_start"))?;
        Ok(store.spawn_task_fiber(f, ())?)
    }
}

fn spawn_dynamic_entry_fiber(
    store: &mut Store<StoreState>,
    dyn_state: &DynamicProcessState,
    entry_boot_ptr: Option<i64>,
) -> Result<u64, KernelError> {
    if let Some(boot_ptr) = entry_boot_ptr {
        let idx = dyn_state
            .find_thread_entry_dso()
            .ok_or(KernelError::MissingExport("__submilli_thread_start"))?;
        let inst = dyn_state
            .modules
            .get(idx)
            .map(|m| m.instance)
            .ok_or(KernelError::MissingExport("__submilli_thread_start"))?;
        let f = inst
            .get_typed_func::<i64, ()>(&mut *store, "__submilli_thread_start")
            .map_err(|_| KernelError::MissingExport("__submilli_thread_start"))?;
        Ok(store.spawn_task_fiber(f, boot_ptr)?)
    } else {
        let main_idx = dyn_state
            .find_by_handle(1)
            .ok_or(KernelError::MissingExport("_start"))?;
        let inst = dyn_state
            .modules
            .get(main_idx)
            .map(|m| m.instance)
            .ok_or(KernelError::MissingExport("_start"))?;
        let f = inst
            .get_typed_func::<(), ()>(&mut *store, "_start")
            .map_err(|_| KernelError::MissingExport("_start"))?;
        Ok(store.spawn_task_fiber(f, ())?)
    }
}

#[allow(clippy::too_many_lines)]
async fn clone_forked_process(
    linker: &mut Linker<StoreState>,
    store: &mut Store<StoreState>,
    parent_pid: i32,
    calling_tid: i32,
    fork_req: ForkRequest,
) -> Result<(), KernelError> {
    let (
        parent_wasm_bytes,
        parent_module,
        parent_mem,
        parent_sp_global,
        parent_saved_sp,
        parent_tls_opt,
        parent_kb_addr,
        parent_dso_tls_bases,
        calling_extra_tls_vma,
        entry_boot_ptr,
        calling_fb_addr,
        parent_brk,
        parent_free_vmas,
        parent_mmap_tails,
        parent_shared_mmaps,
        parent_fds,
        parent_pgid,
        parent_sid,
        parent_cwd,
        parent_umask,
        parent_sigs,
        parent_blocked,
        parent_exe,
        parent_argv,
        parent_env,
        is_dynamic,
    ) = {
        let s = store.data();
        let p = s
            .processes
            .get(&parent_pid)
            .ok_or_else(|| KernelError::ProcessFault("missing parent process on fork".into()))?;
        let t = s
            .threads
            .get(&calling_tid)
            .ok_or_else(|| KernelError::ProcessFault("missing calling thread on fork".into()))?;
        (
            Arc::clone(&p.wasm_bytes),
            p.module.clone(),
            p.memory,
            t.stack_pointer,
            t.saved_sp,
            t.tls_base,
            t.kb_addr,
            t.dso_tls_bases.clone(),
            t.extra_tls_vma,
            t.entry_boot_ptr,
            t.frame_buf_addr,
            p.brk_pos,
            p.free_vmas.clone(),
            p.mmap_tails.clone(),
            p.shared_mmaps.clone(),
            p.fds.clone(),
            p.pgid,
            p.sid,
            p.cwd.clone(),
            p.umask,
            p.sig_actions.clone(),
            t.sig_blocked,
            p.exe_path.clone(),
            p.argv.clone(),
            p.env.clone(),
            p.dyn_state.is_some(),
        )
    };

    let sp_i64 = if is_dynamic {
        parent_saved_sp
    } else {
        parent_sp_global.get(&mut *store).i64().unwrap_or(0)
    };
    let pages = parent_mem.size(&*store);
    let child_mem = allocate_or_reuse_memory(store, pages).await?;

    // Copy page-by-page skipping all-zero 64 KiB pages so untouched thread stacks stay uncommitted!
    let page_len = usize::try_from(WASM_PAGE_SIZE).unwrap_or(65_536);
    let mut page_buf = vec![0_u8; page_len];
    for page_idx in 0..pages {
        let byte_off_u64 = page_idx.saturating_mul(WASM_PAGE_SIZE);
        let Ok(byte_off) = usize::try_from(byte_off_u64) else {
            break;
        };
        let has_nonzero = {
            let data = parent_mem.data(&*store);
            let Some(src) = data.get(byte_off..byte_off.saturating_add(page_len)) else {
                break;
            };
            if src.iter().any(|&b| b != 0) {
                page_buf.copy_from_slice(src);
                true
            } else {
                false
            }
        };
        if has_nonzero {
            child_mem.write(&mut *store, byte_off, &page_buf)?;
        }
    }
    drop(page_buf);

    if is_dynamic {
        let parent_fiber = {
            let p_dyn = store
                .data()
                .processes
                .get(&parent_pid)
                .and_then(|p| p.dyn_state.as_ref())
                .ok_or_else(|| KernelError::ProcessFault("missing parent dyn_state".into()))?;
            let inst_and_boot = if let Some(boot_ptr) = entry_boot_ptr {
                let idx = p_dyn
                    .find_thread_entry_dso()
                    .ok_or(KernelError::MissingExport("__submilli_thread_start"))?;
                let inst = p_dyn
                    .modules
                    .get(idx)
                    .map(|m| m.instance)
                    .ok_or(KernelError::MissingExport("__submilli_thread_start"))?;
                (inst, Some(boot_ptr))
            } else {
                let idx = p_dyn
                    .find_by_handle(1)
                    .ok_or(KernelError::MissingExport("_start"))?;
                let inst = p_dyn
                    .modules
                    .get(idx)
                    .map(|m| m.instance)
                    .ok_or(KernelError::MissingExport("_start"))?;
                (inst, None)
            };
            spawn_entry_fiber(store, &inst_and_boot.0, inst_and_boot.1)?
        };

        let child_dyn = clone_dynamic_state_for_fork(
            linker,
            store,
            parent_pid,
            child_mem,
            sp_i64,
            parent_kb_addr,
            &parent_dso_tls_bases,
        )
        .await?;
        let child_sp = child_dyn.stack_pointer;
        let child_fiber = spawn_dynamic_entry_fiber(store, &child_dyn, entry_boot_ptr)?;

        let child_pid = {
            let s = store.data_mut();
            let id = s.alloc_task_id();
            let child_mem_id = s.alloc_mem_id();
            for entry in parent_fds.values() {
                s.retain_ofd(entry.ofd_id);
            }
            if let Some(parent_thread) = s.threads.get_mut(&calling_tid) {
                parent_thread.fiber_id = Some(parent_fiber);
            }
            s.threads.insert(
                id,
                ThreadEntry {
                    tid: id,
                    pid: id,
                    entry_boot_ptr,
                    frame_buf_addr: calling_fb_addr,
                    extra_tls_vma: calling_extra_tls_vma,
                    tls_base: None,
                    stack_pointer: child_sp,
                    saved_sp: sp_i64,
                    kb_addr: parent_kb_addr,
                    dso_tls_bases: parent_dso_tls_bases,
                    sig_blocked: parent_blocked,
                    sig_pending: 0,
                    clear_child_tid: fork_req.clear_child_tid,
                    robust_list_head: 0,
                    fiber_id: Some(child_fiber),
                    wait_reason: None,
                    thread_exit_code: None,
                    fork_requested: None,
                    clone_thread_requested: None,
                    dlopen_requested: None,
                    dlopen_result: None,
                    spawn_requested: None,
                    spawn_result: None,
                },
            );
            s.processes.insert(
                id,
                ProcessEntry {
                    pid: id,
                    ppid: parent_pid,
                    pgid: parent_pgid,
                    sid: parent_sid,
                    exe_path: parent_exe,
                    argv: parent_argv,
                    env: parent_env,
                    wasm_bytes: parent_wasm_bytes,
                    module: parent_module,
                    memory: child_mem,
                    mem_id: child_mem_id,
                    brk_pos: parent_brk,
                    free_vmas: parent_free_vmas,
                    mmap_tails: parent_mmap_tails,
                    shared_mmaps: parent_shared_mmaps,
                    fds: parent_fds,
                    cwd: parent_cwd,
                    umask: parent_umask,
                    sig_actions: parent_sigs,
                    sig_pending: 0,
                    stopped: false,
                    stop_report: None,
                    continue_report: false,
                    threads: vec![id],
                    group_exit_status: None,
                    exec_requested: None,
                    dyn_state: Some(child_dyn),
                },
            );
            s.enqueue_runnable(id);
            s.enqueue_runnable(calling_tid);
            id
        };

        if let Some(ptid_ptr) = fork_req.parent_tid_ptr {
            let _ = store_write_bytes(store, parent_mem, ptid_ptr, &child_pid.to_le_bytes());
        }
        if let Some(ctid_ptr) = fork_req.child_tid_ptr {
            let _ = store_write_bytes(store, child_mem, ctid_ptr, &child_pid.to_le_bytes());
        }

        set_rewind_result(store, parent_mem, parent_kb_addr, i64::from(child_pid))?;
        set_rewind_result(store, child_mem, parent_kb_addr, 0)?;
        return Ok(());
    }

    let parent_tls_val = parent_tls_opt.ok_or(KernelError::MissingExport("__tls_base"))?;
    let tls_i64 = parent_tls_val.get(&mut *store).i64().unwrap_or(0);

    // Re-instantiate ONLY the calling thread on `parent_mem` (sibling threads stay untouched!),
    // and instantiate the single cloned thread in the child process on `child_mem`.
    // Each thread keeps its kernel block where it was: the child's memory is a copy, so the
    // same address holds the child's block.
    let kb_value = Val::I64(i64::from_ne_bytes(parent_kb_addr.to_ne_bytes()));
    let (parent_instance, parent_kb_global) =
        instantiate_with_memory(linker, &mut *store, &parent_module, parent_mem).await?;
    if let Some(g) = parent_kb_global {
        g.set(&mut *store, kb_value)?;
    }
    let (p_tls, p_sp) = extract_process_globals(&mut *store, &parent_instance)?;
    p_sp.set(&mut *store, Val::I64(sp_i64))?;
    p_tls.set(&mut *store, Val::I64(tls_i64))?;
    let parent_fiber = spawn_entry_fiber(store, &parent_instance, entry_boot_ptr)?;

    let (child_instance, child_kb_global) =
        instantiate_with_memory(linker, &mut *store, &parent_module, child_mem).await?;
    if let Some(g) = child_kb_global {
        g.set(&mut *store, kb_value)?;
    }
    let (child_tls, child_sp) = extract_process_globals(&mut *store, &child_instance)?;
    child_sp.set(&mut *store, Val::I64(sp_i64))?;
    child_tls.set(&mut *store, Val::I64(tls_i64))?;
    let child_fiber = spawn_entry_fiber(store, &child_instance, entry_boot_ptr)?;

    let child_pid = {
        let s = store.data_mut();
        let id = s.alloc_task_id();
        let child_mem_id = s.alloc_mem_id();
        for entry in parent_fds.values() {
            let ofd_id = entry.ofd_id;
            s.retain_ofd(ofd_id);
        }
        if let Some(parent_thread) = s.threads.get_mut(&calling_tid) {
            parent_thread.tls_base = Some(p_tls);
            parent_thread.stack_pointer = p_sp;
            parent_thread.saved_sp = sp_i64;
            parent_thread.fiber_id = Some(parent_fiber);
        }
        s.threads.insert(
            id,
            ThreadEntry {
                tid: id,
                pid: id,
                entry_boot_ptr,
                frame_buf_addr: calling_fb_addr,
                extra_tls_vma: None,
                tls_base: Some(child_tls),
                stack_pointer: child_sp,
                saved_sp: sp_i64,
                kb_addr: parent_kb_addr,
                dso_tls_bases: Vec::new(),
                sig_blocked: parent_blocked,
                sig_pending: 0,
                clear_child_tid: fork_req.clear_child_tid,
                robust_list_head: 0,
                fiber_id: Some(child_fiber),
                wait_reason: None,
                thread_exit_code: None,
                fork_requested: None,
                clone_thread_requested: None,
                dlopen_requested: None,
                dlopen_result: None,
                spawn_requested: None,
                spawn_result: None,
            },
        );
        s.processes.insert(
            id,
            ProcessEntry {
                pid: id,
                ppid: parent_pid,
                pgid: parent_pgid,
                sid: parent_sid,
                exe_path: parent_exe,
                argv: parent_argv,
                env: parent_env,
                wasm_bytes: parent_wasm_bytes,
                module: parent_module,
                memory: child_mem,
                mem_id: child_mem_id,
                brk_pos: parent_brk,
                free_vmas: parent_free_vmas,
                mmap_tails: parent_mmap_tails,
                shared_mmaps: parent_shared_mmaps,
                fds: parent_fds,
                cwd: parent_cwd,
                umask: parent_umask,
                sig_actions: parent_sigs,
                sig_pending: 0,
                stopped: false,
                stop_report: None,
                continue_report: false,
                threads: vec![id],
                group_exit_status: None,
                exec_requested: None,
                dyn_state: None,
            },
        );
        s.enqueue_runnable(id);
        s.enqueue_runnable(calling_tid);
        id
    };

    if let Some(ptid_ptr) = fork_req.parent_tid_ptr {
        let _ = store_write_bytes(store, parent_mem, ptid_ptr, &child_pid.to_le_bytes());
    }
    if let Some(ctid_ptr) = fork_req.child_tid_ptr {
        let _ = store_write_bytes(store, child_mem, ctid_ptr, &child_pid.to_le_bytes());
    }

    set_rewind_result(store, parent_mem, parent_kb_addr, i64::from(child_pid))?;
    set_rewind_result(store, child_mem, parent_kb_addr, 0)?;
    Ok(())
}

// ============================================================================
// WebAssembly Dynamic Linker (`dylink.0`) Runtime Engine
// ============================================================================

type DsoTlsInitSpec = (Option<Global>, u64, u64, Option<TypedFunc<i64, ()>>);
type DsoTlsStepSpec = (Option<Global>, Option<TypedFunc<(), ()>>, i64);
type DladdrMatch = (Memory, String, u64, Option<(String, u64)>);

struct DiscoveredDso {
    path: String,
    soname: String,
    wasm_bytes: Arc<[u8]>,
    module: Module,
    dylink: DylinkMetadata,
    resolved_deps: Vec<(String, String)>,
}

fn is_synthetic_linker_export(name: &str) -> bool {
    matches!(
        name,
        "__wasm_apply_data_relocs"
            | "__wasm_call_ctors"
            | "__wasm_init_tls"
            | "__wasm_apply_global_tls_relocs"
            | "__tls_base"
            | "__tls_size"
            | "__tls_align"
            | "__stack_pointer"
            | "__heap_base"
            | "__heap_end"
            | "__data_end"
            | "__dso_handle"
            | "__global_base"
            | "__table_base"
            | "__memory_base"
            | "memory"
            | "__indirect_function_table"
    ) || name.starts_with("__start_")
        || name.starts_with("__stop_")
}

async fn activate_thread_before_step(
    store: &mut Store<StoreState>,
    pid: i32,
    tid: i32,
) -> Result<(), KernelError> {
    let missing_tls = {
        let s = store.data();
        let Some(p) = s.processes.get(&pid) else {
            return Ok(());
        };
        let Some(ds) = &p.dyn_state else {
            return Ok(());
        };
        let Some(t) = s.threads.get(&tid) else {
            return Ok(());
        };
        if t.dso_tls_bases.len() < ds.modules.len() {
            let old_len = t.dso_tls_bases.len();
            let tail: Vec<DsoTlsInitSpec> = ds
                .modules
                .get(old_len..)
                .unwrap_or(&[])
                .iter()
                .map(|m| (m.tls_base, m.tls_size, m.tls_align, m.init_tls_fn.clone()))
                .collect();
            Some((p.memory, tail))
        } else {
            None
        }
    };

    if let Some((mem, tail_specs)) = missing_tls {
        let mut total_bytes = 0_u64;
        for &(_, sz, al, _) in &tail_specs {
            if sz > 0 {
                total_bytes = align_up_pow2(total_bytes, al.max(16)).saturating_add(sz);
            }
        }
        let mut cursor = if total_bytes > 0 {
            let pages = bytes_to_pages(total_bytes).max(1);
            let old_pages = kernel_memory_grow_async(store, mem, pages).await?;
            old_pages.saturating_mul(WASM_PAGE_SIZE)
        } else {
            0
        };
        let mut new_bases = Vec::with_capacity(tail_specs.len());
        for (g_opt, sz, al, init_opt) in tail_specs {
            if sz == 0 {
                new_bases.push(0);
                continue;
            }
            cursor = align_up_pow2(cursor, al.max(16));
            let ptr = cursor;
            cursor = cursor.saturating_add(sz);
            let ptr_i64 = i64::from_ne_bytes(ptr.to_ne_bytes());
            if let Some(g) = g_opt {
                g.set(&mut *store, Val::I64(ptr_i64))?;
            }
            if let Some(init_fn) = init_opt {
                init_fn.call_async(&mut *store, ptr_i64).await?;
            }
            new_bases.push(ptr_i64);
        }
        if let Some(t) = store.data_mut().threads.get_mut(&tid) {
            t.dso_tls_bases.extend_from_slice(&new_bases);
        }
    }

    let snapshot = {
        let s = store.data();
        let Some(p) = s.processes.get(&pid) else {
            return Ok(());
        };
        let Some(ds) = &p.dyn_state else {
            return Ok(());
        };
        let Some(t) = s.threads.get(&tid) else {
            return Ok(());
        };
        let dso_globals: Vec<DsoTlsStepSpec> = ds
            .modules
            .iter()
            .enumerate()
            .map(|(i, m)| {
                (
                    m.tls_base,
                    m.apply_global_tls_relocs_fn.clone(),
                    t.dso_tls_bases.get(i).copied().unwrap_or(0),
                )
            })
            .collect();
        let tls_relocs: Vec<(Global, i64)> = ds
            .tls_got_relocs
            .iter()
            .map(|&(_, g, idx, off)| {
                let base_i64 = t.dso_tls_bases.get(idx).copied().unwrap_or(0);
                let base_u64 = u64::from_ne_bytes(base_i64.to_ne_bytes());
                let val_u64 = base_u64.wrapping_add(off);
                (g, i64::from_ne_bytes(val_u64.to_ne_bytes()))
            })
            .collect();
        Some((
            ds.stack_pointer,
            t.saved_sp,
            ds.kernel_block_ptr,
            i64::from_ne_bytes(t.kb_addr.to_ne_bytes()),
            dso_globals,
            tls_relocs,
        ))
    };

    if let Some((sp_g, saved_sp, kb_g, kb_i64, dso_globals, tls_relocs)) = snapshot {
        sp_g.set(&mut *store, Val::I64(saved_sp))?;
        kb_g.set(&mut *store, Val::I64(kb_i64))?;
        for (g_opt, reloc_fn_opt, tbase) in dso_globals {
            if let Some(g) = g_opt {
                if g.get(&mut *store).i64() != Some(tbase) {
                    g.set(&mut *store, Val::I64(tbase))?;
                    if let Some(reloc_fn) = reloc_fn_opt {
                        reloc_fn.call_async(&mut *store, ()).await?;
                    }
                }
            }
        }
        for (got_g, val) in tls_relocs {
            got_g.set(&mut *store, Val::I64(val))?;
        }
    }
    Ok(())
}

fn save_thread_after_step(store: &mut Store<StoreState>, pid: i32, tid: i32) {
    let sp_global_opt = store
        .data()
        .processes
        .get(&pid)
        .and_then(|p| p.dyn_state.as_ref())
        .map(|ds| ds.stack_pointer);
    let Some(sp_global) = sp_global_opt else {
        return;
    };
    let cur_sp = sp_global.get(&mut *store).i64().unwrap_or(0);
    if let Some(t) = store.data_mut().threads.get_mut(&tid) {
        t.saved_sp = cur_sp;
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_needed_topological(
    state: &mut StoreState,
    cwd: &str,
    exe_dir: &str,
    ld_library_path: &str,
    root_path: &str,
    root_bytes: Arc<[u8]>,
    root_module: Module,
    root_dylink: DylinkMetadata,
    already_loaded_check: impl Fn(&str, &str) -> bool,
) -> Result<Vec<DiscoveredDso>, String> {
    let view = state.build_proc_view();
    let mut visited_paths = std::collections::BTreeSet::new();
    let mut visited_sonames = std::collections::BTreeSet::new();
    let mut postorder: Vec<DiscoveredDso> = Vec::new();

    #[allow(clippy::too_many_arguments)]
    fn dfs(
        state: &mut StoreState,
        view: &ProcView,
        cwd: &str,
        origin_dir: &str,
        inherited_rpaths: &[String],
        ld_library_path: &str,
        cur_path: String,
        cur_soname: String,
        cur_bytes: Arc<[u8]>,
        cur_module: Module,
        cur_dylink: DylinkMetadata,
        already_loaded_check: &impl Fn(&str, &str) -> bool,
        visited_paths: &mut std::collections::BTreeSet<String>,
        visited_sonames: &mut std::collections::BTreeSet<String>,
        out: &mut Vec<DiscoveredDso>,
    ) -> Result<(), String> {
        visited_paths.insert(cur_path.clone());
        if !cur_soname.is_empty() {
            visited_sonames.insert(cur_soname.clone());
        }
        let mut combined_rpaths = cur_dylink.rpaths.clone();
        for rp in inherited_rpaths {
            if !combined_rpaths.contains(rp) {
                combined_rpaths.push(rp.clone());
            }
        }
        let my_dir = parent_dir_of(&cur_path);
        let eff_origin = if origin_dir.is_empty() {
            my_dir.as_str()
        } else {
            origin_dir
        };
        let needed_list = cur_dylink.needed.clone();
        let mut resolved_deps = Vec::with_capacity(needed_list.len());
        for dep_name in &needed_list {
            let base = basename_of(dep_name);
            if already_loaded_check(dep_name, base) {
                resolved_deps.push((dep_name.clone(), base.to_string()));
                continue;
            }
            let (dep_norm, dep_vec) = resolve_shared_library(
                &state.vfs,
                cwd,
                eff_origin,
                &combined_rpaths,
                ld_library_path,
                dep_name,
                view,
            )?;
            let dep_soname =
                parse_module_soname(&dep_vec).unwrap_or_else(|| basename_of(&dep_norm).to_string());
            resolved_deps.push((dep_norm.clone(), dep_soname.clone()));
            if already_loaded_check(&dep_norm, &dep_soname)
                || visited_paths.contains(&dep_norm)
                || visited_sonames.contains(&dep_soname)
            {
                continue;
            }
            let dep_dylink = parse_dylink0(&dep_vec)
                .map_err(|_| format!("Invalid dylink.0 section in {dep_norm}"))?;
            let dep_mod = state
                .compile_cached(&dep_vec)
                .map_err(|_| format!("Failed to compile shared library {dep_norm}"))?;
            let dep_arc: Arc<[u8]> = Arc::from(dep_vec);
            let dep_dir = parent_dir_of(&dep_norm);
            dfs(
                state,
                view,
                cwd,
                &dep_dir,
                &combined_rpaths,
                ld_library_path,
                dep_norm,
                dep_soname,
                dep_arc,
                dep_mod,
                dep_dylink,
                already_loaded_check,
                visited_paths,
                visited_sonames,
                out,
            )?;
        }
        out.push(DiscoveredDso {
            path: cur_path,
            soname: cur_soname,
            wasm_bytes: cur_bytes,
            module: cur_module,
            resolved_deps,
            dylink: cur_dylink,
        });
        Ok(())
    }

    let root_soname =
        parse_module_soname(&root_bytes).unwrap_or_else(|| basename_of(root_path).to_string());
    let root_rpaths = root_dylink.rpaths.clone();
    dfs(
        state,
        &view,
        cwd,
        exe_dir,
        &root_rpaths,
        ld_library_path,
        root_path.to_string(),
        root_soname,
        root_bytes,
        root_module,
        root_dylink,
        &already_loaded_check,
        &mut visited_paths,
        &mut visited_sonames,
        &mut postorder,
    )?;
    Ok(postorder)
}

fn func_types_equal(a: &FuncType, b: &FuncType) -> bool {
    a.params().len() == b.params().len()
        && a.results().len() == b.results().len()
        && a.params().zip(b.params()).all(|(x, y)| ValType::eq(&x, &y))
        && a.results()
            .zip(b.results())
            .all(|(x, y)| ValType::eq(&x, &y))
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn instantiate_and_link_dso_batch(
    linker: &Linker<StoreState>,
    store: &mut Store<StoreState>,
    mem: Memory,
    dyn_state: &mut DynamicProcessState,
    batch: Vec<(DiscoveredDso, u64, u64, u64, bool)>, // (dso, handle, mem_base, mem_size, global_scope)
    main_is_in_batch: bool,
    strict_now: bool,
    cur_thread_tls_bases: &mut Vec<i64>,
) -> Result<Vec<usize>, String> {
    // Collect names exported by any module in this batch so earlier modules in the batch
    // use `GOT.func` trampolines for interposable / forward symbols.
    let mut batch_exported_names = std::collections::BTreeSet::new();
    for (disc, _, _, _, _) in &batch {
        for exp in disc.module.exports() {
            if !is_synthetic_linker_export(exp.name()) {
                batch_exported_names.insert(exp.name().to_string());
            }
        }
    }

    // If `RTLD_NOW` was requested, pre-validate every strong undefined import across
    // `global_order`, transitive already-loaded `DT_NEEDED` deps, and `batch_exported_names`
    // BEFORE mutating `dyn_state` or growing `indirect_table`!
    if strict_now {
        let mut reachable_existing: std::collections::BTreeSet<usize> =
            dyn_state.global_order.iter().copied().collect();
        for (disc, _, _, _, _) in &batch {
            for (dep_path, dep_so) in &disc.resolved_deps {
                if let Some(found) = dyn_state.find_loaded(dep_path, dep_so) {
                    for trans_idx in dyn_state.build_local_search_order(found) {
                        reachable_existing.insert(trans_idx);
                    }
                }
            }
        }
        for (disc, _, _, _, _) in &batch {
            for imp in disc.module.imports() {
                let m = imp.module();
                let s = imp.name();
                if disc.dylink.is_weak_import(m, s) {
                    continue;
                }
                if m == "GOT.mem" {
                    let in_batch = batch_exported_names.contains(s);
                    let in_existing = reachable_existing.iter().any(|&i| {
                        dyn_state.modules.get(i).is_some_and(|d| {
                            d.exported_data.contains_key(s) || d.exported_funcs.contains_key(s)
                        })
                    });
                    if !in_batch && !in_existing {
                        return Err(format!(
                            "Error relocating {}: {}: symbol not found",
                            disc.path, s
                        ));
                    }
                } else if (m == "GOT.func"
                    || (m == "env" && matches!(imp.ty(), ExternType::Func(_))))
                    && linker.get(&mut *store, m, s).is_err()
                {
                    let in_batch = batch_exported_names.contains(s);
                    let in_existing = reachable_existing.iter().any(|&i| {
                        dyn_state
                            .modules
                            .get(i)
                            .is_some_and(|d| d.exported_funcs.contains_key(s))
                    });
                    if !in_batch && !in_existing {
                        return Err(format!(
                            "Error relocating {}: {}: symbol not found",
                            disc.path, s
                        ));
                    }
                }
            }
        }
    }

    let start_idx = dyn_state.modules.len();
    let mut pending_needed: Vec<(usize, Vec<(String, String)>)> = Vec::with_capacity(batch.len());
    let mut batch_indices = Vec::with_capacity(batch.len());

    for (disc, handle, mem_base, mem_size, global_scope) in batch {
        let table_base = dyn_state.indirect_table.size(&*store);
        let table_size = disc.dylink.table_size;
        if table_base
            .checked_add(table_size)
            .is_none_or(|end| end >= DYN_BASE)
        {
            return Err("Indirect function table reached DYN_BASE".to_string());
        }
        if table_size > 0 {
            dyn_state
                .indirect_table
                .grow_async(&mut *store, table_size, Ref::Func(None))
                .await
                .map_err(|e| format!("Failed to grow indirect function table: {e}"))?;
        }

        let mem_base_g = Global::new(
            &mut *store,
            GlobalType::new(ValType::I64, Mutability::Const),
            Val::I64(i64::from_ne_bytes(mem_base.to_ne_bytes())),
        )
        .map_err(|e| format!("Failed to allocate __memory_base: {e}"))?;
        let table_base_g = Global::new(
            &mut *store,
            GlobalType::new(ValType::I64, Mutability::Const),
            Val::I64(i64::from_ne_bytes(table_base.to_ne_bytes())),
        )
        .map_err(|e| format!("Failed to allocate __table_base: {e}"))?;

        let mut imports: Vec<Extern> = Vec::with_capacity(disc.module.imports().len());
        let is_main_module = handle == 1;

        for imp in disc.module.imports() {
            let mod_name = imp.module();
            let sym_name = imp.name();
            match imp.ty() {
                ExternType::Memory(_) => {
                    imports.push(Extern::Memory(mem));
                }
                ExternType::Table(_) => {
                    imports.push(Extern::Table(dyn_state.indirect_table));
                }
                ExternType::Tag(tag_ty) => {
                    let tag = if let Some(&existing) = dyn_state.tags.get(sym_name) {
                        existing
                    } else {
                        let created = Tag::new(&mut *store, &tag_ty)
                            .map_err(|e| format!("Failed to create Wasm tag {sym_name}: {e}"))?;
                        dyn_state.tags.insert(sym_name.to_string(), created);
                        created
                    };
                    imports.push(Extern::Tag(tag));
                }
                ExternType::Global(gty) => {
                    if mod_name == "env" && sym_name == "__stack_pointer" {
                        imports.push(Extern::Global(dyn_state.stack_pointer));
                    } else if mod_name == "submilli" && sym_name == "__kernel_block" {
                        imports.push(Extern::Global(dyn_state.kernel_block_ptr));
                    } else if mod_name == "env" && sym_name == "__memory_base" {
                        imports.push(Extern::Global(mem_base_g));
                    } else if mod_name == "env" && sym_name == "__table_base" {
                        imports.push(Extern::Global(table_base_g));
                    } else if mod_name == "GOT.mem" {
                        let got_g = if let Some(&existing) = dyn_state.got_mem.get(sym_name) {
                            existing
                        } else {
                            let created = Global::new(
                                &mut *store,
                                GlobalType::new(ValType::I64, Mutability::Var),
                                Val::I64(0),
                            )
                            .map_err(|e| format!("Failed to create GOT.mem.{sym_name}: {e}"))?;
                            dyn_state.got_mem.insert(sym_name.to_string(), created);
                            created
                        };
                        imports.push(Extern::Global(got_g));
                    } else if mod_name == "GOT.func" {
                        let got_g = if let Some(&existing) = dyn_state.got_func.get(sym_name) {
                            existing
                        } else {
                            let created = Global::new(
                                &mut *store,
                                GlobalType::new(ValType::I64, Mutability::Var),
                                Val::I64(0),
                            )
                            .map_err(|e| format!("Failed to create GOT.func.{sym_name}: {e}"))?;
                            dyn_state.got_func.insert(sym_name.to_string(), created);
                            created
                        };
                        imports.push(Extern::Global(got_g));
                    } else {
                        let zero_val = match gty.content() {
                            ValType::I32 => Val::I32(0),
                            _ => Val::I64(0),
                        };
                        let fallback = Global::new(&mut *store, gty, zero_val)
                            .map_err(|e| format!("Unsupported global import {mod_name}.{sym_name}: {e}"))?;
                        imports.push(Extern::Global(fallback));
                    }
                }
                ExternType::Func(fty) => {
                    if is_dyncall_import(mod_name, sym_name) {
                        imports.push(Extern::Func(dyncall_stub(&mut *store, fty)));
                        continue;
                    }
                    if mod_name == LINUX_MODULE {
                        if let Ok(host_ext) = linker.get(&mut *store, mod_name, sym_name) {
                            imports.push(host_ext);
                            continue;
                        }
                    }
                    // Bind directly when non-interposable target is already instantiated!
                    let can_bind_direct = sym_name == EXPORT_SIGNAL_POLL
                        || ((!main_is_in_batch || is_main_module)
                            && (!batch_exported_names.contains(sym_name) || is_main_module));
                    if can_bind_direct {
                        let search = if is_main_module || sym_name == EXPORT_SIGNAL_POLL {
                            let all_prev: Vec<usize> = (0..dyn_state.modules.len()).collect();
                            dyn_state.resolve_func_in_order(sym_name, &all_prev)
                        } else {
                            dyn_state.resolve_func_in_order(sym_name, &dyn_state.global_order)
                        };
                        if let Some((_, existing_func)) = search {
                            if func_types_equal(&existing_func.ty(&*store), &fty) {
                                imports.push(Extern::Func(existing_func));
                                continue;
                            }
                        }
                    }

                    // Otherwise bind a `GOT.func` indirect trampoline supporting interposition,
                    // circular shared-library dependencies, and weak undefined calls!
                    let got_g = if let Some(&existing) = dyn_state.got_func.get(sym_name) {
                        existing
                    } else {
                        let created = Global::new(
                            &mut *store,
                            GlobalType::new(ValType::I64, Mutability::Var),
                            Val::I64(0),
                        )
                        .map_err(|e| format!("Failed to create GOT.func.{sym_name}: {e}"))?;
                        dyn_state.got_func.insert(sym_name.to_string(), created);
                        created
                    };
                    let tab = dyn_state.indirect_table;
                    let sym_owned = sym_name.to_string();
                    let stub = Func::new(&mut *store, fty, move |mut caller, args, results| {
                        let slot_i64 = got_g.get(&mut caller).i64().unwrap_or(0);
                        let slot = u64::from_ne_bytes(slot_i64.to_ne_bytes());
                        if slot == 0 {
                            return Err(wasmtime::Error::msg(format!(
                                "undefined symbol called: {sym_owned}"
                            )));
                        }
                        let Some(Ref::Func(Some(target))) = tab.get(&mut caller, slot) else {
                            return Err(wasmtime::Error::msg(format!(
                                "invalid GOT.func slot {slot} for {sym_owned}"
                            )));
                        };
                        target.call_on_fiber(&mut caller, args, results)
                    });
                    imports.push(Extern::Func(stub));
                }
            }
        }

        let instance = Instance::new_async(&mut *store, &disc.module, &imports)
            .await
            .map_err(|e| format!("Error instantiating {}: {e:#}", disc.path))?;

        let tls_base = match instance.get_export(&mut *store, "__tls_base") {
            Some(Extern::Global(g)) if g.ty(&*store).mutability() == Mutability::Var => Some(g),
            _ => None,
        };
        let tls_size = match instance.get_export(&mut *store, "__tls_size") {
            Some(Extern::Global(g)) => {
                u64::from_ne_bytes(g.get(&mut *store).i64().unwrap_or(0).to_ne_bytes())
            }
            _ => 0,
        };
        let tls_align = match instance.get_export(&mut *store, "__tls_align") {
            Some(Extern::Global(g)) => {
                u64::from_ne_bytes(g.get(&mut *store).i64().unwrap_or(16).to_ne_bytes()).max(16)
            }
            _ => 16,
        };
        let init_tls_fn = instance
            .get_typed_func::<i64, ()>(&mut *store, "__wasm_init_tls")
            .ok();
        let apply_global_tls_relocs_fn = instance
            .get_typed_func::<(), ()>(&mut *store, "__wasm_apply_global_tls_relocs")
            .ok();

        let initial_tbase = tls_base
            .and_then(|g| g.get(&mut *store).i64())
            .unwrap_or(0);
        cur_thread_tls_bases.push(initial_tbase);

        let dso_idx = dyn_state.modules.len();
        let ctor_slot = if let Some(Extern::Func(ctor_f)) =
            instance.get_export(&mut *store, "__wasm_call_ctors")
        {
            let slot = dyn_state
                .indirect_table
                .grow_async(&mut *store, 1, Ref::Func(Some(ctor_f)))
                .await
                .map_err(|e| format!("Failed to grow indirect table for ctor: {e}"))?;
            dyn_state
                .extra_table_slots
                .push((slot, dso_idx, "__wasm_call_ctors".to_string()));
            Some(slot)
        } else {
            None
        };

        let mut exported_funcs = BTreeMap::new();
        let mut exported_data = BTreeMap::new();
        let export_names: Vec<String> = disc
            .module
            .exports()
            .map(|e| e.name().to_string())
            .collect();
        for name in export_names {
            if is_synthetic_linker_export(&name) {
                continue;
            }
            let is_weak = disc.dylink.is_weak_export(&name);
            let is_tls = disc.dylink.is_tls_export(&name);
            match instance.get_export(&mut *store, &name) {
                Some(Extern::Func(f)) => {
                    exported_funcs.insert(name, (f, is_weak));
                }
                Some(Extern::Global(g)) if g.ty(&*store).mutability() == Mutability::Const => {
                    if let Some(off_i64) = g.get(&mut *store).i64() {
                        let off_u64 = u64::from_ne_bytes(off_i64.to_ne_bytes());
                        exported_data.insert(name, (off_u64, is_weak, is_tls));
                    }
                }
                _ => {}
            }
        }

        pending_needed.push((dso_idx, disc.resolved_deps));
        batch_indices.push(dso_idx);
        dyn_state.modules.push(LoadedDso {
            handle,
            path: disc.path,
            soname: disc.soname,
            wasm_bytes: disc.wasm_bytes,
            module: disc.module,
            dylink: disc.dylink,
            instance,
            mem_base,
            mem_size,
            table_base,
            table_size,
            global_scope,
            ctors_ran: false,
            ctor_slot,
            deps: Vec::new(),
            tls_base,
            tls_size,
            tls_align,
            init_tls_fn,
            apply_global_tls_relocs_fn,
            exported_funcs,
            exported_data,
            func_slots: BTreeMap::new(),
        });
    }

    // Populate direct `deps` indices on each newly loaded DSO and update `global_order`.
    for (dso_idx, resolved_deps) in pending_needed {
        let mut dep_indices = Vec::new();
        for (dep_path, dep_so) in &resolved_deps {
            if let Some(found) = dyn_state.find_loaded(dep_path, dep_so) {
                if !dep_indices.contains(&found) {
                    dep_indices.push(found);
                }
            }
        }
        if let Some(dso) = dyn_state.modules.get_mut(dso_idx) {
            dso.deps = dep_indices;
        }
    }

    if main_is_in_batch {
        if let Some(main_idx) = dyn_state.find_by_handle(1) {
            let bfs = dyn_state.build_local_search_order(main_idx);
            for idx in bfs {
                if !dyn_state.global_order.contains(&idx) {
                    dyn_state.global_order.push(idx);
                }
            }
        }
    }
    for &idx in &batch_indices {
        let is_global = dyn_state.modules.get(idx).is_some_and(|m| m.global_scope);
        if is_global && !dyn_state.global_order.contains(&idx) {
            dyn_state.global_order.push(idx);
        }
    }

    // Build combined symbol search order (`global_order` + full local `DT_NEEDED` BFS subtree,
    // including already-loaded `RTLD_LOCAL` dependencies resolved across symlinks!).
    let mut combined_order = dyn_state.global_order.clone();
    for &idx in batch_indices.iter().rev() {
        for dep_i in dyn_state.build_local_search_order(idx) {
            if !combined_order.contains(&dep_i) {
                combined_order.push(dep_i);
            }
        }
    }

    // Patch all `GOT.mem` and `GOT.func` globals!
    let got_mem_keys: Vec<(String, Global)> = dyn_state
        .got_mem
        .iter()
        .map(|(k, &g)| (k.clone(), g))
        .collect();
    for (sym_name, got_g) in got_mem_keys {
        if let Some((def_idx, offset, is_tls)) =
            dyn_state.resolve_data_in_order(&sym_name, &combined_order)
        {
            if is_tls {
                let tbase_i64 = cur_thread_tls_bases.get(def_idx).copied().unwrap_or(0);
                let tbase_u64 = u64::from_ne_bytes(tbase_i64.to_ne_bytes());
                let addr = tbase_u64.wrapping_add(offset);
                got_g
                    .set(&mut *store, Val::I64(i64::from_ne_bytes(addr.to_ne_bytes())))
                    .map_err(|e| format!("Failed setting TLS GOT.mem.{sym_name}: {e}"))?;
                let already_tracked = dyn_state
                    .tls_got_relocs
                    .iter()
                    .any(|(_, _, i, o)| *i == def_idx && *o == offset);
                if !already_tracked {
                    dyn_state
                        .tls_got_relocs
                        .push((sym_name, got_g, def_idx, offset));
                }
            } else if let Some(def_dso) = dyn_state.modules.get(def_idx) {
                let addr = def_dso.mem_base.wrapping_add(offset);
                got_g
                    .set(&mut *store, Val::I64(i64::from_ne_bytes(addr.to_ne_bytes())))
                    .map_err(|e| format!("Failed setting GOT.mem.{sym_name}: {e}"))?;
            }
        } else if let Some((def_idx, func)) =
            dyn_state.resolve_func_in_order(&sym_name, &combined_order)
        {
            // Rarely, a C symbol imported as data (`GOT.mem`) is actually a function pointer!
            let slot = ensure_func_table_slot(store, dyn_state, def_idx, &sym_name, func).await?;
            got_g
                .set(&mut *store, Val::I64(i64::from_ne_bytes(slot.to_ne_bytes())))
                .map_err(|e| format!("Failed setting GOT.mem.{sym_name}: {e}"))?;
        }
    }

    let got_func_keys: Vec<(String, Global)> = dyn_state
        .got_func
        .iter()
        .map(|(k, &g)| (k.clone(), g))
        .collect();
    for (sym_name, got_g) in got_func_keys {
        if let Some((def_idx, func)) = dyn_state.resolve_func_in_order(&sym_name, &combined_order) {
            let slot = ensure_func_table_slot(store, dyn_state, def_idx, &sym_name, func).await?;
            got_g
                .set(&mut *store, Val::I64(i64::from_ne_bytes(slot.to_ne_bytes())))
                .map_err(|e| format!("Failed setting GOT.func.{sym_name}: {e}"))?;
        }
    }

    // Run `__wasm_apply_data_relocs` in dependency-first order across newly instantiated modules!
    for idx in start_idx..dyn_state.modules.len() {
        let inst_opt = dyn_state.modules.get(idx).map(|m| (m.instance, m.path.clone()));
        if let Some((inst, path)) = inst_opt {
            if let Ok(reloc_fn) = inst.get_typed_func::<(), ()>(&mut *store, "__wasm_apply_data_relocs")
            {
                reloc_fn
                    .call_async(&mut *store, ())
                    .await
                    .map_err(|e| format!("Error applying data relocations in {path}: {e:#}"))?;
            }
        }
    }

    Ok(batch_indices)
}

async fn ensure_func_table_slot(
    store: &mut Store<StoreState>,
    dyn_state: &mut DynamicProcessState,
    def_idx: usize,
    sym_name: &str,
    func: Func,
) -> Result<u64, String> {
    if let Some(&existing_slot) = dyn_state
        .modules
        .get(def_idx)
        .and_then(|m| m.func_slots.get(sym_name))
    {
        return Ok(existing_slot);
    }
    let slot = dyn_state
        .indirect_table
        .grow_async(&mut *store, 1, Ref::Func(Some(func)))
        .await
        .map_err(|e| format!("Failed to grow indirect function table for {sym_name}: {e}"))?;
    if let Some(dso) = dyn_state.modules.get_mut(def_idx) {
        dso.func_slots.insert(sym_name.to_string(), slot);
    }
    dyn_state
        .extra_table_slots
        .push((slot, def_idx, sym_name.to_string()));
    Ok(slot)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn spawn_dynamic_image(
    linker: &mut Linker<StoreState>,
    store: &mut Store<StoreState>,
    exe_path: &str,
    cwd: &str,
    main_bytes: Arc<[u8]>,
    main_module: &Module,
    argv: &[&str],
    env: &[&str],
) -> Result<SpawnedImage, KernelError> {
    let main_dylink = parse_dylink0(&main_bytes).map_err(KernelError::InvalidBinary)?;
    let ld_library_path = env
        .iter()
        .find_map(|s| s.strip_prefix("LD_LIBRARY_PATH="))
        .unwrap_or("")
        .to_string();
    let exe_dir = parent_dir_of(exe_path);

    let discovered = collect_needed_topological(
        store.data_mut(),
        cwd,
        &exe_dir,
        &ld_library_path,
        exe_path,
        Arc::clone(&main_bytes),
        main_module.clone(),
        main_dylink,
        |_, _| false,
    )
    .map_err(KernelError::ProcessFault)?;

    // Reserve page 0 (`65_536`) as a null-guard page, then place each DSO's static data/TLS region!
    let mut cursor = WASM_PAGE_SIZE;
    let total_dsos = discovered.len();
    let mut next_dep_handle = 2_u64;
    let mut batch = Vec::with_capacity(total_dsos);
    for (i, disc) in discovered.into_iter().enumerate() {
        let is_main = i.saturating_add(1) == total_dsos;
        let handle = if is_main {
            1
        } else {
            let h = next_dep_handle;
            next_dep_handle = next_dep_handle.saturating_add(1);
            h
        };
        let align = disc.dylink.mem_align_bytes().max(4096);
        cursor = align_up_pow2(cursor, align);
        let mem_base = cursor;
        let mem_size = disc.dylink.mem_size.max(16);
        cursor = cursor.saturating_add(mem_size);
        batch.push((disc, handle, mem_base, mem_size, true));
    }

    cursor = align_up_pow2(cursor, WASM_PAGE_SIZE);
    let stack_low = cursor;
    let stack_high = stack_low.saturating_add(DYNAMIC_MAIN_STACK_BYTES);
    let aux_page_base = stack_high;
    let frame_buf_page = aux_page_base.saturating_add(WASM_PAGE_SIZE);
    let fb_pages = bytes_to_pages(FORK_FRAME_BUF_BYTES).max(1);
    let brk_start = frame_buf_page.saturating_add(fb_pages.saturating_mul(WASM_PAGE_SIZE));
    let init_pages = bytes_to_pages(brk_start);

    let mem = allocate_or_reuse_memory(store, init_pages).await?;
    let loaded: Result<SpawnedImage, KernelError> = async {
        let kb_addr = frame_buf_page;
        let kb_buf_start = frame_buf_page.saturating_add(DYNAMIC_KB_BYTES);
        let kb_buf_end = frame_buf_page.saturating_add(FORK_FRAME_BUF_BYTES);
        init_kernel_block_at(&mut *store, mem, kb_addr, kb_buf_start, kb_buf_end)?;

        let stack_pointer = Global::new(
            &mut *store,
            GlobalType::new(ValType::I64, Mutability::Var),
            Val::I64(i64::from_ne_bytes(stack_high.to_ne_bytes())),
        )?;
        let kernel_block_ptr = Global::new(
            &mut *store,
            GlobalType::new(ValType::I64, Mutability::Var),
            Val::I64(i64::from_ne_bytes(kb_addr.to_ne_bytes())),
        )?;
        let indirect_table = Table::new_async(
            &mut *store,
            TableType::new64(RefType::FUNCREF, 2, None),
            Ref::Func(None),
        )
        .await?;

        let mut dyn_state = DynamicProcessState {
            stack_pointer,
            kernel_block_ptr,
            indirect_table,
            tags: BTreeMap::new(),
            modules: Vec::new(),
            global_order: Vec::new(),
            next_handle: next_dep_handle,
            ld_library_path,
            exe_dir,
            got_mem: BTreeMap::new(),
            got_func: BTreeMap::new(),
            tls_got_relocs: Vec::new(),
            dladdr_strings: BTreeMap::new(),
            extra_table_slots: Vec::new(),
        };

        let mut dso_tls_bases = Vec::new();
        instantiate_and_link_dso_batch(
            linker,
            store,
            mem,
            &mut dyn_state,
            batch,
            true,
            false,
            &mut dso_tls_bases,
        )
        .await
        .map_err(KernelError::ProcessFault)?;

        let sp_val = write_initial_stack(&mut *store, mem, &stack_pointer, argv, env, aux_page_base)?;
        let sp_i64 = i64::try_from(sp_val).unwrap_or(0);
        stack_pointer.set(&mut *store, Val::I64(sp_i64))?;

        let main_idx = dyn_state
            .find_by_handle(1)
            .ok_or(KernelError::MissingExport("_start"))?;
        let main_instance = dyn_state
            .modules
            .get(main_idx)
            .map(|m| m.instance)
            .ok_or(KernelError::MissingExport("_start"))?;

        Ok(SpawnedImage {
            memory: mem,
            instance: main_instance,
            tls_base: None,
            stack_pointer,
            saved_sp: sp_i64,
            kb_addr,
            dso_tls_bases,
            brk_start,
            dyn_state: Some(dyn_state),
        })
    }
    .await;
    if loaded.is_err() {
        // A failed `SYS_spawn` reports the error to its caller; it must not keep the slot.
        recycle_memory_slot(store, mem).await?;
    }
    loaded
}

#[allow(clippy::too_many_lines)]
async fn clone_dynamic_state_for_fork(
    linker: &Linker<StoreState>,
    store: &mut Store<StoreState>,
    parent_pid: i32,
    child_mem: Memory,
    sp_i64: i64,
    kb_addr: u64,
    calling_dso_tls_bases: &[i64],
) -> Result<DynamicProcessState, KernelError> {
    struct DsoCloneSpec {
        handle: u64,
        path: String,
        soname: String,
        wasm_bytes: Arc<[u8]>,
        module: Module,
        dylink: DylinkMetadata,
        mem_base: u64,
        mem_size: u64,
        table_base: u64,
        table_size: u64,
        global_scope: bool,
        ctors_ran: bool,
        ctor_slot: Option<u64>,
        deps: Vec<usize>,
        tls_size: u64,
        tls_align: u64,
        func_slots: BTreeMap<String, u64>,
    }

    let (
        parent_table_size,
        global_order,
        next_handle,
        ld_library_path,
        exe_dir,
        dladdr_strings,
        extra_table_slots,
        parent_got_mem_pairs,
        parent_got_func_pairs,
        parent_tls_reloc_specs,
        dso_specs,
    ) = {
        let p = store
            .data()
            .processes
            .get(&parent_pid)
            .ok_or_else(|| KernelError::ProcessFault("missing parent process on fork".into()))?;
        let ds = p
            .dyn_state
            .as_ref()
            .ok_or_else(|| KernelError::ProcessFault("missing parent dyn_state".into()))?;
        let tsize = ds.indirect_table.size(&*store);
        let gmem: Vec<(String, Global)> = ds.got_mem.iter().map(|(k, &g)| (k.clone(), g)).collect();
        let gfunc: Vec<(String, Global)> =
            ds.got_func.iter().map(|(k, &g)| (k.clone(), g)).collect();
        let tls_rel: Vec<(String, usize, u64)> = ds
            .tls_got_relocs
            .iter()
            .map(|(k, _, idx, off)| (k.clone(), *idx, *off))
            .collect();
        let specs: Vec<DsoCloneSpec> = ds
            .modules
            .iter()
            .map(|m| DsoCloneSpec {
                handle: m.handle,
                path: m.path.clone(),
                soname: m.soname.clone(),
                wasm_bytes: Arc::clone(&m.wasm_bytes),
                module: m.module.clone(),
                dylink: m.dylink.clone(),
                mem_base: m.mem_base,
                mem_size: m.mem_size,
                table_base: m.table_base,
                table_size: m.table_size,
                global_scope: m.global_scope,
                ctors_ran: m.ctors_ran,
                ctor_slot: m.ctor_slot,
                deps: m.deps.clone(),
                tls_size: m.tls_size,
                tls_align: m.tls_align,
                func_slots: m.func_slots.clone(),
            })
            .collect();
        (
            tsize,
            ds.global_order.clone(),
            ds.next_handle,
            ds.ld_library_path.clone(),
            ds.exe_dir.clone(),
            ds.dladdr_strings.clone(),
            ds.extra_table_slots.clone(),
            gmem,
            gfunc,
            tls_rel,
            specs,
        )
    };

    let child_sp = Global::new(
        &mut *store,
        GlobalType::new(ValType::I64, Mutability::Var),
        Val::I64(sp_i64),
    )?;
    let child_kb = Global::new(
        &mut *store,
        GlobalType::new(ValType::I64, Mutability::Var),
        Val::I64(i64::from_ne_bytes(kb_addr.to_ne_bytes())),
    )?;
    let child_table = Table::new_async(
        &mut *store,
        TableType::new64(RefType::FUNCREF, parent_table_size, None),
        Ref::Func(None),
    )
    .await?;

    let mut child_got_mem = BTreeMap::new();
    for (k, parent_g) in parent_got_mem_pairs {
        let val = parent_g.get(&mut *store);
        let cg = Global::new(&mut *store, GlobalType::new(ValType::I64, Mutability::Var), val)?;
        child_got_mem.insert(k, cg);
    }
    let mut child_got_func = BTreeMap::new();
    for (k, parent_g) in parent_got_func_pairs {
        let val = parent_g.get(&mut *store);
        let cg = Global::new(&mut *store, GlobalType::new(ValType::I64, Mutability::Var), val)?;
        child_got_func.insert(k, cg);
    }

    let mut child_tags: BTreeMap<String, Tag> = BTreeMap::new();
    let mut child_modules: Vec<LoadedDso> = Vec::with_capacity(dso_specs.len());

    for (idx, spec) in dso_specs.into_iter().enumerate() {
        let mem_base_g = Global::new(
            &mut *store,
            GlobalType::new(ValType::I64, Mutability::Const),
            Val::I64(i64::from_ne_bytes(spec.mem_base.to_ne_bytes())),
        )?;
        let table_base_g = Global::new(
            &mut *store,
            GlobalType::new(ValType::I64, Mutability::Const),
            Val::I64(i64::from_ne_bytes(spec.table_base.to_ne_bytes())),
        )?;

        let mut imports: Vec<Extern> = Vec::with_capacity(spec.module.imports().len());
        for imp in spec.module.imports() {
            let mod_name = imp.module();
            let sym_name = imp.name();
            match imp.ty() {
                ExternType::Memory(_) => imports.push(Extern::Memory(child_mem)),
                ExternType::Table(_) => imports.push(Extern::Table(child_table)),
                ExternType::Tag(tag_ty) => {
                    let tag = if let Some(&existing) = child_tags.get(sym_name) {
                        existing
                    } else {
                        let created = Tag::new(&mut *store, &tag_ty)?;
                        child_tags.insert(sym_name.to_string(), created);
                        created
                    };
                    imports.push(Extern::Tag(tag));
                }
                ExternType::Global(gty) => {
                    if mod_name == "env" && sym_name == "__stack_pointer" {
                        imports.push(Extern::Global(child_sp));
                    } else if mod_name == "submilli" && sym_name == "__kernel_block" {
                        imports.push(Extern::Global(child_kb));
                    } else if mod_name == "env" && sym_name == "__memory_base" {
                        imports.push(Extern::Global(mem_base_g));
                    } else if mod_name == "env" && sym_name == "__table_base" {
                        imports.push(Extern::Global(table_base_g));
                    } else if mod_name == "GOT.mem" {
                        let cg = if let Some(&g) = child_got_mem.get(sym_name) {
                            g
                        } else {
                            let g = Global::new(
                                &mut *store,
                                GlobalType::new(ValType::I64, Mutability::Var),
                                Val::I64(0),
                            )?;
                            child_got_mem.insert(sym_name.to_string(), g);
                            g
                        };
                        imports.push(Extern::Global(cg));
                    } else if mod_name == "GOT.func" {
                        let cg = if let Some(&g) = child_got_func.get(sym_name) {
                            g
                        } else {
                            let g = Global::new(
                                &mut *store,
                                GlobalType::new(ValType::I64, Mutability::Var),
                                Val::I64(0),
                            )?;
                            child_got_func.insert(sym_name.to_string(), g);
                            g
                        };
                        imports.push(Extern::Global(cg));
                    } else {
                        let zv = match gty.content() {
                            ValType::I32 => Val::I32(0),
                            _ => Val::I64(0),
                        };
                        imports.push(Extern::Global(Global::new(&mut *store, gty, zv)?));
                    }
                }
                ExternType::Func(fty) => {
                    if is_dyncall_import(mod_name, sym_name) {
                        imports.push(Extern::Func(dyncall_stub(&mut *store, fty)));
                        continue;
                    }
                    if mod_name == LINUX_MODULE {
                        if let Ok(host_ext) = linker.get(&mut *store, mod_name, sym_name) {
                            imports.push(host_ext);
                            continue;
                        }
                    }
                    // Bind directly if already instantiated in `child_modules` and `main` is instantiated!
                    let mut direct_hit: Option<Func> = None;
                    let main_ready = sym_name == EXPORT_SIGNAL_POLL
                        || spec.handle == 1
                        || child_modules.iter().any(|m| m.handle == 1);
                    if main_ready {
                        for &g_idx in &global_order {
                            if let Some(cm) = child_modules.get(g_idx) {
                                if let Some((f, is_weak)) = cm.exported_funcs.get(sym_name) {
                                    if !*is_weak && func_types_equal(&f.ty(&*store), &fty) {
                                        direct_hit = Some(*f);
                                        break;
                                    }
                                    if direct_hit.is_none() && func_types_equal(&f.ty(&*store), &fty) {
                                        direct_hit = Some(*f);
                                    }
                                }
                            }
                        }
                        if direct_hit.is_none()
                            && (spec.handle == 1 || sym_name == EXPORT_SIGNAL_POLL)
                        {
                            for cm in &child_modules {
                                if let Some((f, is_weak)) = cm.exported_funcs.get(sym_name) {
                                    if !*is_weak && func_types_equal(&f.ty(&*store), &fty) {
                                        direct_hit = Some(*f);
                                        break;
                                    }
                                    if direct_hit.is_none() && func_types_equal(&f.ty(&*store), &fty) {
                                        direct_hit = Some(*f);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(f) = direct_hit {
                        imports.push(Extern::Func(f));
                        continue;
                    }
                    let got_g = if let Some(&g) = child_got_func.get(sym_name) {
                        g
                    } else {
                        let g = Global::new(
                            &mut *store,
                            GlobalType::new(ValType::I64, Mutability::Var),
                            Val::I64(0),
                        )?;
                        child_got_func.insert(sym_name.to_string(), g);
                        g
                    };
                    let tab = child_table;
                    let sym_owned = sym_name.to_string();
                    let stub = Func::new(&mut *store, fty, move |mut caller, args, results| {
                        let slot_i64 = got_g.get(&mut caller).i64().unwrap_or(0);
                        let slot = u64::from_ne_bytes(slot_i64.to_ne_bytes());
                        if slot == 0 {
                            return Err(wasmtime::Error::msg(format!(
                                "undefined symbol called: {sym_owned}"
                            )));
                        }
                        let Some(Ref::Func(Some(target))) = tab.get(&mut caller, slot) else {
                            return Err(wasmtime::Error::msg(format!(
                                "invalid GOT.func slot {slot} for {sym_owned}"
                            )));
                        };
                        target.call_on_fiber(&mut caller, args, results)
                    });
                    imports.push(Extern::Func(stub));
                }
            }
        }

        let instance = Instance::new_async(&mut *store, &spec.module, &imports).await?;
        let tls_base = match instance.get_export(&mut *store, "__tls_base") {
            Some(Extern::Global(g)) if g.ty(&*store).mutability() == Mutability::Var => Some(g),
            _ => None,
        };
        let init_tls_fn = instance
            .get_typed_func::<i64, ()>(&mut *store, "__wasm_init_tls")
            .ok();
        let apply_global_tls_relocs_fn = instance
            .get_typed_func::<(), ()>(&mut *store, "__wasm_apply_global_tls_relocs")
            .ok();

        let saved_tbase = calling_dso_tls_bases.get(idx).copied().unwrap_or(0);
        if let Some(g) = tls_base {
            g.set(&mut *store, Val::I64(saved_tbase))?;
            if let Some(reloc_fn) = &apply_global_tls_relocs_fn {
                reloc_fn.call_async(&mut *store, ()).await?;
            }
        }

        let mut exported_funcs = BTreeMap::new();
        let mut exported_data = BTreeMap::new();
        let export_names: Vec<String> = spec
            .module
            .exports()
            .map(|e| e.name().to_string())
            .collect();
        for name in export_names {
            if is_synthetic_linker_export(&name) {
                continue;
            }
            let is_weak = spec.dylink.is_weak_export(&name);
            let is_tls = spec.dylink.is_tls_export(&name);
            match instance.get_export(&mut *store, &name) {
                Some(Extern::Func(f)) => {
                    exported_funcs.insert(name, (f, is_weak));
                }
                Some(Extern::Global(g)) if g.ty(&*store).mutability() == Mutability::Const => {
                    if let Some(off_i64) = g.get(&mut *store).i64() {
                        let off_u64 = u64::from_ne_bytes(off_i64.to_ne_bytes());
                        exported_data.insert(name, (off_u64, is_weak, is_tls));
                    }
                }
                _ => {}
            }
        }

        child_modules.push(LoadedDso {
            handle: spec.handle,
            path: spec.path,
            soname: spec.soname,
            wasm_bytes: spec.wasm_bytes,
            module: spec.module,
            dylink: spec.dylink,
            instance,
            mem_base: spec.mem_base,
            mem_size: spec.mem_size,
            table_base: spec.table_base,
            table_size: spec.table_size,
            global_scope: spec.global_scope,
            ctors_ran: spec.ctors_ran,
            ctor_slot: spec.ctor_slot,
            deps: spec.deps,
            tls_base,
            tls_size: spec.tls_size,
            tls_align: spec.tls_align,
            init_tls_fn,
            apply_global_tls_relocs_fn,
            exported_funcs,
            exported_data,
            func_slots: spec.func_slots,
        });
    }

    // Replay every dynamic `ctor` / `GOT.func` / `dlsym` table slot into `child_table`!
    for &(slot, dso_idx, ref exp_name) in &extra_table_slots {
        if let Some(cm) = child_modules.get(dso_idx) {
            if let Some(Extern::Func(f)) = cm.instance.get_export(&mut *store, exp_name) {
                child_table.set(&mut *store, slot, Ref::Func(Some(f)))?;
            }
        }
    }

    let mut child_tls_relocs = Vec::new();
    for (k, dso_idx, off) in parent_tls_reloc_specs {
        if let Some(&cg) = child_got_mem.get(&k) {
            child_tls_relocs.push((k, cg, dso_idx, off));
        }
    }

    let mut child_dyn = DynamicProcessState {
        stack_pointer: child_sp,
        kernel_block_ptr: child_kb,
        indirect_table: child_table,
        tags: child_tags,
        modules: child_modules,
        global_order,
        next_handle,
        ld_library_path,
        exe_dir,
        got_mem: child_got_mem,
        got_func: child_got_func,
        tls_got_relocs: child_tls_relocs,
        dladdr_strings,
        extra_table_slots,
    };

    // Resolve any newly synthesized `child_got_func` entries (e.g. `RTLD_LOCAL` cross-plugin calls)!
    let mut full_order = child_dyn.global_order.clone();
    for i in (0..child_dyn.modules.len()).rev() {
        if !full_order.contains(&i) {
            full_order.push(i);
        }
    }
    let unresolved_funcs: Vec<(String, Global)> = child_dyn
        .got_func
        .iter()
        .filter_map(|(k, &g)| (g.get(&mut *store).i64() == Some(0)).then_some((k.clone(), g)))
        .collect();
    for (sym_name, got_g) in unresolved_funcs {
        if let Some((def_idx, func)) = child_dyn.resolve_func_in_order(&sym_name, &full_order) {
            if let Ok(slot) = ensure_func_table_slot(store, &mut child_dyn, def_idx, &sym_name, func).await {
                let _ = got_g.set(&mut *store, Val::I64(i64::from_ne_bytes(slot.to_ne_bytes())));
            }
        }
    }

    Ok(child_dyn)
}

fn write_dl_err(store: &mut Store<StoreState>, mem: Memory, err_buf: u64, err_cap: u64, msg: &str) {
    if err_buf == 0 || err_cap == 0 {
        return;
    }
    let max_bytes = usize::try_from(err_cap.saturating_sub(1)).unwrap_or(0).min(512);
    let raw = msg.as_bytes();
    let take = raw.len().min(max_bytes);
    let mut buf = Vec::with_capacity(take.saturating_add(1));
    if let Some(slice) = raw.get(..take) {
        buf.extend_from_slice(slice);
    }
    buf.push(0);
    let _ = store_write_bytes(store, mem, err_buf, &buf);
}

fn write_ctors_out(
    store: &mut Store<StoreState>,
    mem: Memory,
    ctors_buf: u64,
    ctors_cap: u64,
    slots: &[u64],
) {
    if ctors_buf == 0 || ctors_cap == 0 {
        return;
    }
    let max_slots = usize::try_from(ctors_cap.saturating_sub(1)).unwrap_or(0);
    let take = slots.len().min(max_slots);
    let mut raw = Vec::with_capacity(take.saturating_add(1).saturating_mul(8));
    raw.extend_from_slice(&(u64::try_from(take).unwrap_or(0)).to_le_bytes());
    for &slot in slots.iter().take(take) {
        raw.extend_from_slice(&slot.to_le_bytes());
    }
    let _ = store_write_bytes(store, mem, ctors_buf, &raw);
}

#[allow(clippy::too_many_lines)]
async fn handle_dlopen_request(
    linker: &mut Linker<StoreState>,
    store: &mut Store<StoreState>,
    pid: i32,
    tid: i32,
    req: DlopenRequest,
) -> Result<(), KernelError> {
    let finish_with = |store: &mut Store<StoreState>, res: i64| {
        if let Some(t) = store.data_mut().threads.get_mut(&tid) {
            t.dlopen_result = Some(res);
        }
        store.data_mut().enqueue_runnable(tid);
    };

    let Some(mem) = store.data().processes.get(&pid).map(|p| p.memory) else {
        finish_with(store, -1);
        return Ok(());
    };

    // Case 1: `dlopen(NULL, flags)` -> return handle `1` (main program) and any un-run initial ctors!
    let Some(raw_path) = req.path else {
        let mut pending_ctors = Vec::new();
        if let Some(p) = store.data_mut().processes.get_mut(&pid) {
            if let Some(ds) = &mut p.dyn_state {
                for m in &mut ds.modules {
                    if !m.ctors_ran {
                        m.ctors_ran = true;
                        if let Some(slot) = m.ctor_slot {
                            pending_ctors.push(slot);
                        }
                    }
                }
            } else {
                write_dl_err(
                    store,
                    mem,
                    req.err_buf,
                    req.err_cap,
                    "Dynamic loading not supported in static binary",
                );
                finish_with(store, -1);
                return Ok(());
            }
        }
        write_ctors_out(store, mem, req.ctors_buf, req.ctors_cap, &pending_ctors);
        finish_with(store, 1);
        return Ok(());
    };

    let is_global = (req.flags & RTLD_GLOBAL) != 0;
    let is_noload = (req.flags & RTLD_NOLOAD) != 0;
    let strict_now = (req.flags & RTLD_NOW) != 0;

    // Check if already loaded by path or soname!
    let existing_hit = {
        let s = store.data();
        let view = s.build_proc_view();
        if let Some(p) = s.processes.get(&pid) {
            if let Some(ds) = &p.dyn_state {
                let resolved_opt = resolve_shared_library(
                    &s.vfs,
                    &p.cwd,
                    &ds.exe_dir,
                    &[],
                    &ds.ld_library_path,
                    &raw_path,
                    &view,
                )
                .ok()
                .map(|(norm, _)| norm);
                let probe_path = resolved_opt.as_deref().unwrap_or(&raw_path);
                let base = basename_of(&raw_path);
                ds.find_loaded(probe_path, base)
                    .and_then(|idx| ds.modules.get(idx).map(|m| (idx, m.handle)))
            } else {
                None
            }
        } else {
            None
        }
    };

    if let Some((idx, handle)) = existing_hit {
        if is_global {
            if let Some(p) = store.data_mut().processes.get_mut(&pid) {
                if let Some(ds) = &mut p.dyn_state {
                    let bfs = ds.build_local_search_order(idx);
                    for dep_i in bfs {
                        if let Some(m) = ds.modules.get_mut(dep_i) {
                            m.global_scope = true;
                        }
                        if !ds.global_order.contains(&dep_i) {
                            ds.global_order.push(dep_i);
                        }
                    }
                }
            }
        }
        write_ctors_out(store, mem, req.ctors_buf, req.ctors_cap, &[]);
        finish_with(store, i64::try_from(handle).unwrap_or(1));
        return Ok(());
    }

    if is_noload {
        write_ctors_out(store, mem, req.ctors_buf, req.ctors_cap, &[]);
        finish_with(store, 0);
        return Ok(());
    }

    // Resolve and compile root `.so` and any newly needed transitive `.so`s!
    let discovered_res: Result<(Vec<DiscoveredDso>, DynamicProcessState, Vec<i64>), String> = {
        let s = store.data_mut();
        let view = s.build_proc_view();
        let (cwd, exe_dir, ld_lib, main_rpaths, loaded_paths_and_sonames) = {
            let Some(p) = s.processes.get(&pid) else {
                return Ok(());
            };
            let Some(ds) = &p.dyn_state else {
                return Ok(());
            };
            let main_rp = ds
                .find_by_handle(1)
                .and_then(|i| ds.modules.get(i))
                .map_or_else(Vec::new, |m| m.dylink.rpaths.clone());
            let pairs: Vec<(String, String)> = ds
                .modules
                .iter()
                .map(|m| (m.path.clone(), m.soname.clone()))
                .collect();
            (
                p.cwd.clone(),
                ds.exe_dir.clone(),
                ds.ld_library_path.clone(),
                main_rp,
                pairs,
            )
        };

        let resolved_root = resolve_shared_library(
            &s.vfs,
            &cwd,
            &exe_dir,
            &main_rpaths,
            &ld_lib,
            &raw_path,
            &view,
        );
        match resolved_root {
            Err(err_msg) => Err(err_msg),
            Ok((norm_path, root_vec)) => {
                let dylink_res = parse_dylink0(&root_vec)
                    .map_err(|_| format!("Invalid dylink.0 section in {norm_path}"));
                let mod_res = s
                    .compile_cached(&root_vec)
                    .map_err(|_| format!("Failed to compile shared object {norm_path}"));
                match (dylink_res, mod_res) {
                    (Ok(root_dylink), Ok(root_mod)) => {
                        let root_arc: Arc<[u8]> = Arc::from(root_vec);
                        let root_dir = parent_dir_of(&norm_path);
                        let topo = collect_needed_topological(
                            s,
                            &cwd,
                            &root_dir,
                            &ld_lib,
                            &norm_path,
                            root_arc,
                            root_mod,
                            root_dylink,
                            |cand_path, cand_so| {
                                loaded_paths_and_sonames.iter().any(|(lp, ls)| {
                                    lp == cand_path || (!cand_so.is_empty() && ls == cand_so)
                                })
                            },
                        );
                        match topo {
                            Err(e) => Err(e),
                            Ok(list) => {
                                let ds_taken = s
                                    .processes
                                    .get_mut(&pid)
                                    .and_then(|p| p.dyn_state.take())
                                    .ok_or_else(|| "Missing dynamic state".to_string());
                                let t_bases = s
                                    .threads
                                    .get(&tid)
                                    .map_or_else(Vec::new, |t| t.dso_tls_bases.clone());
                                ds_taken.map(|ds| (list, ds, t_bases))
                            }
                        }
                    }
                    (Err(e), _) | (_, Err(e)) => Err(e),
                }
            }
        }
    };

    let (discovered, mut dyn_state, mut cur_tls_bases) = match discovered_res {
        Ok(v) => v,
        Err(err_msg) => {
            write_dl_err(store, mem, req.err_buf, req.err_cap, &err_msg);
            finish_with(store, 0);
            return Ok(());
        }
    };

    // Allocate contiguous memory pages for all newly discovered DSOs!
    let mut rel_cursor = 0_u64;
    let mut rel_offsets = Vec::with_capacity(discovered.len());
    for disc in &discovered {
        let align = disc.dylink.mem_align_bytes().max(4096);
        rel_cursor = align_up_pow2(rel_cursor, align);
        let sz = disc.dylink.mem_size.max(16);
        rel_offsets.push((rel_cursor, sz));
        rel_cursor = rel_cursor.saturating_add(sz);
    }
    let needed_pages = bytes_to_pages(rel_cursor).max(1);
    let alloc_bytes = needed_pages.saturating_mul(WASM_PAGE_SIZE);
    let reused_vma = store
        .data_mut()
        .processes
        .get_mut(&pid)
        .and_then(|p| take_free_vma(&mut p.free_vmas, alloc_bytes));
    let region_base = if let Some(addr) = reused_vma {
        let _ = zero_dirty_range(&mut *store, mem, addr, alloc_bytes);
        addr
    } else {
        match kernel_memory_grow_async(store, mem, needed_pages).await {
            Ok(old_pages) => old_pages.saturating_mul(WASM_PAGE_SIZE),
            Err(e) => {
                if let Some(p) = store.data_mut().processes.get_mut(&pid) {
                    p.dyn_state = Some(dyn_state);
                }
                write_dl_err(
                    store,
                    mem,
                    req.err_buf,
                    req.err_cap,
                    &format!("Out of memory loading {raw_path}: {e}"),
                );
                finish_with(store, 0);
                return Ok(());
            }
        }
    };

    let prev_mod_len = dyn_state.modules.len();
    let prev_tls_len = cur_tls_bases.len();
    let prev_extra_len = dyn_state.extra_table_slots.len();
    let prev_next_handle = dyn_state.next_handle;

    let mut batch = Vec::with_capacity(discovered.len());
    let mut root_handle = 0_u64;
    for (disc, (rel_off, sz)) in discovered.into_iter().zip(rel_offsets) {
        let h = dyn_state.next_handle;
        dyn_state.next_handle = dyn_state.next_handle.saturating_add(1);
        root_handle = h;
        batch.push((disc, h, region_base.saturating_add(rel_off), sz, is_global));
    }

    let link_res = instantiate_and_link_dso_batch(
        linker,
        store,
        mem,
        &mut dyn_state,
        batch,
        false,
        strict_now,
        &mut cur_tls_bases,
    )
    .await;

    match link_res {
        Err(err_msg) => {
            dyn_state.modules.truncate(prev_mod_len);
            dyn_state.global_order.retain(|&idx| idx < prev_mod_len);
            cur_tls_bases.truncate(prev_tls_len);
            dyn_state.extra_table_slots.truncate(prev_extra_len);
            dyn_state.next_handle = prev_next_handle;
            if let Some(p) = store.data_mut().processes.get_mut(&pid) {
                insert_free_vma(&mut p.free_vmas, region_base, alloc_bytes);
                p.dyn_state = Some(dyn_state);
            }
            write_dl_err(store, mem, req.err_buf, req.err_cap, &err_msg);
            finish_with(store, 0);
        }
        Ok(new_indices) => {
            let mut ctor_slots = Vec::new();
            for idx in new_indices {
                if let Some(m) = dyn_state.modules.get_mut(idx) {
                    if !m.ctors_ran {
                        m.ctors_ran = true;
                        if let Some(slot) = m.ctor_slot {
                            ctor_slots.push(slot);
                        }
                    }
                }
            }
            {
                let s = store.data_mut();
                if let Some(t) = s.threads.get_mut(&tid) {
                    t.dso_tls_bases = cur_tls_bases;
                }
                if let Some(p) = s.processes.get_mut(&pid) {
                    p.dyn_state = Some(dyn_state);
                }
            }
            write_ctors_out(store, mem, req.ctors_buf, req.ctors_cap, &ctor_slots);
            finish_with(store, i64::try_from(root_handle).unwrap_or(1));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn sys_dlopen(
    caller: &mut Caller<'_, StoreState>,
    path_ptr: u64,
    flags: i32,
    ctors_buf: u64,
    ctors_cap: u64,
    err_buf: u64,
    err_cap: u64,
) -> wasmtime::Result<i64> {
    let (mem, has_dyn) = match caller.data().active_proc() {
        Ok(p) => (p.memory, p.dyn_state.is_some()),
        Err(e) => return Ok(e.to_syscall_ret()),
    };
    if !has_dyn {
        if err_buf != 0 && err_cap > 0 {
            let msg = b"Dynamic loading not supported in static binary\0";
            let take = msg.len().min(usize::try_from(err_cap).unwrap_or(0));
            if let Some(slice) = msg.get(..take) {
                let _ = guest_write(caller, mem, err_buf, slice);
            }
        }
        return Ok(Errno::Enosys.to_syscall_ret());
    }

    let path = if path_ptr == 0 {
        None
    } else {
        match guest_read_cstr(caller, mem, path_ptr) {
            Ok(s) => Some(s),
            Err(e) => return Ok(e.to_syscall_ret()),
        }
    };

    if let Ok(t) = caller.data_mut().active_thread_mut() {
        t.dlopen_requested = Some(DlopenRequest {
            path,
            flags,
            ctors_buf,
            ctors_cap,
            err_buf,
            err_cap,
        });
    }
    caller.suspend_fiber()?;
    let ret = caller
        .data_mut()
        .active_thread_mut()
        .ok()
        .and_then(|t| t.dlopen_result.take())
        .unwrap_or(-1);
    Ok(ret)
}

fn write_caller_dl_err(
    caller: &mut Caller<'_, StoreState>,
    mem: Memory,
    err_buf: u64,
    err_cap: u64,
    msg: &str,
) {
    if err_buf == 0 || err_cap == 0 {
        return;
    }
    let max_bytes = usize::try_from(err_cap.saturating_sub(1)).unwrap_or(0).min(512);
    let raw = msg.as_bytes();
    let take = raw.len().min(max_bytes);
    let mut out = Vec::with_capacity(take.saturating_add(1));
    if let Some(s) = raw.get(..take) {
        out.extend_from_slice(s);
    }
    out.push(0);
    let _ = guest_write(caller, mem, err_buf, &out);
}

#[allow(clippy::too_many_lines)]
fn sys_dlsym(
    caller: &mut Caller<'_, StoreState>,
    handle: i64,
    name_ptr: u64,
    out_addr: u64,
    err_buf: u64,
    err_cap: u64,
) -> i64 {
    let Ok(mem) = caller.data().active_proc().map(|p| p.memory) else {
        return Errno::Esrch.to_syscall_ret();
    };
    let Ok(sym_name) = guest_read_cstr(caller, mem, name_ptr) else {
        return Errno::Efault.to_syscall_ret();
    };

    enum SymMatch {
        Func {
            dso_idx: usize,
            func: Func,
            existing_slot: Option<u64>,
            table: Table,
        },
        Addr(u64),
    }

    let lookup_res: Result<SymMatch, String> = {
        let s = caller.data();
        let Ok(p) = s.active_proc() else {
            return Errno::Esrch.to_syscall_ret();
        };
        let Some(ds) = &p.dyn_state else {
            write_caller_dl_err(
                caller,
                mem,
                err_buf,
                err_cap,
                "Dynamic loading not supported in static binary",
            );
            return -1;
        };
        let t_bases = s
            .active_thread()
            .map_or(&[][..], |t| t.dso_tls_bases.as_slice());

        let search_order: Vec<usize> = if handle == RTLD_DEFAULT_HANDLE {
            ds.global_order.clone()
        } else if handle == RTLD_NEXT_HANDLE {
            ds.global_order.get(1..).unwrap_or(&[]).to_vec()
        } else if handle > 0 {
            let h_u64 = u64::try_from(handle).unwrap_or(0);
            let Some(root_idx) = ds.find_by_handle(h_u64) else {
                write_caller_dl_err(caller, mem, err_buf, err_cap, "Invalid dlsym library handle");
                return -1;
            };
            ds.build_local_search_order(root_idx)
        } else {
            write_caller_dl_err(caller, mem, err_buf, err_cap, "Invalid dlsym library handle");
            return -1;
        };

        let mut weak_hit: Option<SymMatch> = None;
        let mut strong_hit: Option<SymMatch> = None;
        for &idx in &search_order {
            let Some(dso) = ds.modules.get(idx) else {
                continue;
            };
            if let Some(&(func, is_weak)) = dso.exported_funcs.get(&sym_name) {
                let m = SymMatch::Func {
                    dso_idx: idx,
                    func,
                    existing_slot: dso.func_slots.get(&sym_name).copied(),
                    table: ds.indirect_table,
                };
                if !is_weak {
                    strong_hit = Some(m);
                    break;
                }
                if weak_hit.is_none() {
                    weak_hit = Some(m);
                }
            } else if let Some(&(offset, is_weak, is_tls)) = dso.exported_data.get(&sym_name) {
                let addr = if is_tls {
                    let tb_i64 = t_bases.get(idx).copied().unwrap_or(0);
                    u64::from_ne_bytes(tb_i64.to_ne_bytes()).wrapping_add(offset)
                } else {
                    dso.mem_base.wrapping_add(offset)
                };
                let m = SymMatch::Addr(addr);
                if !is_weak {
                    strong_hit = Some(m);
                    break;
                }
                if weak_hit.is_none() {
                    weak_hit = Some(m);
                }
            }
        }

        strong_hit
            .or(weak_hit)
            .ok_or_else(|| format!("Symbol not found: {sym_name}"))
    };

    let sym_match = match lookup_res {
        Ok(m) => m,
        Err(msg) => {
            write_caller_dl_err(caller, mem, err_buf, err_cap, &msg);
            return -1;
        }
    };

    let resolved_addr = match sym_match {
        SymMatch::Addr(a) => a,
        SymMatch::Func {
            dso_idx,
            func,
            existing_slot: Some(slot),
            ..
        } => {
            let _ = (dso_idx, func);
            slot
        }
        SymMatch::Func {
            dso_idx,
            func,
            existing_slot: None,
            table,
        } => {
            let Ok(slot) = table.grow_on_fiber(&mut *caller, 1, Ref::Func(Some(func))) else {
                write_caller_dl_err(caller, mem, err_buf, err_cap, "Out of table space in dlsym");
                return -1;
            };
            if let Ok(p) = caller.data_mut().active_proc_mut() {
                if let Some(ds) = &mut p.dyn_state {
                    if let Some(dso) = ds.modules.get_mut(dso_idx) {
                        dso.func_slots.insert(sym_name.clone(), slot);
                    }
                    ds.extra_table_slots.push((slot, dso_idx, sym_name));
                }
            }
            slot
        }
    };

    if guest_write(caller, mem, out_addr, &resolved_addr.to_le_bytes()).is_err() {
        return Errno::Efault.to_syscall_ret();
    }
    0
}

fn sys_dlclose(caller: &Caller<'_, StoreState>, handle: i64) -> i64 {
    if handle <= 0 {
        return -1;
    }
    let h_u64 = u64::try_from(handle).unwrap_or(0);
    let exists = caller
        .data()
        .active_proc()
        .ok()
        .and_then(|p| p.dyn_state.as_ref())
        .and_then(|ds| ds.find_by_handle(h_u64))
        .is_some();
    if exists {
        0
    } else {
        -1
    }
}

fn intern_dladdr_string(
    caller: &mut Caller<'_, StoreState>,
    mem: Memory,
    s: &str,
) -> Result<u64, Errno> {
    if let Some(existing) = caller
        .data()
        .active_proc()
        .ok()
        .and_then(|p| p.dyn_state.as_ref())
        .and_then(|ds| ds.dladdr_strings.get(s).copied())
    {
        return Ok(existing);
    }
    let mut bytes = s.as_bytes().to_vec();
    bytes.push(0);
    let len_u64 = u64::try_from(bytes.len()).map_err(|_| Errno::Enomem)?;
    let pages = bytes_to_pages(len_u64).max(1);
    let alloc_bytes = pages.saturating_mul(WASM_PAGE_SIZE);
    let reused = caller
        .data_mut()
        .active_proc_mut()
        .ok()
        .and_then(|p| take_free_vma(&mut p.free_vmas, alloc_bytes));
    let addr = if let Some(a) = reused {
        zero_dirty_range(&mut *caller, mem, a, alloc_bytes)?;
        a
    } else {
        let old = kernel_memory_grow_on_fiber(caller, mem, pages).map_err(|_| Errno::Enomem)?;
        old.saturating_mul(WASM_PAGE_SIZE)
    };
    guest_write(caller, mem, addr, &bytes)?;
    let rem = alloc_bytes.saturating_sub(align_up_pow2(len_u64, 64));
    if let Ok(p) = caller.data_mut().active_proc_mut() {
        if rem >= 4096 {
            insert_free_vma(
                &mut p.free_vmas,
                addr.saturating_add(align_up_pow2(len_u64, 64)),
                rem,
            );
        }
        if let Some(ds) = &mut p.dyn_state {
            ds.dladdr_strings.insert(s.to_string(), addr);
        }
    }
    Ok(addr)
}

fn sys_dladdr(caller: &mut Caller<'_, StoreState>, addr: u64, info_ptr: u64) -> i64 {
    if addr == 0 || info_ptr == 0 {
        return 0;
    }
    let hit = {
        let Ok(p) = caller.data().active_proc() else {
            return 0;
        };
        let Some(ds) = &p.dyn_state else {
            return 0;
        };
        let mem = p.memory;
        let mut matched: Option<DladdrMatch> = None;

        // 1. Check function pointer table slots (`func_slots` and `[table_base .. table_base + table_size)`).
        for dso in &ds.modules {
            if let Some((sname, &slot)) = dso.func_slots.iter().find(|(_, &s)| s == addr) {
                matched = Some((
                    mem,
                    dso.path.clone(),
                    dso.mem_base,
                    Some((sname.clone(), slot)),
                ));
                break;
            }
            if dso.table_size > 0
                && addr >= dso.table_base
                && addr < dso.table_base.saturating_add(dso.table_size)
            {
                matched = Some((mem, dso.path.clone(), dso.mem_base, None));
                break;
            }
        }

        // 2. Check data segment linear memory ranges `[mem_base .. mem_base + mem_size)`.
        if matched.is_none() {
            for dso in &ds.modules {
                if addr >= dso.mem_base && addr < dso.mem_base.saturating_add(dso.mem_size) {
                    let rel = addr.saturating_sub(dso.mem_base);
                    let mut best: Option<(String, u64)> = None;
                    for (sname, &(off, _, is_tls)) in &dso.exported_data {
                        if !is_tls && off <= rel && best.as_ref().is_none_or(|(_, bo)| off >= *bo) {
                            best = Some((sname.clone(), dso.mem_base.wrapping_add(off)));
                        }
                    }
                    matched = Some((mem, dso.path.clone(), dso.mem_base, best));
                    break;
                }
            }
        }
        matched
    };

    let Some((mem, fname, fbase, sym_opt)) = hit else {
        return 0;
    };
    let Ok(fname_ptr) = intern_dladdr_string(caller, mem, &fname) else {
        return 0;
    };
    let (sname_ptr, saddr) = if let Some((sname, sa)) = sym_opt {
        match intern_dladdr_string(caller, mem, &sname) {
            Ok(sp) => (sp, sa),
            Err(_) => (0, 0),
        }
    } else {
        (0, 0)
    };

    let mut info = [0_u8; 32];
    if let Some(s) = info.get_mut(0..8) {
        s.copy_from_slice(&fname_ptr.to_le_bytes());
    }
    if let Some(s) = info.get_mut(8..16) {
        s.copy_from_slice(&fbase.to_le_bytes());
    }
    if let Some(s) = info.get_mut(16..24) {
        s.copy_from_slice(&sname_ptr.to_le_bytes());
    }
    if let Some(s) = info.get_mut(24..32) {
        s.copy_from_slice(&saddr.to_le_bytes());
    }
    if guest_write(caller, mem, info_ptr, &info).is_err() {
        return 0;
    }
    1
}

fn set_rewind_result(
    store: &mut Store<StoreState>,
    mem: Memory,
    kb_addr: u64,
    fork_ret: i64,
) -> Result<(), KernelError> {
    let state_off = usize::try_from(kb_addr.saturating_add(kernel_block::STATE_OFFSET))
        .map_err(|_| KernelError::InvalidBinary(Errno::Efault))?;
    let res_off = usize::try_from(kb_addr.saturating_add(kernel_block::FORK_RESULT_OFFSET))
        .map_err(|_| KernelError::InvalidBinary(Errno::Efault))?;
    mem.write(
        &mut *store,
        state_off,
        &kernel_block::STATE_REWINDING.to_le_bytes(),
    )?;
    mem.write(&mut *store, res_off, &fork_ret.to_le_bytes())?;
    Ok(())
}

/// A `submilli.dyncall_<sig>` import (`docs/abi.md` section 12.1): where a module's gates
/// send a call through a function pointer at or above `DYN_BASE`, which is RV64 code. There
/// is no interpreter yet (milestone M4), so such a call is an illegal instruction and ends
/// the process with `SIGILL`.
fn dyncall_stub(store: &mut Store<StoreState>, ty: FuncType) -> Func {
    Func::new(store, ty, |mut caller, _args, _results| {
        if let Ok(p) = caller.data_mut().active_proc_mut() {
            p.group_exit_status = Some(i32::from(SIGILL));
        }
        Err(wasmtime::Error::msg("process_signal_terminated"))
    })
}

fn is_dyncall_import(module: &str, name: &str) -> bool {
    module == SUBMILLI_MODULE && name.starts_with(SUBMILLI_DYNCALL_PREFIX)
}

async fn instantiate_with_memory(
    linker: &mut Linker<StoreState>,
    store: &mut Store<StoreState>,
    module: &Module,
    memory: Memory,
) -> Result<(Instance, Option<Global>), KernelError> {
    linker.allow_shadowing(true);
    linker.define(&*store, "submilli", "memory", memory)?;
    // ABI v2 (`docs/abi.md` section 6): a statically linked module reaches its kernel block
    // through the imported global `submilli.__kernel_block`. Each instance is one thread, so
    // each gets a global of its own; the caller allocates the block and sets the address.
    let wants_kernel_block = module
        .imports()
        .any(|imp| imp.module() == "submilli" && imp.name() == "__kernel_block");
    let kb_global = if wants_kernel_block {
        let global = Global::new(
            &mut *store,
            GlobalType::new(ValType::I64, Mutability::Var),
            Val::I64(0),
        )?;
        linker.define(&*store, "submilli", "__kernel_block", global)?;
        Some(global)
    } else {
        None
    };
    for imp in module.imports() {
        if let ExternType::Func(ty) = imp.ty() {
            if is_dyncall_import(imp.module(), imp.name()) {
                let stub = dyncall_stub(&mut *store, ty);
                linker.define(&*store, SUBMILLI_MODULE, imp.name(), stub)?;
            }
        }
    }
    let instance = linker.instantiate_async(store, module).await?;
    Ok((instance, kb_global))
}

fn register_syscalls(linker: &mut Linker<StoreState>) -> Result<(), KernelError> {
    let engine = linker.engine().clone();
    for spec in SYSCALL_SPECS {
        let params: Vec<ValType> = spec
            .params
            .iter()
            .map(|p| match p {
                WasmScalar::I32 => ValType::I32,
                WasmScalar::I64 => ValType::I64,
            })
            .collect();
        let func_ty = FuncType::new(&engine, params, [ValType::I64]);
        let nr_opt = spec.nr;
        let import_name = spec.import_name;

        linker.func_new(
            LINUX_MODULE,
            import_name,
            func_ty,
            move |mut caller, args, results| {
                let ret = dispatch_syscall(&mut caller, import_name, nr_opt, args)?;
                if let Some(slot) = results.first_mut() {
                    *slot = Val::I64(ret);
                }
                Ok(())
            },
        )?;
    }
    Ok(())
}

fn arg_i32(args: &[Val], idx: usize) -> i32 {
    match args.get(idx) {
        Some(Val::I32(v)) => *v,
        Some(Val::I64(v)) => {
            let low = u64::from_ne_bytes(v.to_ne_bytes()) & 0xffff_ffff;
            let low_u32 = u32::try_from(low).unwrap_or(0);
            i32::from_ne_bytes(low_u32.to_ne_bytes())
        }
        _ => 0,
    }
}

fn arg_u64(args: &[Val], idx: usize) -> u64 {
    match args.get(idx) {
        Some(Val::I64(v)) => u64::from_ne_bytes(v.to_ne_bytes()),
        Some(Val::I32(v)) => {
            let ext = i64::from(*v);
            u64::from_ne_bytes(ext.to_ne_bytes())
        }
        _ => 0,
    }
}

/// Applies default actions for pending unmasked signals on the calling thread's fiber.
/// Handled signals remain pending for libc (`SYS_sigdeliver`); returns `Ok(true)` if a caught
/// signal interrupted a blocking wait.
fn check_and_deliver_signals(
    caller: &mut Caller<'_, StoreState>,
    in_blocking_wait: bool,
    always_interrupt: bool,
) -> wasmtime::Result<bool> {
    loop {
        let next_sig = {
            let s = caller.data_mut();
            let cur_pid = s.current_pid;
            let cur_tid = s.current_tid;
            let Some(sig_blocked) = s.threads.get(&cur_tid).map(|t| t.sig_blocked) else {
                return Ok(false);
            };
            // ABI v2: a signal with a handler is not taken here. It stays pending until libc
            // asks for it with `SYS_sigdeliver`; only default actions are the kernel's.
            let held = sig_blocked | signals_v2::caught_mask(s, cur_pid);
            let from_thread = s
                .threads
                .get_mut(&cur_tid)
                .and_then(|t| dequeue_unmasked(&mut t.sig_pending, held));
            let sig = if let Some(sig) = from_thread {
                sig
            } else if let Some(sig) = s
                .processes
                .get_mut(&cur_pid)
                .and_then(|p| dequeue_unmasked(&mut p.sig_pending, held))
            {
                sig
            } else {
                break;
            };
            let act = s
                .processes
                .get(&cur_pid)
                .and_then(|p| p.sig_actions.get(sig))
                .unwrap_or_default();
            (sig, act)
        };
        let (sig, act) = next_sig;

        if sig == SIGKILL {
            if let Ok(p) = caller.data_mut().active_proc_mut() {
                p.group_exit_status = Some(i32::from(SIGKILL));
            }
            return Err(wasmtime::Error::msg("process_killed"));
        }

        if sig == SIGSTOP || (act.handler == SIG_DFL && default_action(sig) == DefaultSignalAction::Stop) {
            let ppid = if let Ok(p) = caller.data_mut().active_proc_mut() {
                p.stopped = true;
                p.stop_report = Some(sig);
                p.ppid
            } else {
                0
            };
            caller.data_mut().wake_wait4_parent(ppid);
            caller.suspend_fiber()?;
            continue;
        }

        if act.handler == SIG_IGN {
            continue;
        }
        if act.handler == SIG_DFL {
            match default_action(sig) {
                DefaultSignalAction::Ignore | DefaultSignalAction::Continue => continue,
                DefaultSignalAction::Terminate => {
                    if let Ok(p) = caller.data_mut().active_proc_mut() {
                        p.group_exit_status = Some(i32::from(sig));
                    }
                    return Err(wasmtime::Error::msg("process_signal_terminated"));
                }
                DefaultSignalAction::Stop => continue,
            }
        }
    }
    Ok(signals_v2::interrupts_wait(
        caller,
        in_blocking_wait,
        always_interrupt,
    ))
}

fn dispatch_syscall(
    caller: &mut Caller<'_, StoreState>,
    import_name: &'static str,
    nr_opt: Option<u32>,
    args: &[Val],
) -> wasmtime::Result<i64> {
    let ret = dispatch_syscall_inner(caller, import_name, nr_opt, args)?;
    Ok(signals_v2::syscall_exit(caller, ret))
}

fn dispatch_syscall_inner(
    caller: &mut Caller<'_, StoreState>,
    import_name: &'static str,
    nr_opt: Option<u32>,
    args: &[Val],
) -> wasmtime::Result<i64> {
    let _ = check_and_deliver_signals(caller, false, false)?;

    match import_name {
        "SYS_sigdeliver" => return signals_v2::sys_sigdeliver(caller, arg_u64(args, 0)),
        "SYS_rt_sigreturn" => return signals_v2::sys_rt_sigreturn(caller, arg_u64(args, 0)),
        "SYS_fork" => return sys_fork(caller, ForkRequest::default()),
        "SYS_spawn" => {
            return sys_spawn(
                caller,
                arg_u64(args, 0),
                arg_u64(args, 1),
                arg_u64(args, 2),
                arg_u64(args, 3),
            )
        }
        "SYS_clone" => {
            let flags = arg_u64(args, 0);
            let child_stack = arg_u64(args, 1);
            let ptid_ptr = arg_u64(args, 2);
            let ctid_ptr = arg_u64(args, 4);
            let is_vfork = (flags & (CLONE_VM | CLONE_VFORK)) == (CLONE_VM | CLONE_VFORK);
            if ((flags & CLONE_VM) == 0 || is_vfork) && child_stack == 0 {
                let fork_req = ForkRequest {
                    parent_tid_ptr: ((flags & CLONE_PARENT_SETTID) != 0 && ptid_ptr != 0)
                        .then_some(ptid_ptr),
                    child_tid_ptr: ((flags & CLONE_CHILD_SETTID) != 0 && ctid_ptr != 0)
                        .then_some(ctid_ptr),
                    clear_child_tid: if (flags & CLONE_CHILD_CLEARTID) != 0 {
                        ctid_ptr
                    } else {
                        0
                    },
                };
                return sys_fork(caller, fork_req);
            }
            return Ok(Errno::Enosys.to_syscall_ret());
        }
        "SYS_thread_clone" => {
            let flags = arg_u64(args, 0);
            let sp = arg_u64(args, 1);
            let ptid_ptr = arg_u64(args, 2);
            let boot_u64 = arg_u64(args, 3);
            let ctid_ptr = arg_u64(args, 4);
            return match sys_thread_clone(caller, flags, sp, ptid_ptr, boot_u64, ctid_ptr)? {
                Ok(v) => Ok(v),
                Err(errno) => Ok(errno.to_syscall_ret()),
            };
        }
        "SYS_dlopen" => {
            let path_ptr = arg_u64(args, 0);
            let flags = arg_i32(args, 1);
            let ctors_buf = arg_u64(args, 2);
            let ctors_cap = arg_u64(args, 3);
            let err_buf = arg_u64(args, 4);
            let err_cap = arg_u64(args, 5);
            return sys_dlopen(caller, path_ptr, flags, ctors_buf, ctors_cap, err_buf, err_cap);
        }
        "SYS_dlsym" => {
            let handle = match args.first() {
                Some(Val::I64(v)) => *v,
                _ => 0,
            };
            let name_ptr = arg_u64(args, 1);
            let out_addr = arg_u64(args, 2);
            let err_buf = arg_u64(args, 3);
            let err_cap = arg_u64(args, 4);
            return Ok(sys_dlsym(caller, handle, name_ptr, out_addr, err_buf, err_cap));
        }
        "SYS_dlclose" => {
            let handle = match args.first() {
                Some(Val::I64(v)) => *v,
                _ => 0,
            };
            return Ok(sys_dlclose(caller, handle));
        }
        "SYS_dladdr" => {
            let addr = arg_u64(args, 0);
            let info_ptr = arg_u64(args, 1);
            return Ok(sys_dladdr(caller, addr, info_ptr));
        }
        "SYS__syscall" => {
            let dyn_nr = u32::try_from(arg_u64(args, 0)).unwrap_or(u32::MAX);
            let sub_args = args.get(1..).unwrap_or(&[]);
            return match dispatch_by_nr(caller, dyn_nr, sub_args)? {
                Ok(v) => Ok(v),
                Err(errno) => Ok(errno.to_syscall_ret()),
            };
        }
        _ => {}
    }

    let Some(nr) = nr_opt else {
        return Ok(Errno::Enosys.to_syscall_ret());
    };
    let out = match dispatch_by_nr(caller, nr, args)? {
        Ok(v) => v,
        Err(errno) => errno.to_syscall_ret(),
    };
    let _ = check_and_deliver_signals(caller, false, false)?;
    Ok(out)
}

fn sys_fork(caller: &mut Caller<'_, StoreState>, req: ForkRequest) -> wasmtime::Result<i64> {
    if signals_v2::fork_refused_in_handler(caller) {
        return Ok(Errno::Enosys.to_syscall_ret());
    }
    let (mem, kb_addr) = {
        let s = caller.data_mut();
        let Ok(mem) = s.active_proc().map(|p| p.memory) else {
            return Ok(Errno::Esrch.to_syscall_ret());
        };
        let Ok(t) = s.active_thread_mut() else {
            return Ok(Errno::Esrch.to_syscall_ret());
        };
        t.fork_requested = Some(req);
        (mem, t.kb_addr)
    };
    if kb_addr == 0 {
        return Ok(Errno::Efault.to_syscall_ret());
    }
    let Ok(state_off) = usize::try_from(kb_addr.saturating_add(kernel_block::STATE_OFFSET)) else {
        return Ok(Errno::Efault.to_syscall_ret());
    };
    mem.write(
        &mut *caller,
        state_off,
        &kernel_block::STATE_UNWINDING.to_le_bytes(),
    )?;
    Ok(0)
}

fn sys_thread_clone(
    caller: &mut Caller<'_, StoreState>,
    flags: u64,
    sp: u64,
    ptid_ptr: u64,
    boot_u64: u64,
    ctid_ptr: u64,
) -> wasmtime::Result<Result<i64, Errno>> {
    let required = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
    if (flags & required) != required || (flags & !(THREAD_CLONE_FLAGS | CSIGNAL)) != 0 {
        return Ok(Err(Errno::Einval));
    }
    if sp == 0 || boot_u64 == 0 {
        return Ok(Err(Errno::Einval));
    }
    let mem = match caller.data().active_proc() {
        Ok(p) => p.memory,
        Err(e) => return Ok(Err(e)),
    };
    let child_tid = caller.data_mut().alloc_task_id();
    if (flags & CLONE_PARENT_SETTID) != 0 && ptid_ptr != 0 {
        if let Err(e) = guest_write(caller, mem, ptid_ptr, &child_tid.to_le_bytes()) {
            return Ok(Err(e));
        }
    }
    if (flags & CLONE_CHILD_SETTID) != 0 && ctid_ptr != 0 {
        if let Err(e) = guest_write(caller, mem, ctid_ptr, &child_tid.to_le_bytes()) {
            return Ok(Err(e));
        }
    }
    let clear_child_tid = if (flags & CLONE_CHILD_CLEARTID) != 0 {
        ctid_ptr
    } else {
        0
    };
    let boot_ptr = i64::from_ne_bytes(boot_u64.to_ne_bytes());
    if let Ok(t) = caller.data_mut().active_thread_mut() {
        t.clone_thread_requested = Some(ThreadCloneRequest {
            child_tid,
            sp,
            boot_ptr,
            clear_child_tid,
        });
    }
    caller.suspend_fiber()?;
    Ok(Ok(i64::from(child_tid)))
}

#[allow(clippy::too_many_lines)]
fn dispatch_by_nr(
    caller: &mut Caller<'_, StoreState>,
    nr: u32,
    args: &[Val],
) -> wasmtime::Result<Result<i64, Errno>> {
    match nr {
        // *xattr(5..=16): extended attributes are not supported on VFS
        5..=16 => Ok(Err(Errno::Eopnotsupp)),
        // getcwd(buf, size)
        17 => Ok(sys_getcwd(caller, arg_u64(args, 0), arg_u64(args, 1))),
        // eventfd2(initval, flags)
        19 => Ok(sys_eventfd2(caller, arg_i32(args, 0), arg_i32(args, 1))),
        // epoll_create1(flags) / epoll_ctl / epoll_pwait / epoll_pwait2
        20 => Ok(sys_epoll_create1(caller, arg_i32(args, 0))),
        21 => Ok(sys_epoll_ctl(
            caller,
            arg_i32(args, 0),
            arg_i32(args, 1),
            arg_i32(args, 2),
            arg_u64(args, 3),
        )),
        22 => sys_epoll_pwait(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
            Some(arg_i32(args, 3)),
            None,
        ),
        441 => sys_epoll_pwait(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
            None,
            Some(arg_u64(args, 3)),
        ),
        // dup(oldfd)
        23 => Ok(sys_dup(caller, arg_i32(args, 0), 0, false)),
        // dup3(oldfd, newfd, flags)
        24 => Ok(sys_dup3(
            caller,
            arg_i32(args, 0),
            arg_i32(args, 1),
            arg_i32(args, 2),
        )),
        // fcntl(fd, cmd, arg)
        25 => Ok(sys_fcntl(
            caller,
            arg_i32(args, 0),
            arg_i32(args, 1),
            arg_i32(args, 2),
        )),
        // ioctl(fd, req, arg) / flock(fd, op)
        29 => Ok(sys_ioctl(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
        )),
        32 => Ok(Ok(0)),
        // mkdirat(dirfd, path, mode)
        34 => Ok(sys_mkdirat(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
        )),
        // unlinkat(dirfd, path, flags)
        35 => Ok(sys_unlinkat(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
        )),
        // symlinkat(target, newdirfd, linkpath)
        36 => Ok(sys_symlinkat(
            caller,
            arg_u64(args, 0),
            arg_i32(args, 1),
            arg_u64(args, 2),
        )),
        // renameat / renameat2
        38 | 276 => Ok(sys_renameat(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
            arg_u64(args, 3),
        )),
        // statfs / fstatfs
        43 => Ok(sys_statfs(caller, arg_u64(args, 1))),
        44 => Ok(sys_statfs(caller, arg_u64(args, 1))),
        // truncate / ftruncate
        45 => Ok(sys_truncate(caller, arg_u64(args, 0), arg_u64(args, 1))),
        46 => Ok(sys_ftruncate(caller, arg_i32(args, 0), arg_u64(args, 1))),
        // faccessat / faccessat2
        48 | 439 => Ok(sys_faccessat(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
            arg_i32(args, 3),
        )),
        // chdir / fchdir
        49 => Ok(sys_chdir(caller, arg_u64(args, 0))),
        50 => Ok(sys_fchdir(caller, arg_i32(args, 0))),
        // fchmod / fchmodat / fchmodat2 / fchownat / fchown
        52 => Ok(sys_fchmod(caller, arg_i32(args, 0), arg_i32(args, 1))),
        53 | 452 => Ok(sys_fchmodat(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
        )),
        54 | 55 => Ok(Ok(0)),
        // openat(dirfd, path, flags, mode)
        56 => Ok(sys_openat(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
            arg_i32(args, 3),
        )),
        // close(fd)
        57 => Ok(sys_close(caller, arg_i32(args, 0))),
        // pipe2(fds_ptr, flags)
        59 => Ok(sys_pipe2(caller, arg_u64(args, 0), arg_i32(args, 1))),
        // getdents64(fd, dirp, count)
        61 => Ok(sys_getdents64(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
        )),
        // lseek(fd, offset, whence)
        62 => Ok(sys_lseek(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
        )),
        // read / write / readv / writev / pread64 / pwrite64
        63 => sys_read(caller, arg_i32(args, 0), arg_u64(args, 1), arg_u64(args, 2)),
        64 => sys_write(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
        ),
        65 => sys_readv(caller, arg_i32(args, 0), arg_u64(args, 1), arg_i32(args, 2)),
        66 => sys_writev(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
        ),
        67 => Ok(sys_pread64(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            arg_u64(args, 3),
        )),
        68 => Ok(sys_pwrite64(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            arg_u64(args, 3),
        )),
        // pselect6 / ppoll
        72 => sys_pselect6(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            arg_u64(args, 3),
            arg_u64(args, 4),
        ),
        73 => sys_ppoll(
            caller,
            arg_u64(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
        ),
        // readlinkat(dirfd, path, buf, bufsiz)
        78 => Ok(sys_readlinkat(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            arg_u64(args, 3),
        )),
        // newfstatat / fstat
        79 => Ok(sys_newfstatat(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            arg_i32(args, 3),
        )),
        80 => Ok(sys_fstat(caller, arg_i32(args, 0), arg_u64(args, 1))),
        // sync / fsync / fdatasync / utimensat
        81..=83 | 88 => Ok(Ok(0)),
        // exit / exit_group
        93 => {
            let code = arg_i32(args, 0);
            if let Ok(t) = caller.data_mut().active_thread_mut() {
                t.thread_exit_code = Some(code);
            }
            Err(wasmtime::Error::msg("thread_exit"))
        }
        94 => {
            let code = arg_i32(args, 0);
            if let Ok(p) = caller.data_mut().active_proc_mut() {
                p.group_exit_status = Some((code & 0xff) << 8);
            }
            Err(wasmtime::Error::msg("process_exit"))
        }
        // set_tid_address(tidptr)
        96 => {
            let tidptr = arg_u64(args, 0);
            let res = caller.data_mut().active_thread_mut().map(|t| {
                t.clear_child_tid = tidptr;
                i64::from(t.tid)
            });
            Ok(res)
        }
        // futex(uaddr, op, val, timeout|val2, uaddr2, val3)
        98 => sys_futex(
            caller,
            arg_u64(args, 0),
            arg_i32(args, 1),
            arg_i32(args, 2),
            arg_u64(args, 3),
            arg_u64(args, 4),
            arg_i32(args, 5),
        ),
        // set_robust_list / get_robust_list
        99 => Ok(sys_set_robust_list(
            caller,
            arg_u64(args, 0),
            arg_u64(args, 1),
        )),
        100 => Ok(sys_get_robust_list(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
        )),
        // nanosleep / setitimer / clock_gettime / clock_getres / clock_nanosleep
        101 => sys_nanosleep(caller, arg_u64(args, 0)),
        103 => Ok(sys_setitimer(caller, arg_u64(args, 2))),
        113 => Ok(sys_clock_gettime(caller, arg_i32(args, 0), arg_u64(args, 1))),
        114 => Ok(sys_clock_getres(caller, arg_u64(args, 1))),
        115 => sys_clock_nanosleep(
            caller,
            arg_i32(args, 0),
            arg_i32(args, 1),
            arg_u64(args, 2),
        ),
        // sched_setparam..sched_getaffinity / sched_yield / sched_get_priority_max..sched_rr_get_interval
        118..=120 | 122 | 125 | 126 => Ok(Ok(0)),
        121 => Ok(sys_sched_getparam(caller, arg_i32(args, 0), arg_u64(args, 1))),
        123 => Ok(sys_sched_getaffinity(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
        )),
        124 => {
            caller.suspend_fiber()?;
            Ok(Ok(0))
        }
        127 => Ok(sys_sched_rr_get_interval(caller, arg_u64(args, 1))),
        // kill / tkill / tgkill
        129 => Ok(sys_kill(caller, arg_i32(args, 0), arg_i32(args, 1))),
        130 => Ok(sys_tkill(caller, None, arg_i32(args, 0), arg_i32(args, 1))),
        131 => Ok(sys_tkill(
            caller,
            Some(arg_i32(args, 0)),
            arg_i32(args, 1),
            arg_i32(args, 2),
        )),
        // sigaltstack(ss, old_ss)
        132 => Ok(signals_v2::sys_sigaltstack(
            caller,
            arg_u64(args, 0),
            arg_u64(args, 1),
        )),
        // rt_sigsuspend(mask_ptr, sigsetsize)
        133 => sys_rt_sigsuspend(caller, arg_u64(args, 0), arg_u64(args, 1)),
        // rt_sigaction(sig, act, oact, sigsetsize)
        134 => Ok(sys_rt_sigaction(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            arg_u64(args, 3),
        )),
        // rt_sigprocmask(how, set, oset, sigsetsize)
        135 => Ok(sys_rt_sigprocmask(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            arg_u64(args, 3),
        )),
        // rt_sigpending(set_ptr, sigsetsize)
        136 => Ok(sys_rt_sigpending(caller, arg_u64(args, 0), arg_u64(args, 1))),
        // rt_sigreturn(frame)
        139 => signals_v2::sys_rt_sigreturn(caller, arg_u64(args, 0)).map(Ok),
        // setregid..setresgid / getresuid / getresgid / setfsuid / setfsgid / getgroups / setgroups
        143..=147 | 149 | 151 | 152 | 158 | 159 => Ok(Ok(0)),
        148 | 150 => Ok(sys_getresugid(
            caller,
            arg_u64(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
        )),
        // times(tms_ptr)
        153 => Ok(sys_times(caller, arg_u64(args, 0))),
        // setpgid / getpgid / getsid / setsid
        154 => Ok(sys_setpgid(caller, arg_i32(args, 0), arg_i32(args, 1))),
        155 => Ok(sys_getpgid(caller, arg_i32(args, 0))),
        156 => Ok(sys_getsid(caller, arg_i32(args, 0))),
        157 => Ok(sys_setsid(caller)),
        // uname
        160 => Ok(sys_uname(caller, arg_u64(args, 0))),
        // getrlimit / setrlimit / getrusage / prctl / prlimit64
        163 => Ok(sys_prlimit64(caller, arg_i32(args, 0), arg_u64(args, 1))),
        164 | 167 => Ok(Ok(0)),
        165 => Ok(sys_getrusage(caller, arg_u64(args, 1))),
        261 => Ok(sys_prlimit64(caller, arg_i32(args, 1), arg_u64(args, 3))),
        // umask
        166 => {
            let mask = u32::try_from(arg_i32(args, 0) & 0o777).unwrap_or(0o022);
            let old = caller.data_mut().active_proc_mut().map(|p| {
                let prev = p.umask;
                p.umask = mask;
                i64::from(prev)
            });
            Ok(old)
        }
        // getcpu(cpu_ptr, node_ptr, tcache)
        168 => Ok(sys_getcpu(caller, arg_u64(args, 0), arg_u64(args, 1))),
        // gettimeofday
        169 => Ok(sys_gettimeofday(caller, arg_u64(args, 0))),
        // getpid / gettid
        172 => Ok(caller.data().active_proc().map(|p| i64::from(p.pid))),
        178 => Ok(caller.data().active_thread().map(|t| i64::from(t.tid))),
        // getppid
        173 => Ok(caller.data().active_proc().map(|p| i64::from(p.ppid))),
        // getuid / geteuid / getgid / getegid
        174..=177 => Ok(Ok(0)),
        // sysinfo
        179 => Ok(sys_sysinfo(caller, arg_u64(args, 0))),
        // socket..recvmsg / accept4 / recvmmsg / sendmmsg
        198 => Ok(sys_socket(
            caller,
            arg_i32(args, 0),
            arg_i32(args, 1),
            arg_i32(args, 2),
        )),
        199 => Ok(sys_socketpair(
            caller,
            arg_i32(args, 0),
            arg_i32(args, 1),
            arg_i32(args, 2),
            arg_u64(args, 3),
        )),
        200 => Ok(sys_bind(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
        )),
        201 => Ok(sys_listen(caller, arg_i32(args, 0), arg_i32(args, 1))),
        202 => sys_accept4(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            0,
        ),
        242 => sys_accept4(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            arg_i32(args, 3),
        ),
        203 => sys_connect(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
        ),
        204 => Ok(sys_getsockname(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            false,
        )),
        205 => Ok(sys_getsockname(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            true,
        )),
        206 => sys_sendto(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            arg_i32(args, 3),
            arg_u64(args, 4),
            arg_i32(args, 5),
        ),
        207 => sys_recvfrom(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_u64(args, 2),
            arg_i32(args, 3),
            arg_u64(args, 4),
            arg_u64(args, 5),
        ),
        208 => Ok(sys_setsockopt(
            caller,
            arg_i32(args, 0),
            arg_i32(args, 1),
            arg_i32(args, 2),
            arg_u64(args, 3),
            arg_i32(args, 4),
        )),
        209 => Ok(sys_getsockopt(
            caller,
            arg_i32(args, 0),
            arg_i32(args, 1),
            arg_i32(args, 2),
            arg_u64(args, 3),
            arg_u64(args, 4),
        )),
        210 => Ok(sys_shutdown(caller, arg_i32(args, 0), arg_i32(args, 1))),
        211 => sys_sendmsg(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
        ),
        212 => sys_recvmsg(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
        ),
        243 => sys_recvmmsg(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
            arg_i32(args, 3),
        ),
        269 => sys_sendmmsg(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
            arg_i32(args, 3),
        ),
        // brk / munmap / execve / mmap / mprotect / msync / madvise
        214 => Ok(sys_brk(caller, arg_u64(args, 0))),
        215 => Ok(sys_munmap(caller, arg_u64(args, 0), arg_u64(args, 1))),
        221 => sys_execve(caller, arg_u64(args, 0), arg_u64(args, 1), arg_u64(args, 2)),
        222 => Ok(sys_mmap(
            caller,
            arg_u64(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
            arg_i32(args, 3),
            arg_i32(args, 4),
            arg_u64(args, 5),
        )),
        227 => Ok(sys_msync(caller, arg_u64(args, 0), arg_u64(args, 1))),
        226 | 233 => Ok(Ok(0)),
        // riscv_hwprobe(pairs, pair_count, cpusetsize, cpus, flags) -> ENOSYS until M4
        nr::RISCV_HWPROBE => Ok(Err(Errno::Enosys)),
        // riscv_flush_icache(start, end, flags) -> no-op (`docs/abi.md` §12.5)
        nr::RISCV_FLUSH_ICACHE => {
            let flags = arg_u64(args, 2);
            if flags == 0 || flags == SYS_RISCV_FLUSH_ICACHE_LOCAL {
                Ok(Ok(0))
            } else {
                Ok(Err(Errno::Einval))
            }
        }
        // wait4(pid, status_ptr, options, rusage)
        260 => sys_wait4(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
            arg_u64(args, 3),
        ),
        // getrandom
        278 => Ok(sys_getrandom(
            caller,
            arg_u64(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
        )),
        // statx(dirfd, path, flags, mask, statxbuf)
        291 => Ok(sys_statx(
            caller,
            arg_i32(args, 0),
            arg_u64(args, 1),
            arg_i32(args, 2),
            arg_u64(args, 4),
        )),
        // close_range(first, last, flags)
        436 => Ok(sys_close_range(
            caller,
            arg_i32(args, 0),
            arg_i32(args, 1),
            arg_i32(args, 2),
        )),
        _ => Ok(Err(Errno::Enosys)),
    }
}

fn guest_read(caller: &Caller<'_, StoreState>, mem: Memory, addr: u64, len: u64) -> Result<Vec<u8>, Errno> {
    let data = mem.data(caller);
    let limit = u64::try_from(data.len()).unwrap_or(0);
    let end = GuestAddr::new(addr).validate_range(len, limit)?;
    let start_usize = usize::try_from(addr).map_err(|_| Errno::Efault)?;
    let end_usize = usize::try_from(end).map_err(|_| Errno::Efault)?;
    data.get(start_usize..end_usize)
        .map(<[u8]>::to_vec)
        .ok_or(Errno::Efault)
}

fn guest_write(caller: &mut Caller<'_, StoreState>, mem: Memory, addr: u64, bytes: &[u8]) -> Result<(), Errno> {
    let len_u64 = u64::try_from(bytes.len()).map_err(|_| Errno::Efault)?;
    let limit = u64::try_from(mem.data(&*caller).len()).unwrap_or(0);
    let _ = GuestAddr::new(addr).validate_range(len_u64, limit)?;
    let start_usize = usize::try_from(addr).map_err(|_| Errno::Efault)?;
    mem.write(caller, start_usize, bytes)
        .map_err(|_| Errno::Efault)
}

fn guest_read_cstr(caller: &Caller<'_, StoreState>, mem: Memory, addr: u64) -> Result<String, Errno> {
    if addr == 0 {
        return Err(Errno::Efault);
    }
    let data = mem.data(caller);
    let start = usize::try_from(addr).map_err(|_| Errno::Efault)?;
    let tail = data.get(start..).ok_or(Errno::Efault)?;
    let max_scan = tail.get(..4096).unwrap_or(tail);
    let nul_pos = max_scan.iter().position(|&b| b == 0).ok_or(Errno::Efault)?;
    let slice = max_scan.get(..nul_pos).ok_or(Errno::Efault)?;
    String::from_utf8(slice.to_vec()).map_err(|_| Errno::Einval)
}

fn guest_read_str_vec(caller: &Caller<'_, StoreState>, mem: Memory, vec_ptr: u64) -> Result<Vec<String>, Errno> {
    let mut out = Vec::new();
    for idx in 0..MAX_EXEC_ARGS {
        let off = u64::try_from(idx)
            .unwrap_or(0)
            .checked_mul(8)
            .and_then(|d| vec_ptr.checked_add(d))
            .ok_or(Errno::Efault)?;
        let raw_ptr = guest_read(caller, mem, off, 8)?;
        let elem_ptr = u64::from_le_bytes(
            raw_ptr
                .get(..8)
                .and_then(|s| <[u8; 8]>::try_from(s).ok())
                .ok_or(Errno::Efault)?,
        );
        if elem_ptr == 0 {
            return Ok(out);
        }
        out.push(guest_read_cstr(caller, mem, elem_ptr)?);
    }
    Err(Errno::E2big)
}

fn resolve_dirfd_base(state: &StoreState, dirfd: i32) -> Result<String, Errno> {
    if dirfd == AT_FDCWD {
        return Ok(state.active_proc()?.cwd.clone());
    }
    let entry = *state.active_proc()?.fds.get(&dirfd).ok_or(Errno::Ebadf)?;
    let ofd = state.open_files.get(&entry.ofd_id).ok_or(Errno::Ebadf)?;
    match &ofd.kind {
        OpenFileKind::VfsFile { path, .. } => Ok(path.clone()),
        _ => Err(Errno::Enotdir),
    }
}

fn resolve_at(
    caller: &Caller<'_, StoreState>,
    dirfd: i32,
    path_ptr: u64,
    follow_last: bool,
) -> Result<(String, ProcView), Errno> {
    let state = caller.data();
    let mem = state.active_proc()?.memory;
    let raw = guest_read_cstr(caller, mem, path_ptr)?;
    let base = resolve_dirfd_base(state, dirfd)?;
    let view = state.build_proc_view();
    let norm = state.vfs.resolve_path(&base, &raw, follow_last, &view)?;
    Ok((norm, view))
}

/// Resolves an executable or `#!` interpreter script in `Vfs` up to `MAX_SHEBANG_DEPTH`.
fn resolve_executable_or_shebang(
    vfs: &Vfs,
    cwd: &str,
    raw_path: &str,
    orig_argv: &[String],
    _env: &[String],
    view: &ProcView,
) -> Result<(String, Vec<String>, Vec<u8>), Errno> {
    let mut cur_path = raw_path.to_string();
    let mut cur_argv: Vec<String> = if orig_argv.is_empty() {
        vec![raw_path.to_string()]
    } else {
        orig_argv.to_vec()
    };

    for _ in 0..MAX_SHEBANG_DEPTH {
        let norm = vfs.resolve_path(cwd, &cur_path, true, view)?;
        let bytes = vfs.read_all(&norm, view)?;
        if bytes.starts_with(b"\0asm") {
            return Ok((norm, cur_argv, bytes));
        }
        if let Some(rest) = bytes.strip_prefix(b"#!") {
            let line_end = rest
                .iter()
                .position(|&b| b == b'\n' || b == b'\r')
                .unwrap_or(rest.len());
            let line = String::from_utf8_lossy(rest.get(..line_end).unwrap_or(&[]))
                .trim()
                .to_string();
            let mut parts = line.splitn(2, char::is_whitespace);
            let interp = parts.next().unwrap_or("").trim();
            if interp.is_empty() {
                return Err(Errno::Enoexec);
            }
            let opt_arg = parts.next().map(str::trim).filter(|s| !s.is_empty());
            let mut next_argv = Vec::new();
            next_argv.push(interp.to_string());
            if let Some(arg) = opt_arg {
                next_argv.push(arg.to_string());
            }
            next_argv.push(norm);
            if let Some(tail) = cur_argv.get(1..) {
                next_argv.extend_from_slice(tail);
            }
            cur_path = interp.to_string();
            cur_argv = next_argv;
            continue;
        }
        return Err(Errno::Enoexec);
    }
    Err(Errno::Eloop)
}

/// Reads the `path`, `argv` and `envp` arguments of `execve` and `SYS_spawn`. A null `argv` or
/// `envp` is an empty list, as on Linux.
fn read_exec_args(
    caller: &Caller<'_, StoreState>,
    mem: Memory,
    path_ptr: u64,
    argv_ptr: u64,
    envp_ptr: u64,
) -> Result<(String, Vec<String>, Vec<String>), Errno> {
    let raw_path = guest_read_cstr(caller, mem, path_ptr)?;
    let argv = if argv_ptr == 0 {
        Vec::new()
    } else {
        guest_read_str_vec(caller, mem, argv_ptr)?
    };
    let env = if envp_ptr == 0 {
        Vec::new()
    } else {
        guest_read_str_vec(caller, mem, envp_ptr)?
    };
    Ok((raw_path, argv, env))
}

/// Finds the image that `execve` or `SYS_spawn` loads for `raw_path`, relative to `cwd`:
/// `/proc/self/exe`, a registered binary, or a file in the VFS, following `#!` lines.
fn resolve_exec_image(
    state: &mut StoreState,
    cwd: &str,
    raw_path: &str,
    argv: Vec<String>,
    env: Vec<String>,
) -> Result<ExecRequest, Errno> {
    if raw_path == "/proc/self/exe" {
        let p = state.active_proc()?;
        return Ok(ExecRequest {
            exe_path: p.exe_path.clone(),
            wasm_bytes: Arc::clone(&p.wasm_bytes),
            module: p.module.clone(),
            argv,
            env,
        });
    }

    // Fast path for pre-registered in-memory binaries (`register_binary` / `register_multicall_binary`).
    let view = state.build_proc_view();
    let resolved_norm = state.vfs.resolve_path(cwd, raw_path, true, &view)?;
    if let (Some(module), Some(wasm_bytes)) = (
        state.bins.get(&resolved_norm).cloned(),
        state.bin_bytes.get(&resolved_norm).cloned(),
    ) {
        return Ok(ExecRequest {
            exe_path: resolved_norm,
            wasm_bytes,
            module,
            argv,
            env,
        });
    }

    // VFS lookup (supports `.wasm` binaries + `#!` shebang scripts!). A directory is not
    // executable: Linux fails with `EACCES`, which `posix_spawnp` and `execvp` step over.
    let (exe_path, argv, wasm_bytes) =
        resolve_executable_or_shebang(&state.vfs, cwd, raw_path, &argv, &env, &view).map_err(|e| {
            if e == Errno::Eisdir {
                Errno::Eacces
            } else {
                e
            }
        })?;
    let module = state.compile_cached(&wasm_bytes)?;
    Ok(ExecRequest {
        exe_path,
        wasm_bytes: Arc::from(wasm_bytes),
        module,
        argv,
        env,
    })
}

fn sys_execve(
    caller: &mut Caller<'_, StoreState>,
    path_ptr: u64,
    argv_ptr: u64,
    envp_ptr: u64,
) -> wasmtime::Result<Result<i64, Errno>> {
    let (mem, cwd) = match caller.data().active_proc() {
        Ok(p) => (p.memory, p.cwd.clone()),
        Err(e) => return Ok(Err(e)),
    };
    let (raw_path, argv, env) = match read_exec_args(caller, mem, path_ptr, argv_ptr, envp_ptr) {
        Ok(t) => t,
        Err(e) => return Ok(Err(e)),
    };
    let req = match resolve_exec_image(caller.data_mut(), &cwd, &raw_path, argv, env) {
        Ok(r) => r,
        Err(e) => return Ok(Err(e)),
    };
    if let Ok(p) = caller.data_mut().active_proc_mut() {
        p.exec_requested = Some(req);
    }
    Err(wasmtime::Error::msg("process_exec"))
}

/// `struct submilli_spawn_args` larger than this fails with `E2BIG`, as `clone3` does.
const MAX_SPAWN_ARGS_BYTES: u64 = 4096;
/// More file actions than this fail with `E2BIG`.
const MAX_SPAWN_ACTIONS: u64 = 4096;

/// `SYS_spawn(path, argv, envp, args)` (`docs/abi.md` section 9).
///
/// Everything that can fail with an errno happens here, synchronously: reading the arguments,
/// the attributes, the file actions, and finding and compiling the executable. Loading the
/// image needs the scheduler, so the calling thread suspends with a [`SpawnRequest`] and
/// [`spawn_new_process`] resumes it with the child's pid or an errno.
fn sys_spawn(
    caller: &mut Caller<'_, StoreState>,
    path_ptr: u64,
    argv_ptr: u64,
    envp_ptr: u64,
    args_ptr: u64,
) -> wasmtime::Result<i64> {
    let req = match prepare_spawn(caller, path_ptr, argv_ptr, envp_ptr, args_ptr) {
        Ok(r) => r,
        Err(e) => return Ok(e.to_syscall_ret()),
    };
    match caller.data_mut().active_thread_mut() {
        Ok(t) => t.spawn_requested = Some(req),
        Err(e) => {
            release_fd_table(caller.data_mut(), req.fds);
            return Ok(e.to_syscall_ret());
        }
    }
    caller.suspend_fiber()?;
    Ok(caller
        .data_mut()
        .active_thread_mut()
        .ok()
        .and_then(|t| t.spawn_result.take())
        .unwrap_or_else(|| Errno::Eagain.to_syscall_ret()))
}

fn release_fd_table(state: &mut StoreState, fds: BTreeMap<i32, FdEntry>) {
    for entry in fds.into_values() {
        state.release_ofd(entry.ofd_id);
    }
}

fn read_spawn_args(caller: &Caller<'_, StoreState>, mem: Memory, args_ptr: u64) -> Result<SpawnArgs, Errno> {
    if args_ptr == 0 {
        return Ok(SpawnArgs::default());
    }
    let size_raw = guest_read(caller, mem, args_ptr, 8)?;
    let size = u64::from_le_bytes(
        size_raw
            .get(..8)
            .and_then(|s| <[u8; 8]>::try_from(s).ok())
            .ok_or(Errno::Efault)?,
    );
    if size < 8 {
        return Err(Errno::Einval);
    }
    if size > MAX_SPAWN_ARGS_BYTES {
        return Err(Errno::E2big);
    }
    SpawnArgs::decode_extensible(&guest_read(caller, mem, args_ptr, size)?)
}

fn read_spawn_actions(
    caller: &Caller<'_, StoreState>,
    mem: Memory,
    args: &SpawnArgs,
) -> Result<Vec<SpawnAction>, Errno> {
    if args.actions_len == 0 {
        return Ok(Vec::new());
    }
    if args.actions_len > MAX_SPAWN_ACTIONS {
        return Err(Errno::E2big);
    }
    let entry = u64::try_from(SpawnAction::BYTES).map_err(|_| Errno::Einval)?;
    let raw = guest_read(caller, mem, args.actions, args.actions_len.saturating_mul(entry))?;
    raw.as_chunks::<{ SpawnAction::BYTES }>()
        .0
        .iter()
        .map(|chunk| {
            let act = SpawnAction::decode(chunk)?;
            match act.op {
                SPAWN_ACTION_CLOSE | SPAWN_ACTION_DUP2 | SPAWN_ACTION_OPEN | SPAWN_ACTION_CHDIR
                | SPAWN_ACTION_FCHDIR => Ok(act),
                _ => Err(Errno::Einval),
            }
        })
        .collect()
}

fn prepare_spawn(
    caller: &mut Caller<'_, StoreState>,
    path_ptr: u64,
    argv_ptr: u64,
    envp_ptr: u64,
    args_ptr: u64,
) -> Result<SpawnRequest, Errno> {
    let mem = caller.data().active_proc()?.memory;
    let (raw_path, argv, env) = read_exec_args(caller, mem, path_ptr, argv_ptr, envp_ptr)?;
    let args = read_spawn_args(caller, mem, args_ptr)?;
    let actions = read_spawn_actions(caller, mem, &args)?;

    // Attributes. They are checked before any action runs, so a bad one has no side effects.
    let state = caller.data();
    let parent = state.active_proc()?;
    let parent_blocked = state.active_thread()?.sig_blocked;
    let has = |flag: u64| (args.flags & flag) != 0;
    let sid = if has(POSIX_SPAWN_SETSID) {
        SpawnSid::New
    } else {
        SpawnSid::Session(parent.sid)
    };
    let pgid = if has(POSIX_SPAWN_SETPGROUP) {
        if args.pgroup < 0 {
            return Err(Errno::Einval);
        }
        if has(POSIX_SPAWN_SETSID) {
            // musl's child calls setsid() and then setpgid(), which a session leader may not.
            return Err(Errno::Eperm);
        }
        if args.pgroup == 0 {
            SpawnPgid::Own
        } else if state
            .processes
            .values()
            .any(|p| p.pgid == args.pgroup && p.sid == parent.sid)
        {
            SpawnPgid::Group(args.pgroup)
        } else {
            return Err(Errno::Eperm);
        }
    } else if has(POSIX_SPAWN_SETSID) {
        SpawnPgid::Own
    } else {
        SpawnPgid::Group(parent.pgid)
    };
    let mut sig_actions = parent.sig_actions.clone();
    sig_actions.reset_on_exec();
    if has(POSIX_SPAWN_SETSIGDEF) {
        for sig in 1..=64_u8 {
            if (args.sigdefault & sig_bit(sig)) != 0 {
                // SIGKILL and SIGSTOP are refused by `set` and are always SIG_DFL anyway.
                let _ = sig_actions.set(sig, KSigAction::default());
            }
        }
    }
    let unblockable = sig_bit(SIGKILL) | sig_bit(SIGSTOP);
    let sig_blocked = if has(POSIX_SPAWN_SETSIGMASK) {
        args.sigmask & !unblockable
    } else {
        parent_blocked
    };
    let umask = parent.umask;
    // POSIX_SPAWN_RESETIDS: every process runs with the same ids, so there is nothing to reset.

    let (mut fds, cwd) = run_spawn_actions(caller, &actions)?;
    let state = caller.data_mut();
    let cloexec: Vec<i32> = fds
        .iter()
        .filter(|(_, e)| e.cloexec)
        .map(|(&fd, _)| fd)
        .collect();
    for fd in cloexec {
        if let Some(entry) = fds.remove(&fd) {
            state.release_ofd(entry.ofd_id);
        }
    }
    let image = match resolve_exec_image(state, &cwd, &raw_path, argv, env) {
        Ok(image) => image,
        Err(e) => {
            release_fd_table(state, fds);
            return Err(e);
        }
    };
    Ok(SpawnRequest {
        image,
        fds,
        cwd,
        umask,
        sig_actions,
        sig_blocked,
        pgid,
        sid,
    })
}

/// Runs the file actions of a `SYS_spawn` and returns the child's descriptor table and working
/// directory.
///
/// The actions go through the ordinary syscall handlers, which act on the calling process. For
/// their duration the caller holds the child's table, a copy of its own with a reference on
/// every open file description, and gets its own table and directory back afterwards. Nothing
/// else runs in between: the handlers neither block nor suspend.
fn run_spawn_actions(
    caller: &mut Caller<'_, StoreState>,
    actions: &[SpawnAction],
) -> Result<(BTreeMap<i32, FdEntry>, String), Errno> {
    let state = caller.data_mut();
    let (saved_fds, saved_cwd) = {
        let p = state.active_proc()?;
        (p.fds.clone(), p.cwd.clone())
    };
    for entry in saved_fds.values() {
        state.retain_ofd(entry.ofd_id);
    }
    let mut result = Ok(());
    for act in actions {
        result = run_spawn_action(caller, act);
        if result.is_err() {
            break;
        }
    }
    let state = caller.data_mut();
    let p = state.active_proc_mut()?;
    let fds = std::mem::replace(&mut p.fds, saved_fds);
    let cwd = std::mem::replace(&mut p.cwd, saved_cwd);
    match result {
        Ok(()) => Ok((fds, cwd)),
        Err(e) => {
            release_fd_table(state, fds);
            Err(e)
        }
    }
}

/// One file action, with musl's semantics: `close` ignores errors, `dup2` onto the same
/// descriptor clears close-on-exec, and `open` moves its result with `dup2`.
fn run_spawn_action(caller: &mut Caller<'_, StoreState>, act: &SpawnAction) -> Result<(), Errno> {
    match act.op {
        SPAWN_ACTION_CLOSE => {
            let _ = sys_close(caller, act.fd);
            Ok(())
        }
        SPAWN_ACTION_DUP2 if act.fd == act.newfd => {
            let entry = caller
                .data_mut()
                .active_proc_mut()?
                .fds
                .get_mut(&act.fd)
                .ok_or(Errno::Ebadf)?;
            entry.cloexec = false;
            Ok(())
        }
        SPAWN_ACTION_DUP2 => sys_dup3(caller, act.fd, act.newfd, 0).map(drop),
        SPAWN_ACTION_OPEN => {
            if !(0..1024).contains(&act.fd) {
                return Err(Errno::Ebadf);
            }
            let mode = i32::try_from(act.mode).map_err(|_| Errno::Einval)?;
            let opened = i32::try_from(sys_openat(caller, AT_FDCWD, act.path, act.oflag, mode)?)
                .map_err(|_| Errno::Ebadf)?;
            if opened != act.fd {
                sys_dup3(caller, opened, act.fd, 0)?;
                let _ = sys_close(caller, opened);
            }
            Ok(())
        }
        SPAWN_ACTION_CHDIR => sys_chdir(caller, act.path).map(drop),
        SPAWN_ACTION_FCHDIR => sys_fchdir(caller, act.fd).map(drop),
        _ => Err(Errno::Einval),
    }
}

fn sys_getcwd(caller: &mut Caller<'_, StoreState>, buf: u64, size: u64) -> Result<i64, Errno> {
    let (mem, mut cwd_bytes) = {
        let p = caller.data().active_proc()?;
        (p.memory, p.cwd.as_bytes().to_vec())
    };
    cwd_bytes.push(0);
    let needed = u64::try_from(cwd_bytes.len()).map_err(|_| Errno::Erange)?;
    if size < needed {
        return Err(Errno::Erange);
    }
    guest_write(caller, mem, buf, &cwd_bytes)?;
    Ok(i64::try_from(needed).unwrap_or(0))
}

fn sys_chdir(caller: &mut Caller<'_, StoreState>, path_ptr: u64) -> Result<i64, Errno> {
    let (norm, view) = resolve_at(caller, AT_FDCWD, path_ptr, true)?;
    let st = caller.data().vfs.stat(&norm, &view)?;
    if (st.mode & S_IFMT) != S_IFDIR {
        return Err(Errno::Enotdir);
    }
    caller.data_mut().active_proc_mut()?.cwd = norm;
    Ok(0)
}

fn sys_fchdir(caller: &mut Caller<'_, StoreState>, fd: i32) -> Result<i64, Errno> {
    let path = resolve_dirfd_base(caller.data(), fd)?;
    let view = caller.data().build_proc_view();
    let st = caller.data().vfs.stat(&path, &view)?;
    if (st.mode & S_IFMT) != S_IFDIR {
        return Err(Errno::Enotdir);
    }
    caller.data_mut().active_proc_mut()?.cwd = path;
    Ok(0)
}

fn sys_faccessat(
    caller: &Caller<'_, StoreState>,
    dirfd: i32,
    path_ptr: u64,
    mode: i32,
    flags: i32,
) -> Result<i64, Errno> {
    let follow = (flags & AT_SYMLINK_NOFOLLOW) == 0;
    let (norm, view) = resolve_at(caller, dirfd, path_ptr, follow)?;
    let st = caller.data().vfs.stat(&norm, &view)?;
    // `X_OK` (1): regular files must carry at least one execute bit (`0o111`).
    if (mode & 1) != 0 && (st.mode & S_IFMT) != S_IFDIR && (st.mode & 0o111) == 0 {
        return Err(Errno::Eacces);
    }
    Ok(0)
}

fn sys_mkdirat(caller: &mut Caller<'_, StoreState>, dirfd: i32, path_ptr: u64, mode: i32) -> Result<i64, Errno> {
    let (norm, _) = resolve_at(caller, dirfd, path_ptr, false)?;
    let umask = caller.data().active_proc()?.umask;
    let mode_u32 = u32::try_from(mode & 0o7777).unwrap_or(0o755) & !umask;
    caller.data_mut().vfs.mkdir(&norm, mode_u32)?;
    Ok(0)
}

fn sys_unlinkat(caller: &mut Caller<'_, StoreState>, dirfd: i32, path_ptr: u64, flags: i32) -> Result<i64, Errno> {
    let (norm, _) = resolve_at(caller, dirfd, path_ptr, false)?;
    let rmdir = (flags & AT_REMOVEDIR) != 0;
    if !rmdir {
        let has_open_refs = caller.data().open_files.values().any(|o| {
            o.ref_count > 0 && matches!(&o.kind, OpenFileKind::VfsFile { path, .. } if path == &norm)
        });
        if has_open_refs {
            match caller.data_mut().vfs.move_to_unlinked(&norm) {
                Ok(hidden_path) => {
                    for ofd in caller.data_mut().open_files.values_mut() {
                        if let OpenFileKind::VfsFile { path, .. } = &mut ofd.kind {
                            if path == &norm {
                                *path = hidden_path.clone();
                            }
                        }
                    }
                    return Ok(0);
                }
                Err(Errno::Exdev | Errno::Einval) => return Ok(0),
                Err(e) => return Err(e),
            }
        }
    }
    caller.data_mut().vfs.unlink(&norm, rmdir)?;
    Ok(0)
}

fn sys_symlinkat(caller: &mut Caller<'_, StoreState>, target_ptr: u64, newdirfd: i32, link_ptr: u64) -> Result<i64, Errno> {
    let mem = caller.data().active_proc()?.memory;
    let target = guest_read_cstr(caller, mem, target_ptr)?;
    let (link_norm, _) = resolve_at(caller, newdirfd, link_ptr, false)?;
    caller.data_mut().vfs.symlink(&target, &link_norm)?;
    Ok(0)
}

fn sys_renameat(
    caller: &mut Caller<'_, StoreState>,
    olddirfd: i32,
    old_ptr: u64,
    newdirfd: i32,
    new_ptr: u64,
) -> Result<i64, Errno> {
    let (old_norm, _) = resolve_at(caller, olddirfd, old_ptr, false)?;
    let (new_norm, _) = resolve_at(caller, newdirfd, new_ptr, false)?;
    caller.data_mut().vfs.rename(&old_norm, &new_norm)?;
    Ok(0)
}

fn sys_truncate(caller: &mut Caller<'_, StoreState>, path_ptr: u64, len: u64) -> Result<i64, Errno> {
    let (norm, _) = resolve_at(caller, AT_FDCWD, path_ptr, true)?;
    caller.data_mut().vfs.truncate_file(&norm, len)?;
    Ok(0)
}

fn sys_ftruncate(caller: &mut Caller<'_, StoreState>, fd: i32, len: u64) -> Result<i64, Errno> {
    let path = {
        let s = caller.data();
        let e = *s.active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?;
        let ofd = s.open_files.get(&e.ofd_id).ok_or(Errno::Ebadf)?;
        match &ofd.kind {
            OpenFileKind::VfsFile { path, .. } => path.clone(),
            _ => return Err(Errno::Einval),
        }
    };
    caller.data_mut().vfs.truncate_file(&path, len)?;
    Ok(0)
}

fn sys_fchmod(caller: &mut Caller<'_, StoreState>, fd: i32, mode: i32) -> Result<i64, Errno> {
    let path = {
        let s = caller.data();
        let e = *s.active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?;
        let ofd = s.open_files.get(&e.ofd_id).ok_or(Errno::Ebadf)?;
        match &ofd.kind {
            OpenFileKind::VfsFile { path, .. } => path.clone(),
            _ => return Ok(0),
        }
    };
    let mode_u32 = u32::try_from(mode & 0o7777).unwrap_or(0o644);
    caller.data_mut().vfs.chmod(&path, mode_u32)?;
    Ok(0)
}

fn sys_fchmodat(caller: &mut Caller<'_, StoreState>, dirfd: i32, path_ptr: u64, mode: i32) -> Result<i64, Errno> {
    let (norm, _) = resolve_at(caller, dirfd, path_ptr, true)?;
    let mode_u32 = u32::try_from(mode & 0o7777).unwrap_or(0o644);
    caller.data_mut().vfs.chmod(&norm, mode_u32)?;
    Ok(0)
}

fn sys_readlinkat(
    caller: &mut Caller<'_, StoreState>,
    dirfd: i32,
    path_ptr: u64,
    buf_ptr: u64,
    bufsiz: u64,
) -> Result<i64, Errno> {
    let (norm, view) = resolve_at(caller, dirfd, path_ptr, false)?;
    let target = caller.data().vfs.readlink(&norm, &view)?;
    let mem = caller.data().active_proc()?.memory;
    let max = usize::try_from(bufsiz).unwrap_or(usize::MAX);
    let bytes = target.as_bytes();
    let take = bytes.len().min(max);
    guest_write(caller, mem, buf_ptr, bytes.get(..take).unwrap_or(&[]))?;
    Ok(i64::try_from(take).unwrap_or(0))
}

fn sys_openat(
    caller: &mut Caller<'_, StoreState>,
    dirfd: i32,
    path_ptr: u64,
    flags: i32,
    mode: i32,
) -> Result<i64, Errno> {
    let creat = (flags & O_CREAT) != 0;
    let excl = (flags & O_EXCL) != 0;
    let nofollow = (flags & O_NOFOLLOW) != 0;
    let follow = !nofollow && !(creat && excl);
    let (norm, view) = resolve_at(caller, dirfd, path_ptr, follow)?;
    let cloexec = (flags & O_CLOEXEC) != 0;
    let accmode = flags & O_ACCMODE;
    let wants_write = accmode == O_WRONLY || accmode == O_RDWR;
    let trunc = (flags & O_TRUNC) != 0;
    let must_dir = (flags & O_DIRECTORY) != 0;

    // Handle `/proc/self/fd/<n>` or `/dev/fd/<n>` opens via `dup`!
    if let Some(fd_suffix) = norm
        .strip_prefix(&format!("/proc/{}/fd/", view.current_pid))
        .or_else(|| norm.strip_prefix("/proc/self/fd/"))
    {
        if let Ok(target_fd) = fd_suffix.parse::<i32>() {
            return sys_dup(caller, target_fd, 0, cloexec);
        }
    }

    if nofollow && !(creat && excl) {
        if let Ok(st) = caller.data().vfs.stat(&norm, &view) {
            if (st.mode & S_IFMT) == S_IFLNK {
                return Err(Errno::Eloop);
            }
        }
    }

    if creat {
        let umask = caller.data().active_proc()?.umask;
        let eff_mode = u32::try_from(mode & 0o7777).unwrap_or(0o666) & !umask;
        caller.data_mut().vfs.ensure_file(&norm, eff_mode, trunc && wants_write, excl)?;
    } else if trunc && wants_write {
        let lookup = caller.data().vfs.lookup(&norm, &view)?;
        if matches!(lookup, ResolvedTarget::VfsPath(_) | ResolvedTarget::HostBind { .. }) {
            caller.data_mut().vfs.truncate_file(&norm, 0)?;
        }
    }

    let lookup = caller.data().vfs.lookup(&norm, &view)?;
    let kind = match lookup {
        ResolvedTarget::CharDev(CharDevice::Tty) => OpenFileKind::Tty,
        ResolvedTarget::CharDev(dev) => OpenFileKind::CharDev(dev),
        _ => {
            let st = caller.data().vfs.stat(&norm, &view)?;
            let is_dir = (st.mode & S_IFMT) == S_IFDIR;
            if must_dir && !is_dir {
                return Err(Errno::Enotdir);
            }
            if is_dir && wants_write {
                return Err(Errno::Eisdir);
            }
            OpenFileKind::VfsFile {
                path: norm,
                offset: 0,
                dir_index: 0,
            }
        }
    };

    let state = caller.data_mut();
    let ofd_id = state.alloc_ofd(kind, flags);
    let p = state.active_proc_mut()?;
    let fd = alloc_lowest_fd(&p.fds, 0)?;
    p.fds.insert(fd, FdEntry { ofd_id, cloexec });
    Ok(i64::from(fd))
}

fn alloc_lowest_fd(fds: &BTreeMap<i32, FdEntry>, min_fd: i32) -> Result<i32, Errno> {
    let mut cand = min_fd.max(0);
    while cand < 1024 {
        if !fds.contains_key(&cand) {
            return Ok(cand);
        }
        cand = cand.saturating_add(1);
    }
    Err(Errno::Emfile)
}

fn sys_dup(caller: &mut Caller<'_, StoreState>, oldfd: i32, min_fd: i32, cloexec: bool) -> Result<i64, Errno> {
    if !(0..1024).contains(&min_fd) {
        return Err(Errno::Einval);
    }
    let state = caller.data_mut();
    let ofd_id = state.active_proc()?.fds.get(&oldfd).ok_or(Errno::Ebadf)?.ofd_id;
    state.retain_ofd(ofd_id);
    let p = state.active_proc_mut()?;
    let newfd = alloc_lowest_fd(&p.fds, min_fd)?;
    p.fds.insert(newfd, FdEntry { ofd_id, cloexec });
    Ok(i64::from(newfd))
}

fn sys_dup3(caller: &mut Caller<'_, StoreState>, oldfd: i32, newfd: i32, flags: i32) -> Result<i64, Errno> {
    if !(0..1024).contains(&newfd) {
        return Err(Errno::Ebadf);
    }
    if oldfd == newfd {
        return Err(Errno::Einval);
    }
    let state = caller.data_mut();
    let ofd_id = state.active_proc()?.fds.get(&oldfd).ok_or(Errno::Ebadf)?.ofd_id;
    state.retain_ofd(ofd_id);
    if let Some(prev) = state.active_proc_mut()?.fds.remove(&newfd) {
        state.release_ofd(prev.ofd_id);
    }
    let cloexec = (flags & O_CLOEXEC) != 0;
    state.active_proc_mut()?.fds.insert(newfd, FdEntry { ofd_id, cloexec });
    Ok(i64::from(newfd))
}

fn sys_fcntl(caller: &mut Caller<'_, StoreState>, fd: i32, cmd: i32, arg: i32) -> Result<i64, Errno> {
    match cmd {
        0 => sys_dup(caller, fd, arg, false),
        1030 => sys_dup(caller, fd, arg, true),
        1 => {
            let entry = caller.data().active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?;
            Ok(i64::from(entry.cloexec))
        }
        2 => {
            let entry = caller.data_mut().active_proc_mut()?.fds.get_mut(&fd).ok_or(Errno::Ebadf)?;
            entry.cloexec = (arg & 1) != 0;
            Ok(0)
        }
        3 => {
            let s = caller.data();
            let ofd_id = s.active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?.ofd_id;
            let ofd = s.open_files.get(&ofd_id).ok_or(Errno::Ebadf)?;
            Ok(i64::from(ofd.status_flags))
        }
        4 => {
            let s = caller.data_mut();
            let ofd_id = s.active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?.ofd_id;
            let ofd = s.open_files.get_mut(&ofd_id).ok_or(Errno::Ebadf)?;
            let keep = ofd.status_flags & O_ACCMODE;
            ofd.status_flags = keep | (arg & (O_APPEND | O_NONBLOCK));
            Ok(0)
        }
        _ => Ok(0),
    }
}

fn sys_close(caller: &mut Caller<'_, StoreState>, fd: i32) -> Result<i64, Errno> {
    let state = caller.data_mut();
    let entry = state.active_proc_mut()?.fds.remove(&fd).ok_or(Errno::Ebadf)?;
    state.release_ofd(entry.ofd_id);
    Ok(0)
}

fn sys_close_range(caller: &mut Caller<'_, StoreState>, first: i32, last: i32, flags: i32) -> Result<i64, Errno> {
    if first < 0 || (last >= 0 && last < first) {
        return Err(Errno::Einval);
    }
    let upper = if last < 0 { i32::MAX } else { last };
    let cloexec_only = (flags & 4) != 0; // CLOSE_RANGE_CLOEXEC
    let state = caller.data_mut();
    if cloexec_only {
        let p = state.active_proc_mut()?;
        for (&fd, entry) in &mut p.fds {
            if fd >= first && fd <= upper {
                entry.cloexec = true;
            }
        }
        return Ok(0);
    }
    let to_close: Vec<(i32, u64)> = {
        let p = state.active_proc()?;
        p.fds
            .iter()
            .filter(|(&fd, _)| fd >= first && fd <= upper)
            .map(|(&fd, e)| (fd, e.ofd_id))
            .collect()
    };
    for (fd, ofd_id) in to_close {
        if let Ok(p) = state.active_proc_mut() {
            p.fds.remove(&fd);
        }
        state.release_ofd(ofd_id);
    }
    Ok(0)
}

fn sys_ioctl(caller: &mut Caller<'_, StoreState>, fd: i32, req: u64, arg_ptr: u64) -> Result<i64, Errno> {
    let (mem, ofd_id, kind) = {
        let s = caller.data();
        let p = s.active_proc()?;
        let ofd_id = p.fds.get(&fd).ok_or(Errno::Ebadf)?.ofd_id;
        let ofd = s.open_files.get(&ofd_id).ok_or(Errno::Ebadf)?;
        (p.memory, ofd_id, ofd.kind.clone())
    };

    if req == FIONBIO {
        let raw = guest_read(caller, mem, arg_ptr, 4)?;
        let nb = raw
            .get(..4)
            .and_then(|s| <[u8; 4]>::try_from(s).ok())
            .map_or(0, i32::from_le_bytes)
            != 0;
        if let Some(ofd) = caller.data_mut().open_files.get_mut(&ofd_id) {
            if nb {
                ofd.status_flags |= O_NONBLOCK;
            } else {
                ofd.status_flags &= !O_NONBLOCK;
            }
        }
        return Ok(0);
    }

    if req == FIONREAD {
        let avail = match kind {
            OpenFileKind::Tty => caller.data().tty.readable_len(),
            OpenFileKind::PipeRead(id) => caller
                .data()
                .pipes
                .get(&id)
                .map_or(0, |p| p.buf.len()),
            OpenFileKind::Socket(sid) => caller.data().net.readable_len(sid),
            _ => 0,
        };
        let n = i32::try_from(avail).unwrap_or(i32::MAX);
        guest_write(caller, mem, arg_ptr, &n.to_le_bytes())?;
        return Ok(0);
    }

    if matches!(kind, OpenFileKind::Socket(_)) {
        match req {
            SIOCGIFCONF => {
                // `struct ifconf { int ifc_len; pad4; char *ifc_buf; }` (16 bytes on LP64)
                let hdr = guest_read(caller, mem, arg_ptr, 16)?;
                let max_len = hdr
                    .get(..4)
                    .and_then(|s| <[u8; 4]>::try_from(s).ok())
                    .map_or(0, i32::from_le_bytes);
                let buf_ptr = hdr
                    .get(8..16)
                    .and_then(|s| <[u8; 8]>::try_from(s).ok())
                    .map_or(0, u64::from_le_bytes);
                // Two 40-byte `struct ifreq` records (`lo` = 127.0.0.1, `eth0` = 10.0.2.15)
                let mut recs = [0_u8; 80];
                if let Some(s) = recs.get_mut(0..2) {
                    s.copy_from_slice(b"lo");
                }
                if let Some(s) = recs.get_mut(16..18) {
                    s.copy_from_slice(&2_u16.to_le_bytes());
                }
                if let Some(s) = recs.get_mut(20..24) {
                    s.copy_from_slice(&[127, 0, 0, 1]);
                }
                if let Some(s) = recs.get_mut(40..44) {
                    s.copy_from_slice(b"eth0");
                }
                if let Some(s) = recs.get_mut(56..58) {
                    s.copy_from_slice(&2_u16.to_le_bytes());
                }
                if let Some(s) = recs.get_mut(60..64) {
                    s.copy_from_slice(&[10, 0, 2, 15]);
                }
                if buf_ptr == 0 {
                    guest_write(caller, mem, arg_ptr, &80_i32.to_le_bytes())?;
                } else {
                    let take = usize::try_from(max_len.max(0)).unwrap_or(0).min(80) & !39_usize;
                    if let Some(slice) = recs.get(..take) {
                        guest_write(caller, mem, buf_ptr, slice)?;
                    }
                    let written_i32 = i32::try_from(take).unwrap_or(0);
                    guest_write(caller, mem, arg_ptr, &written_i32.to_le_bytes())?;
                }
                return Ok(0);
            }
            SIOCGIFFLAGS => {
                let mut ifr = guest_read(caller, mem, arg_ptr, 40)?;
                let is_lo = ifr.starts_with(b"lo\0");
                // IFF_UP (0x1) | IFF_RUNNING (0x40) | (IFF_LOOPBACK 0x8 for lo)
                let flags: u16 = if is_lo { 0x49 } else { 0x41 };
                if let Some(s) = ifr.get_mut(16..18) {
                    s.copy_from_slice(&flags.to_le_bytes());
                }
                guest_write(caller, mem, arg_ptr, &ifr)?;
                return Ok(0);
            }
            SIOCGIFADDR | SIOCGIFNETMASK => {
                let mut ifr = guest_read(caller, mem, arg_ptr, 40)?;
                let is_lo = ifr.starts_with(b"lo\0");
                if let Some(s) = ifr.get_mut(16..18) {
                    s.copy_from_slice(&2_u16.to_le_bytes());
                }
                let ip = match (req == SIOCGIFNETMASK, is_lo) {
                    (false, true) => [127, 0, 0, 1],
                    (false, false) => [10, 0, 2, 15],
                    (true, true) => [255, 0, 0, 0],
                    (true, false) => [255, 255, 255, 0],
                };
                if let Some(s) = ifr.get_mut(20..24) {
                    s.copy_from_slice(&ip);
                }
                guest_write(caller, mem, arg_ptr, &ifr)?;
                return Ok(0);
            }
            SIOCGIFINDEX => {
                let mut ifr = guest_read(caller, mem, arg_ptr, 40)?;
                let idx: i32 = if ifr.starts_with(b"lo\0") { 1 } else { 2 };
                if let Some(s) = ifr.get_mut(16..20) {
                    s.copy_from_slice(&idx.to_le_bytes());
                }
                guest_write(caller, mem, arg_ptr, &ifr)?;
                return Ok(0);
            }
            _ => return Err(Errno::Enotty),
        }
    }

    if !matches!(kind, OpenFileKind::Tty) || !caller.data().tty.enabled {
        return Err(Errno::Enotty);
    }

    match req {
        TCGETS => {
            let encoded = caller.data().tty.termios.encode_ktermios();
            guest_write(caller, mem, arg_ptr, &encoded)?;
            Ok(0)
        }
        TCSETS | TCSETSW | TCSETSF => {
            let raw = guest_read(caller, mem, arg_ptr, 36)?;
            let next = crate::tty::Termios::decode_ktermios(&raw)?;
            caller.data_mut().tty.apply_termios(next, req == TCSETSF);
            Ok(0)
        }
        TIOCGWINSZ => {
            let encoded = caller.data().tty.winsize.encode();
            guest_write(caller, mem, arg_ptr, &encoded)?;
            Ok(0)
        }
        TIOCSWINSZ => {
            let raw = guest_read(caller, mem, arg_ptr, 8)?;
            let ws = WinSize::decode(&raw)?;
            if let Some((pgid, sig)) = caller.data_mut().tty.set_winsize(ws) {
                caller.data_mut().send_signal_to_pgid(pgid, sig);
            }
            Ok(0)
        }
        TIOCGPGRP => {
            let pgid = caller.data().tty.fg_pgid;
            guest_write(caller, mem, arg_ptr, &pgid.to_le_bytes())?;
            Ok(0)
        }
        TIOCSPGRP => {
            let raw = guest_read(caller, mem, arg_ptr, 4)?;
            let pgid = i32::from_le_bytes(
                raw.get(..4)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(Errno::Efault)?,
            );
            if pgid <= 0 {
                return Err(Errno::Einval);
            }
            caller.data_mut().tty.fg_pgid = pgid;
            Ok(0)
        }
        TIOCGSID => {
            let sid = caller.data().tty.session_sid;
            guest_write(caller, mem, arg_ptr, &sid.to_le_bytes())?;
            Ok(0)
        }
        TIOCSCTTY => {
            let (sid, pgid) = {
                let p = caller.data().active_proc()?;
                (p.sid, p.pgid)
            };
            let tty = &mut caller.data_mut().tty;
            tty.session_sid = sid;
            tty.fg_pgid = pgid;
            Ok(0)
        }
        TIOCOUTQ => {
            guest_write(caller, mem, arg_ptr, &0_i32.to_le_bytes())?;
            Ok(0)
        }
        _ => Err(Errno::Enotty),
    }
}

fn sys_pipe2(caller: &mut Caller<'_, StoreState>, fds_ptr: u64, flags: i32) -> Result<i64, Errno> {
    let cloexec = (flags & O_CLOEXEC) != 0;
    let nonblock = flags & O_NONBLOCK;
    let mem = caller.data().active_proc()?.memory;
    let limit = u64::try_from(mem.data(&*caller).len()).unwrap_or(0);
    let _ = GuestAddr::new(fds_ptr).validate_range(8, limit)?;

    let (rfd, wfd) = {
        let state = caller.data_mut();
        let (rfd, wfd) = {
            let p = state.active_proc()?;
            let rfd = alloc_lowest_fd(&p.fds, 3)?;
            let wfd = alloc_lowest_fd(&p.fds, rfd.saturating_add(1))?;
            (rfd, wfd)
        };
        let budget = Arc::clone(&state.budget);
        let ring = PipeRingBuf::new(&budget, PIPE_CAPACITY_BYTES)?;
        let pipe_id = state.next_pipe_id;
        state.next_pipe_id = state.next_pipe_id.saturating_add(1);
        state.pipes.insert(
            pipe_id,
            PipeChannel {
                buf: ring,
                readers: 1,
                writers: 1,
                read_wq: WaitQueue::new(),
                write_wq: WaitQueue::new(),
            },
        );
        let r_ofd = state.alloc_ofd(OpenFileKind::PipeRead(pipe_id), nonblock);
        let w_ofd = state.alloc_ofd(OpenFileKind::PipeWrite(pipe_id), O_WRONLY | nonblock);
        let p = state.active_proc_mut()?;
        p.fds.insert(rfd, FdEntry { ofd_id: r_ofd, cloexec });
        p.fds.insert(wfd, FdEntry { ofd_id: w_ofd, cloexec });
        (rfd, wfd)
    };
    let mut pair = [0_u8; 8];
    if let Some(s) = pair.get_mut(..4) {
        s.copy_from_slice(&rfd.to_le_bytes());
    }
    if let Some(s) = pair.get_mut(4..) {
        s.copy_from_slice(&wfd.to_le_bytes());
    }
    guest_write(caller, mem, fds_ptr, &pair)?;
    Ok(0)
}

fn sys_getdents64(caller: &mut Caller<'_, StoreState>, fd: i32, dirp: u64, count: u64) -> Result<i64, Errno> {
    let (mem, ofd_id, path, start_idx) = {
        let s = caller.data();
        let p = s.active_proc()?;
        let ofd_id = p.fds.get(&fd).ok_or(Errno::Ebadf)?.ofd_id;
        let ofd = s.open_files.get(&ofd_id).ok_or(Errno::Ebadf)?;
        match &ofd.kind {
            OpenFileKind::VfsFile {
                path, dir_index, ..
            } => (p.memory, ofd_id, path.clone(), *dir_index),
            _ => return Err(Errno::Enotdir),
        }
    };
    let view = caller.data().build_proc_view();
    let entries = caller.data().vfs.readdir(&path, &view)?;
    if start_idx >= entries.len() {
        return Ok(0);
    }
    let max_bytes = usize::try_from(count).unwrap_or(usize::MAX);
    let (encoded, next_idx) = encode_dirent64(&entries, start_idx, max_bytes);
    if encoded.is_empty() {
        return Err(Errno::Einval);
    }
    guest_write(caller, mem, dirp, &encoded)?;
    if let Some(ofd) = caller.data_mut().open_files.get_mut(&ofd_id) {
        if let OpenFileKind::VfsFile { dir_index, .. } = &mut ofd.kind {
            *dir_index = next_idx;
        }
    }
    Ok(i64::try_from(encoded.len()).unwrap_or(0))
}

fn sys_lseek(caller: &mut Caller<'_, StoreState>, fd: i32, off_u64: u64, whence: i32) -> Result<i64, Errno> {
    let off = i64::from_ne_bytes(off_u64.to_ne_bytes());
    let (ofd_id, path, cur_off) = {
        let s = caller.data();
        let ofd_id = s.active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?.ofd_id;
        let ofd = s.open_files.get(&ofd_id).ok_or(Errno::Ebadf)?;
        match &ofd.kind {
            OpenFileKind::VfsFile { path, offset, .. } => (ofd_id, path.clone(), *offset),
            OpenFileKind::CharDev(_) => return Ok(0),
            _ => return Err(Errno::Espipe),
        }
    };
    let view = caller.data().build_proc_view();
    let st = caller.data().vfs.stat(&path, &view)?;
    let base_i64 = match whence {
        0 => 0_i64,
        1 => i64::try_from(cur_off).unwrap_or(0),
        2 => st.size,
        _ => return Err(Errno::Einval),
    };
    let next_i64 = base_i64.checked_add(off).ok_or(Errno::Einval)?;
    if next_i64 < 0 {
        return Err(Errno::Einval);
    }
    let next_u64 = u64::try_from(next_i64).unwrap_or(0);
    if let Some(ofd) = caller.data_mut().open_files.get_mut(&ofd_id) {
        if let OpenFileKind::VfsFile {
            offset, dir_index, ..
        } = &mut ofd.kind
        {
            *offset = next_u64;
            if next_u64 == 0 {
                *dir_index = 0;
            }
        }
    }
    Ok(next_i64)
}

#[allow(clippy::too_many_lines)]
fn sys_read(
    caller: &mut Caller<'_, StoreState>,
    fd: i32,
    buf: u64,
    count: u64,
) -> wasmtime::Result<Result<i64, Errno>> {
    let max_len = usize::try_from(count).unwrap_or(usize::MAX).min(1 << 20);
    loop {
        if check_and_deliver_signals(caller, true, false)? {
            return Ok(Err(Errno::Eintr));
        }

        let (mem, ofd_id, kind, status_flags) = {
            let s = caller.data();
            let Ok(p) = s.active_proc() else {
                return Ok(Err(Errno::Esrch));
            };
            let Some(entry) = p.fds.get(&fd) else {
                return Ok(Err(Errno::Ebadf));
            };
            let Some(ofd) = s.open_files.get(&entry.ofd_id) else {
                return Ok(Err(Errno::Ebadf));
            };
            if (ofd.status_flags & O_ACCMODE) == O_WRONLY {
                return Ok(Err(Errno::Ebadf));
            }
            (p.memory, entry.ofd_id, ofd.kind.clone(), ofd.status_flags)
        };
        let nonblock = (status_flags & O_NONBLOCK) != 0;

        let chunk_opt: Option<Vec<u8>> = match kind {
            OpenFileKind::StdinPipe => {
                let s = caller.data_mut();
                let avail = s.stdin_data.get(s.stdin_pos..).unwrap_or(&[]);
                let take = avail.len().min(max_len);
                let out = avail.get(..take).unwrap_or(&[]).to_vec();
                s.stdin_pos = s.stdin_pos.saturating_add(take);
                Some(out)
            }
            OpenFileKind::Tty => caller.data_mut().tty.try_read(max_len),
            OpenFileKind::CharDev(CharDevice::Null) => Some(Vec::new()),
            OpenFileKind::CharDev(CharDevice::Zero) => Some(vec![0_u8; max_len.min(65_536)]),
            OpenFileKind::CharDev(CharDevice::Urandom) => {
                match generate_random_bytes(caller.data(), max_len.min(65_536)) {
                    Ok(bytes) => Some(bytes),
                    Err(e) => return Ok(Err(e)),
                }
            }
            OpenFileKind::CharDev(CharDevice::Tty) => caller.data_mut().tty.try_read(max_len),
            OpenFileKind::PipeRead(pipe_id) => {
                let (result, w_wq) = {
                    let s = caller.data_mut();
                    let Some(pipe) = s.pipes.get_mut(&pipe_id) else {
                        return Ok(Err(Errno::Ebadf));
                    };
                    if max_len == 0 {
                        (Some(Vec::new()), None)
                    } else if !pipe.buf.is_empty() {
                        let out = pipe.buf.read(max_len);
                        (Some(out), Some(pipe.write_wq.clone()))
                    } else if pipe.writers == 0 {
                        (Some(Vec::new()), None)
                    } else {
                        (None, None)
                    }
                };
                if let Some(wq) = w_wq {
                    wq.notify(POLLOUT | EPOLLWRNORM);
                    caller.data_mut().wake_matching(|r| {
                        matches!(r, WaitReason::PipeWrite(id) if id == pipe_id)
                            || matches!(r, WaitReason::Poll { .. })
                    });
                }
                result
            }
            OpenFileKind::Socket(sock_id) => {
                match caller.data_mut().net.try_recv_socket(sock_id, max_len, 0) {
                    Ok(Some((bytes, _, orphaned_ofds, _))) => {
                        for orphan in orphaned_ofds {
                            caller.data_mut().release_ofd(orphan);
                        }
                        Some(bytes)
                    }
                    Ok(None) => None,
                    Err(e) => return Ok(Err(e)),
                }
            }
            OpenFileKind::EventFd(efd_id) => {
                if max_len < 8 {
                    return Ok(Err(Errno::Einval));
                }
                let s = caller.data_mut();
                let Some(efd) = s.net.eventfds.get_mut(&efd_id) else {
                    return Ok(Err(Errno::Ebadf));
                };
                if efd.counter > 0 {
                    let val = if efd.semaphore {
                        efd.counter = efd.counter.saturating_sub(1);
                        1_u64
                    } else {
                        let v = efd.counter;
                        efd.counter = 0;
                        v
                    };
                    efd.wq.notify(POLLOUT | EPOLLWRNORM);
                    Some(val.to_le_bytes().to_vec())
                } else {
                    None
                }
            }
            OpenFileKind::VfsFile { ref path, offset, .. } => {
                let view = caller.data().build_proc_view();
                let out = match caller.data().vfs.read_at(path, offset, max_len, &view) {
                    Ok(v) => v,
                    Err(e) => return Ok(Err(e)),
                };
                let n_u64 = u64::try_from(out.len()).unwrap_or(0);
                if let Some(ofd) = caller.data_mut().open_files.get_mut(&ofd_id) {
                    if let OpenFileKind::VfsFile { offset: off_ref, .. } = &mut ofd.kind {
                        *off_ref = off_ref.saturating_add(n_u64);
                    }
                }
                Some(out)
            }
            OpenFileKind::StdoutCapture
            | OpenFileKind::StderrCapture
            | OpenFileKind::PipeWrite(_)
            | OpenFileKind::Epoll(_) => {
                return Ok(Err(Errno::Ebadf));
            }
        };

        if let Some(chunk) = chunk_opt {
            if let Err(e) = guest_write(caller, mem, buf, &chunk) {
                return Ok(Err(e));
            }
            return Ok(Ok(i64::try_from(chunk.len()).unwrap_or(0)));
        }

        if nonblock {
            return Ok(Err(Errno::Eagain));
        }

        let wait_reason = match kind {
            OpenFileKind::PipeRead(pipe_id) => WaitReason::PipeRead(pipe_id),
            OpenFileKind::Socket(_) => WaitReason::NetIo,
            OpenFileKind::EventFd(_) => WaitReason::Poll { deadline: None },
            _ => WaitReason::TtyRead,
        };
        caller.data_mut().set_active_wait(wait_reason);
        caller.suspend_fiber()?;
    }
}

#[allow(clippy::too_many_lines)]
fn sys_write(
    caller: &mut Caller<'_, StoreState>,
    fd: i32,
    buf: u64,
    count: u64,
) -> wasmtime::Result<Result<i64, Errno>> {
    let (mem, ofd_id, kind, status_flags) = {
        let s = caller.data();
        let Ok(p) = s.active_proc() else {
            return Ok(Err(Errno::Esrch));
        };
        let Some(entry) = p.fds.get(&fd) else {
            return Ok(Err(Errno::Ebadf));
        };
        let Some(ofd) = s.open_files.get(&entry.ofd_id) else {
            return Ok(Err(Errno::Ebadf));
        };
        let acc = ofd.status_flags & O_ACCMODE;
        if acc != O_WRONLY && acc != O_RDWR {
            return Ok(Err(Errno::Ebadf));
        }
        (p.memory, entry.ofd_id, ofd.kind.clone(), ofd.status_flags)
    };

    if let OpenFileKind::Socket(sock_id) = kind {
        let _ = sock_id;
        return sys_sendto(caller, fd, buf, count, 0, 0, 0);
    }

    if let OpenFileKind::PipeWrite(pipe_id) = kind {
        let nonblock = (status_flags & O_NONBLOCK) != 0;
        return sys_write_pipe(caller, mem, pipe_id, buf, count, nonblock);
    }

    let bytes = match guest_read(caller, mem, buf, count) {
        Ok(b) => b,
        Err(e) => return Ok(Err(e)),
    };
    match kind {
        OpenFileKind::StdoutCapture => {
            if let Err(e) = caller.data_mut().emit_live_output(&bytes, false, false) {
                return Ok(Err(e));
            }
        }
        OpenFileKind::StderrCapture => {
            if let Err(e) = caller.data_mut().emit_live_output(&bytes, true, false) {
                return Ok(Err(e));
            }
        }
        OpenFileKind::Tty | OpenFileKind::CharDev(CharDevice::Tty) => {
            if let Err(e) = caller.data_mut().emit_live_output(&bytes, false, true) {
                return Ok(Err(e));
            }
        }
        OpenFileKind::CharDev(CharDevice::Null | CharDevice::Zero | CharDevice::Urandom) => {}
        OpenFileKind::PipeWrite(_) => return Ok(Err(Errno::Ebadf)),
        OpenFileKind::EventFd(efd_id) => {
            if bytes.len() < 8 {
                return Ok(Err(Errno::Einval));
            }
            let Some(add_val) = bytes
                .get(..8)
                .and_then(|s| <[u8; 8]>::try_from(s).ok())
                .map(u64::from_le_bytes)
            else {
                return Ok(Err(Errno::Einval));
            };
            if add_val == u64::MAX {
                return Ok(Err(Errno::Einval));
            }
            let wq = {
                let Some(efd) = caller.data_mut().net.eventfds.get_mut(&efd_id) else {
                    return Ok(Err(Errno::Ebadf));
                };
                let Some(next) = efd.counter.checked_add(add_val) else {
                    return Ok(Err(Errno::Eagain));
                };
                if next == u64::MAX {
                    return Ok(Err(Errno::Eagain));
                }
                efd.counter = next;
                efd.wq.clone()
            };
            wq.notify(POLLIN | EPOLLRDNORM);
            caller
                .data_mut()
                .wake_matching(|r| matches!(r, WaitReason::Poll { .. }));
            return Ok(Ok(8));
        }
        OpenFileKind::VfsFile { path, offset, .. } => {
            let append = (status_flags & O_APPEND) != 0;
            let (_written, new_off) = match caller.data_mut().vfs.write_at(&path, offset, &bytes, append) {
                Ok(v) => v,
                Err(e) => return Ok(Err(e)),
            };
            if let Some(ofd) = caller.data_mut().open_files.get_mut(&ofd_id) {
                if let OpenFileKind::VfsFile { offset: off_ref, .. } = &mut ofd.kind {
                    *off_ref = new_off;
                }
            }
        }
        OpenFileKind::StdinPipe
        | OpenFileKind::PipeRead(_)
        | OpenFileKind::Epoll(_)
        | OpenFileKind::Socket(_) => return Ok(Err(Errno::Ebadf)),
    }
    Ok(Ok(i64::try_from(bytes.len()).unwrap_or(0)))
}

fn sys_write_pipe(
    caller: &mut Caller<'_, StoreState>,
    mem: Memory,
    pipe_id: u32,
    buf: u64,
    count: u64,
    nonblock: bool,
) -> wasmtime::Result<Result<i64, Errno>> {
    let limit = u64::try_from(mem.data(&*caller).len()).unwrap_or(0);
    if let Err(e) = GuestAddr::new(buf).validate_range(count, limit) {
        return Ok(Err(e));
    }
    let Ok(total) = usize::try_from(count) else {
        return Ok(Err(Errno::Efbig));
    };
    if total == 0 {
        let has_readers = caller
            .data()
            .pipes
            .get(&pipe_id)
            .is_some_and(|p| p.readers > 0);
        if !has_readers {
            let cur = caller.data().current_pid;
            caller.data_mut().send_signal_to_pid(cur, SIGPIPE);
            return Ok(Err(Errno::Epipe));
        }
        return Ok(Ok(0));
    }

    let mut written = 0_usize;
    loop {
        if check_and_deliver_signals(caller, true, false)? {
            if written > 0 {
                return Ok(Ok(i64::try_from(written).unwrap_or(0)));
            }
            return Ok(Err(Errno::Eintr));
        }

        let space_opt = caller
            .data()
            .pipes
            .get(&pipe_id)
            .and_then(|p| (p.readers > 0).then(|| p.buf.free_space()));
        let Some(space) = space_opt else {
            if written > 0 {
                return Ok(Ok(i64::try_from(written).unwrap_or(0)));
            }
            let cur = caller.data().current_pid;
            caller.data_mut().send_signal_to_pid(cur, SIGPIPE);
            return Ok(Err(Errno::Epipe));
        };

        if space > 0 {
            let chunk_len = space.min(total.saturating_sub(written));
            let Some(src_addr) = buf.checked_add(u64::try_from(written).unwrap_or(0)) else {
                return Ok(Err(Errno::Efault));
            };
            let chunk = match guest_read(caller, mem, src_addr, u64::try_from(chunk_len).unwrap_or(0)) {
                Ok(c) => c,
                Err(e) => return Ok(Err(e)),
            };
            let (n, r_wq) = {
                let Some(pipe) = caller.data_mut().pipes.get_mut(&pipe_id) else {
                    if written > 0 {
                        return Ok(Ok(i64::try_from(written).unwrap_or(0)));
                    }
                    return Ok(Err(Errno::Epipe));
                };
                let n = pipe.buf.write(&chunk);
                (n, pipe.read_wq.clone())
            };
            written = written.saturating_add(n);
            if n > 0 {
                r_wq.notify(POLLIN | EPOLLRDNORM);
                caller.data_mut().wake_matching(|r| {
                    matches!(r, WaitReason::PipeRead(id) if id == pipe_id)
                        || matches!(r, WaitReason::Poll { .. })
                });
            }
            if written >= total || nonblock {
                return Ok(Ok(i64::try_from(written).unwrap_or(0)));
            }
        } else if nonblock {
            if written > 0 {
                return Ok(Ok(i64::try_from(written).unwrap_or(0)));
            }
            return Ok(Err(Errno::Eagain));
        }

        caller
            .data_mut()
            .set_active_wait(WaitReason::PipeWrite(pipe_id));
        caller.suspend_fiber()?;
    }
}

fn sys_pread64(
    caller: &mut Caller<'_, StoreState>,
    fd: i32,
    buf: u64,
    count: u64,
    offset: u64,
) -> Result<i64, Errno> {
    let (mem, path) = {
        let s = caller.data();
        let p = s.active_proc()?;
        let ofd_id = p.fds.get(&fd).ok_or(Errno::Ebadf)?.ofd_id;
        let ofd = s.open_files.get(&ofd_id).ok_or(Errno::Ebadf)?;
        match &ofd.kind {
            OpenFileKind::VfsFile { path, .. } => (p.memory, path.clone()),
            _ => return Err(Errno::Espipe),
        }
    };
    let max_len = usize::try_from(count).unwrap_or(usize::MAX).min(1 << 20);
    let view = caller.data().build_proc_view();
    let chunk = caller.data().vfs.read_at(&path, offset, max_len, &view)?;
    guest_write(caller, mem, buf, &chunk)?;
    Ok(i64::try_from(chunk.len()).unwrap_or(0))
}

fn sys_pwrite64(
    caller: &mut Caller<'_, StoreState>,
    fd: i32,
    buf: u64,
    count: u64,
    offset: u64,
) -> Result<i64, Errno> {
    let (mem, path) = {
        let s = caller.data();
        let p = s.active_proc()?;
        let ofd_id = p.fds.get(&fd).ok_or(Errno::Ebadf)?;
        let ofd = s.open_files.get(&ofd_id.ofd_id).ok_or(Errno::Ebadf)?;
        let acc = ofd.status_flags & O_ACCMODE;
        if acc != O_WRONLY && acc != O_RDWR {
            return Err(Errno::Ebadf);
        }
        match &ofd.kind {
            OpenFileKind::VfsFile { path, .. } => (p.memory, path.clone()),
            _ => return Err(Errno::Espipe),
        }
    };
    let bytes = guest_read(caller, mem, buf, count)?;
    let (written, _) = caller.data_mut().vfs.write_at(&path, offset, &bytes, false)?;
    Ok(i64::try_from(written).unwrap_or(0))
}

fn sys_readv(
    caller: &mut Caller<'_, StoreState>,
    fd: i32,
    iov_ptr: u64,
    iovcnt: i32,
) -> wasmtime::Result<Result<i64, Errno>> {
    if !(0..=1024).contains(&iovcnt) {
        return Ok(Err(Errno::Einval));
    }
    let cnt = u64::try_from(iovcnt).unwrap_or(0);
    let mut total = 0_i64;
    for i in 0..cnt {
        let mem = match caller.data().active_proc() {
            Ok(p) => p.memory,
            Err(e) => return Ok(Err(e)),
        };
        let Some(entry_addr) = iov_ptr.checked_add(i.saturating_mul(16)) else {
            return Ok(Err(Errno::Efault));
        };
        let raw = match guest_read(caller, mem, entry_addr, 16) {
            Ok(r) => r,
            Err(e) => return Ok(Err(e)),
        };
        let Some(base) = raw.get(..8).and_then(|s| <[u8; 8]>::try_from(s).ok()).map(u64::from_le_bytes) else {
            return Ok(Err(Errno::Efault));
        };
        let Some(len) = raw.get(8..16).and_then(|s| <[u8; 8]>::try_from(s).ok()).map(u64::from_le_bytes) else {
            return Ok(Err(Errno::Efault));
        };
        if len == 0 {
            continue;
        }
        match sys_read(caller, fd, base, len)? {
            Ok(n) => {
                total = total.saturating_add(n);
                if u64::try_from(n).unwrap_or(0) < len {
                    break;
                }
            }
            Err(Errno::Eagain | Errno::Eintr) if total > 0 => break,
            Err(e) => return Ok(Err(e)),
        }
    }
    Ok(Ok(total))
}

fn sys_writev(
    caller: &mut Caller<'_, StoreState>,
    fd: i32,
    iov_ptr: u64,
    iovcnt: i32,
) -> wasmtime::Result<Result<i64, Errno>> {
    if !(0..=1024).contains(&iovcnt) {
        return Ok(Err(Errno::Einval));
    }
    let cnt = u64::try_from(iovcnt).unwrap_or(0);
    let mut total = 0_i64;
    for i in 0..cnt {
        let mem = match caller.data().active_proc() {
            Ok(p) => p.memory,
            Err(e) => return Ok(Err(e)),
        };
        let Some(entry_addr) = iov_ptr.checked_add(i.saturating_mul(16)) else {
            return Ok(Err(Errno::Efault));
        };
        let raw = match guest_read(caller, mem, entry_addr, 16) {
            Ok(r) => r,
            Err(e) => return Ok(Err(e)),
        };
        let Some(base) = raw
            .get(..8)
            .and_then(|s| <[u8; 8]>::try_from(s).ok())
            .map(u64::from_le_bytes)
        else {
            return Ok(Err(Errno::Efault));
        };
        let Some(len) = raw
            .get(8..16)
            .and_then(|s| <[u8; 8]>::try_from(s).ok())
            .map(u64::from_le_bytes)
        else {
            return Ok(Err(Errno::Efault));
        };
        if len == 0 {
            continue;
        }
        match sys_write(caller, fd, base, len)? {
            Ok(n) => total = total.saturating_add(n),
            Err(Errno::Eagain | Errno::Eintr) if total > 0 => break,
            Err(e) => return Ok(Err(e)),
        }
    }
    Ok(Ok(total))
}

fn poll_ofd_events(state: &StoreState, ofd_id: u64) -> u32 {
    let Some(ofd) = state.open_files.get(&ofd_id) else {
        return POLLNVAL;
    };
    match &ofd.kind {
        OpenFileKind::Tty | OpenFileKind::CharDev(CharDevice::Tty) => {
            let mut ev = POLLOUT | EPOLLWRNORM;
            if state.tty.can_read_immediately() {
                ev |= POLLIN | EPOLLRDNORM;
            }
            if state.tty.host_eof {
                ev |= EPOLLRDHUP;
            }
            ev
        }
        OpenFileKind::PipeRead(id) => {
            let mut ev = 0_u32;
            if let Some(pipe) = state.pipes.get(id) {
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
        OpenFileKind::PipeWrite(id) => {
            let mut ev = 0_u32;
            if let Some(pipe) = state.pipes.get(id) {
                if pipe.readers == 0 {
                    ev |= POLLERR;
                } else if pipe.buf.free_space() > 0 {
                    ev |= POLLOUT | EPOLLWRNORM;
                }
            } else {
                ev |= POLLERR;
            }
            ev
        }
        OpenFileKind::StdoutCapture | OpenFileKind::StderrCapture => POLLOUT | EPOLLWRNORM,
        OpenFileKind::StdinPipe => POLLIN | EPOLLRDNORM,
        OpenFileKind::Socket(sock_id) => state.net.poll_socket(*sock_id),
        OpenFileKind::EventFd(efd_id) => {
            let mut ev = 0_u32;
            if let Some(efd) = state.net.eventfds.get(efd_id) {
                if efd.counter > 0 {
                    ev |= POLLIN | EPOLLRDNORM;
                }
                if efd.counter < u64::MAX - 1 {
                    ev |= POLLOUT | EPOLLWRNORM;
                }
            }
            ev
        }
        OpenFileKind::Epoll(ep_id) => {
            if state
                .net
                .epolls
                .get(ep_id)
                .is_some_and(crate::net::EpollInstance::has_potentially_ready)
            {
                POLLIN | EPOLLRDNORM
            } else {
                0
            }
        }
        OpenFileKind::CharDev(_) | OpenFileKind::VfsFile { .. } => {
            POLLIN | POLLOUT | EPOLLRDNORM | EPOLLWRNORM
        }
    }
}

fn poll_fd_revents(state: &StoreState, fd: i32, events: i16) -> i16 {
    if fd < 0 {
        return 0;
    }
    let Ok(p) = state.active_proc() else {
        return 0x0020;
    };
    let Some(entry) = p.fds.get(&fd) else {
        return 0x0020;
    };
    if let Some(ofd) = state.open_files.get(&entry.ofd_id) {
        if let OpenFileKind::Socket(sid) = ofd.kind {
            state.net.arm_socket_notifiers(sid);
        }
    }
    let req_u32 = u32::from(u16::from_ne_bytes(events.to_ne_bytes()));
    let avail = poll_ofd_events(state, entry.ofd_id);
    let masked = (avail & (req_u32 | POLLERR | POLLHUP | POLLNVAL)) & 0xffff;
    let Ok(u16_bits) = u16::try_from(masked) else {
        return 0;
    };
    i16::from_ne_bytes(u16_bits.to_ne_bytes())
}

fn read_timespec_deadline(caller: &Caller<'_, StoreState>, mem: Memory, ts_ptr: u64) -> Result<Option<Instant>, Errno> {
    if ts_ptr == 0 {
        return Ok(None);
    }
    let raw = guest_read(caller, mem, ts_ptr, 16)?;
    let secs = i64::from_le_bytes(
        raw.get(0..8)
            .and_then(|s| s.try_into().ok())
            .ok_or(Errno::Efault)?,
    );
    let nsecs = i64::from_le_bytes(
        raw.get(8..16)
            .and_then(|s| s.try_into().ok())
            .ok_or(Errno::Efault)?,
    );
    if secs < 0 || !(0..1_000_000_000).contains(&nsecs) {
        return Err(Errno::Einval);
    }
    let dur = Duration::new(
        u64::try_from(secs).unwrap_or(0),
        u32::try_from(nsecs).unwrap_or(0),
    );
    Ok(Some(Instant::now().checked_add(dur).unwrap_or_else(Instant::now)))
}

fn sys_ppoll(
    caller: &mut Caller<'_, StoreState>,
    fds_ptr: u64,
    nfds: u64,
    tmo_ptr: u64,
) -> wasmtime::Result<Result<i64, Errno>> {
    if nfds > 1024 {
        return Ok(Err(Errno::Einval));
    }
    let mem = match caller.data().active_proc() {
        Ok(p) => p.memory,
        Err(e) => return Ok(Err(e)),
    };
    let deadline = match read_timespec_deadline(caller, mem, tmo_ptr) {
        Ok(d) => d,
        Err(e) => return Ok(Err(e)),
    };

    loop {
        if check_and_deliver_signals(caller, true, false)? {
            return Ok(Err(Errno::Eintr));
        }
        let mem = match caller.data().active_proc() {
            Ok(p) => p.memory,
            Err(e) => return Ok(Err(e)),
        };
        let byte_len = nfds.saturating_mul(8);
        let mut raw = if byte_len > 0 {
            match guest_read(caller, mem, fds_ptr, byte_len) {
                Ok(r) => r,
                Err(e) => return Ok(Err(e)),
            }
        } else {
            Vec::new()
        };

        let mut ready_count = 0_i64;
        let count_usize = usize::try_from(nfds).unwrap_or(0);
        for idx in 0..count_usize {
            let base = idx.saturating_mul(8);
            let Some(fd_bytes) = raw.get(base..base.saturating_add(4)).and_then(|s| <[u8; 4]>::try_from(s).ok()) else {
                break;
            };
            let Some(ev_bytes) = raw.get(base.saturating_add(4)..base.saturating_add(6)).and_then(|s| <[u8; 2]>::try_from(s).ok()) else {
                break;
            };
            let fd = i32::from_le_bytes(fd_bytes);
            let events = i16::from_le_bytes(ev_bytes);
            let rev = poll_fd_revents(caller.data(), fd, events);
            if let Some(dst) = raw.get_mut(base.saturating_add(6)..base.saturating_add(8)) {
                dst.copy_from_slice(&rev.to_le_bytes());
            }
            if rev != 0 {
                ready_count = ready_count.saturating_add(1);
            }
        }

        if ready_count > 0 || deadline.is_some_and(|dl| Instant::now() >= dl) {
            if byte_len > 0 {
                if let Err(e) = guest_write(caller, mem, fds_ptr, &raw) {
                    return Ok(Err(e));
                }
            }
            return Ok(Ok(ready_count));
        }

        caller.data_mut().set_active_wait(WaitReason::Poll { deadline });
        caller.suspend_fiber()?;
    }
}

fn sys_pselect6(
    caller: &mut Caller<'_, StoreState>,
    nfds: i32,
    readfds_ptr: u64,
    writefds_ptr: u64,
    exceptfds_ptr: u64,
    tmo_ptr: u64,
) -> wasmtime::Result<Result<i64, Errno>> {
    if !(0..=1024).contains(&nfds) {
        return Ok(Err(Errno::Einval));
    }
    let mem = match caller.data().active_proc() {
        Ok(p) => p.memory,
        Err(e) => return Ok(Err(e)),
    };
    let deadline = match read_timespec_deadline(caller, mem, tmo_ptr) {
        Ok(d) => d,
        Err(e) => return Ok(Err(e)),
    };
    let n_usize = usize::try_from(nfds).unwrap_or(0);
    let set_bytes = (n_usize.saturating_add(63) / 64).saturating_mul(8);
    let set_u64 = u64::try_from(set_bytes).unwrap_or(0);

    let orig_r = if readfds_ptr != 0 && set_u64 > 0 {
        match guest_read(caller, mem, readfds_ptr, set_u64) {
            Ok(v) => v,
            Err(e) => return Ok(Err(e)),
        }
    } else {
        Vec::new()
    };
    let orig_w = if writefds_ptr != 0 && set_u64 > 0 {
        match guest_read(caller, mem, writefds_ptr, set_u64) {
            Ok(v) => v,
            Err(e) => return Ok(Err(e)),
        }
    } else {
        Vec::new()
    };

    loop {
        if check_and_deliver_signals(caller, true, false)? {
            return Ok(Err(Errno::Eintr));
        }
        let mut out_r = vec![0_u8; set_bytes];
        let mut out_w = vec![0_u8; set_bytes];
        let out_e = vec![0_u8; set_bytes];
        let mut ready = 0_i64;

        for fd in 0..nfds {
            let fd_u = usize::try_from(fd).unwrap_or(0);
            let byte_idx = fd_u / 8;
            let bit_mask = 1_u8 << (fd_u % 8);
            if let Some(&b) = orig_r.get(byte_idx) {
                if (b & bit_mask) != 0 && poll_fd_revents(caller.data(), fd, 0x0001) != 0 {
                    if let Some(dst) = out_r.get_mut(byte_idx) {
                        *dst |= bit_mask;
                    }
                    ready = ready.saturating_add(1);
                }
            }
            if let Some(&b) = orig_w.get(byte_idx) {
                if (b & bit_mask) != 0 && poll_fd_revents(caller.data(), fd, 0x0004) != 0 {
                    if let Some(dst) = out_w.get_mut(byte_idx) {
                        *dst |= bit_mask;
                    }
                    ready = ready.saturating_add(1);
                }
            }
        }

        if ready > 0 || deadline.is_some_and(|dl| Instant::now() >= dl) {
            let mem = match caller.data().active_proc() {
                Ok(p) => p.memory,
                Err(e) => return Ok(Err(e)),
            };
            if readfds_ptr != 0 && !out_r.is_empty() {
                if let Err(e) = guest_write(caller, mem, readfds_ptr, &out_r) {
                    return Ok(Err(e));
                }
            }
            if writefds_ptr != 0 && !out_w.is_empty() {
                if let Err(e) = guest_write(caller, mem, writefds_ptr, &out_w) {
                    return Ok(Err(e));
                }
            }
            if exceptfds_ptr != 0 && !out_e.is_empty() {
                if let Err(e) = guest_write(caller, mem, exceptfds_ptr, &out_e) {
                    return Ok(Err(e));
                }
            }
            return Ok(Ok(ready));
        }

        caller.data_mut().set_active_wait(WaitReason::Poll { deadline });
        caller.suspend_fiber()?;
    }
}

fn sys_fstat(caller: &mut Caller<'_, StoreState>, fd: i32, stat_ptr: u64) -> Result<i64, Errno> {
    let (mem, kind) = {
        let s = caller.data();
        let p = s.active_proc()?;
        let ofd_id = p.fds.get(&fd).ok_or(Errno::Ebadf)?.ofd_id;
        let ofd = s.open_files.get(&ofd_id).ok_or(Errno::Ebadf)?;
        (p.memory, ofd.kind.clone())
    };
    let kstat = match kind {
        OpenFileKind::Tty | OpenFileKind::CharDev(CharDevice::Tty) => {
            KStat::synthetic(3, S_IFCHR | 0o620, 0, CharDevice::Tty.rdev(), 1_700_000_000)
        }
        OpenFileKind::CharDev(dev) => {
            KStat::synthetic(4, S_IFCHR | 0o666, 0, dev.rdev(), 1_700_000_000)
        }
        OpenFileKind::VfsFile { path, .. } => {
            let view = caller.data().build_proc_view();
            caller.data().vfs.stat(&path, &view)?
        }
        OpenFileKind::Socket(sid) => {
            KStat::synthetic(sid.saturating_add(10_000), S_IFSOCK | 0o777, 0, 0, 1_700_000_000)
        }
        OpenFileKind::Epoll(eid) | OpenFileKind::EventFd(eid) => {
            KStat::synthetic(eid.saturating_add(20_000), S_IFREG | 0o600, 0, 0, 1_700_000_000)
        }
        _ => KStat::synthetic(5, S_IFIFO | 0o600, 0, 0, 1_700_000_000),
    };
    guest_write(caller, mem, stat_ptr, &kstat.encode())?;
    Ok(0)
}

fn sys_newfstatat(
    caller: &mut Caller<'_, StoreState>,
    dirfd: i32,
    path_ptr: u64,
    stat_ptr: u64,
    flags: i32,
) -> Result<i64, Errno> {
    if (flags & AT_EMPTY_PATH) != 0 {
        let mem = caller.data().active_proc()?.memory;
        if let Ok(s) = guest_read_cstr(caller, mem, path_ptr) {
            if s.is_empty() {
                return sys_fstat(caller, dirfd, stat_ptr);
            }
        }
    }
    let follow = (flags & AT_SYMLINK_NOFOLLOW) == 0;
    let (norm, view) = resolve_at(caller, dirfd, path_ptr, follow)?;
    if follow {
        if let Some(fd_suffix) = norm
            .strip_prefix(&format!("/proc/{}/fd/", view.current_pid))
            .or_else(|| norm.strip_prefix("/proc/self/fd/"))
        {
            if let Ok(target_fd) = fd_suffix.parse::<i32>() {
                return sys_fstat(caller, target_fd, stat_ptr);
            }
        }
    }
    let kstat = caller.data().vfs.stat(&norm, &view)?;
    let mem = caller.data().active_proc()?.memory;
    guest_write(caller, mem, stat_ptr, &kstat.encode())?;
    Ok(0)
}

fn sys_statx(
    caller: &mut Caller<'_, StoreState>,
    dirfd: i32,
    path_ptr: u64,
    flags: i32,
    statx_ptr: u64,
) -> Result<i64, Errno> {
    let follow = (flags & AT_SYMLINK_NOFOLLOW) == 0;
    let (norm, view) = resolve_at(caller, dirfd, path_ptr, follow)?;
    if follow {
        if let Some(fd_suffix) = norm
            .strip_prefix(&format!("/proc/{}/fd/", view.current_pid))
            .or_else(|| norm.strip_prefix("/proc/self/fd/"))
        {
            if let Ok(target_fd) = fd_suffix.parse::<i32>() {
                let (mem, kind) = {
                    let s = caller.data();
                    let p = s.active_proc()?;
                    let ofd_id = p.fds.get(&target_fd).ok_or(Errno::Ebadf)?.ofd_id;
                    let ofd = s.open_files.get(&ofd_id).ok_or(Errno::Ebadf)?;
                    (p.memory, ofd.kind.clone())
                };
                let kstat = match kind {
                    OpenFileKind::Tty | OpenFileKind::CharDev(CharDevice::Tty) => {
                        KStat::synthetic(3, S_IFCHR | 0o620, 0, CharDevice::Tty.rdev(), 1_700_000_000)
                    }
                    OpenFileKind::CharDev(dev) => {
                        KStat::synthetic(4, S_IFCHR | 0o666, 0, dev.rdev(), 1_700_000_000)
                    }
                    OpenFileKind::VfsFile { path, .. } => caller.data().vfs.stat(&path, &view)?,
                    OpenFileKind::Socket(sid) => {
                        KStat::synthetic(sid.saturating_add(10_000), S_IFSOCK | 0o777, 0, 0, 1_700_000_000)
                    }
                    OpenFileKind::Epoll(eid) | OpenFileKind::EventFd(eid) => {
                        KStat::synthetic(eid.saturating_add(20_000), S_IFREG | 0o600, 0, 0, 1_700_000_000)
                    }
                    _ => KStat::synthetic(5, S_IFIFO | 0o600, 0, 0, 1_700_000_000),
                };
                guest_write(caller, mem, statx_ptr, &kstat.encode_statx())?;
                return Ok(0);
            }
        }
    }
    let kstat = caller.data().vfs.stat(&norm, &view)?;
    let mem = caller.data().active_proc()?.memory;
    guest_write(caller, mem, statx_ptr, &kstat.encode_statx())?;
    Ok(0)
}

fn sys_statfs(caller: &mut Caller<'_, StoreState>, buf_ptr: u64) -> Result<i64, Errno> {
    let mem = caller.data().active_proc()?.memory;
    let total_blocks = caller.data().budget.limit() / 4096;
    let used_blocks = caller.data().budget.used() / 4096;
    let free_blocks = total_blocks.saturating_sub(used_blocks);
    // 64-bit Linux `struct statfs` = 120 bytes.
    let mut buf = [0_u8; 120];
    let put = |b: &mut [u8; 120], off: usize, v: u64| {
        if let Some(s) = b.get_mut(off..off.saturating_add(8)) {
            s.copy_from_slice(&v.to_le_bytes());
        }
    };
    put(&mut buf, 0, 0x0102_1994); // TMPFS_MAGIC
    put(&mut buf, 8, 4096); // f_bsize
    put(&mut buf, 16, total_blocks);
    put(&mut buf, 24, free_blocks);
    put(&mut buf, 32, free_blocks);
    put(&mut buf, 40, 65_536); // f_files
    put(&mut buf, 48, 60_000); // f_ffree
    put(&mut buf, 64, 255); // f_namelen
    put(&mut buf, 72, 4096); // f_frsize
    guest_write(caller, mem, buf_ptr, &buf)?;
    Ok(0)
}

fn sys_sysinfo(caller: &mut Caller<'_, StoreState>, info_ptr: u64) -> Result<i64, Errno> {
    let mem = caller.data().active_proc()?.memory;
    let uptime = i64::try_from(caller.data().boot_instant.elapsed().as_secs()).unwrap_or(0);
    let total = caller.data().budget.limit();
    let free = total.saturating_sub(caller.data().budget.used());
    let procs = u16::try_from(caller.data().processes.len()).unwrap_or(1);
    // 64-bit `struct sysinfo` = 112 bytes.
    let mut buf = [0_u8; 112];
    if let Some(s) = buf.get_mut(0..8) {
        s.copy_from_slice(&uptime.to_le_bytes());
    }
    if let Some(s) = buf.get_mut(32..40) {
        s.copy_from_slice(&total.to_le_bytes());
    }
    if let Some(s) = buf.get_mut(40..48) {
        s.copy_from_slice(&free.to_le_bytes());
    }
    if let Some(s) = buf.get_mut(80..82) {
        s.copy_from_slice(&procs.to_le_bytes());
    }
    if let Some(s) = buf.get_mut(104..108) {
        s.copy_from_slice(&1_u32.to_le_bytes());
    }
    guest_write(caller, mem, info_ptr, &buf)?;
    Ok(0)
}

fn sys_uname(caller: &mut Caller<'_, StoreState>, buf_ptr: u64) -> Result<i64, Errno> {
    let mem = caller.data().active_proc()?.memory;
    let mut uts = [0_u8; 390];
    let fields: [&[u8]; 6] = [
        b"Linux",
        b"wasmos",
        b"6.12.0-submilli",
        b"#1 SMP PREEMPT_DYNAMIC wasmos",
        b"wasm64",
        b"(none)",
    ];
    for (idx, val) in fields.iter().enumerate() {
        let base = idx.saturating_mul(65);
        let end = base.saturating_add(val.len());
        uts.get_mut(base..end)
            .ok_or(Errno::Efault)?
            .copy_from_slice(val);
    }
    guest_write(caller, mem, buf_ptr, &uts)?;
    Ok(0)
}

fn sys_clock_gettime(caller: &mut Caller<'_, StoreState>, clk_id: i32, tp_ptr: u64) -> Result<i64, Errno> {
    if tp_ptr == 0 {
        return Ok(0);
    }
    let dur = if clk_id == 0 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::from_secs(1_700_000_000))
    } else {
        caller.data().boot_instant.elapsed()
    };
    let mem = caller.data().active_proc()?.memory;
    let secs = i64::try_from(dur.as_secs()).unwrap_or(0);
    let nsecs = i64::from(dur.subsec_nanos());
    let mut ts = [0_u8; 16];
    if let Some(s) = ts.get_mut(0..8) {
        s.copy_from_slice(&secs.to_le_bytes());
    }
    if let Some(s) = ts.get_mut(8..16) {
        s.copy_from_slice(&nsecs.to_le_bytes());
    }
    guest_write(caller, mem, tp_ptr, &ts)?;
    Ok(0)
}

fn sys_clock_getres(caller: &mut Caller<'_, StoreState>, res_ptr: u64) -> Result<i64, Errno> {
    if res_ptr == 0 {
        return Ok(0);
    }
    let mem = caller.data().active_proc()?.memory;
    let mut ts = [0_u8; 16];
    if let Some(s) = ts.get_mut(8..16) {
        s.copy_from_slice(&1_i64.to_le_bytes());
    }
    guest_write(caller, mem, res_ptr, &ts)?;
    Ok(0)
}

fn sys_gettimeofday(caller: &mut Caller<'_, StoreState>, tv_ptr: u64) -> Result<i64, Errno> {
    if tv_ptr == 0 {
        return Ok(0);
    }
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::from_secs(1_700_000_000));
    let mem = caller.data().active_proc()?.memory;
    let secs = i64::try_from(dur.as_secs()).unwrap_or(0);
    let usecs = i64::from(dur.subsec_micros());
    let mut tv = [0_u8; 16];
    if let Some(s) = tv.get_mut(0..8) {
        s.copy_from_slice(&secs.to_le_bytes());
    }
    if let Some(s) = tv.get_mut(8..16) {
        s.copy_from_slice(&usecs.to_le_bytes());
    }
    guest_write(caller, mem, tv_ptr, &tv)?;
    Ok(0)
}

fn sys_nanosleep(caller: &mut Caller<'_, StoreState>, req_ptr: u64) -> wasmtime::Result<Result<i64, Errno>> {
    let mem = match caller.data().active_proc() {
        Ok(p) => p.memory,
        Err(e) => return Ok(Err(e)),
    };
    let Some(deadline) = (match read_timespec_deadline(caller, mem, req_ptr) {
        Ok(d) => d,
        Err(e) => return Ok(Err(e)),
    }) else {
        return Ok(Err(Errno::Efault));
    };

    while Instant::now() < deadline {
        if check_and_deliver_signals(caller, true, true)? {
            return Ok(Err(Errno::Eintr));
        }
        caller.data_mut().set_active_wait(WaitReason::Sleep(deadline));
        caller.suspend_fiber()?;
    }
    Ok(Ok(0))
}

fn read_timespec_duration(caller: &Caller<'_, StoreState>, mem: Memory, ts_ptr: u64) -> Result<Duration, Errno> {
    let raw = guest_read(caller, mem, ts_ptr, 16)?;
    let secs = i64::from_le_bytes(
        raw.get(0..8)
            .and_then(|s| s.try_into().ok())
            .ok_or(Errno::Efault)?,
    );
    let nsecs = i64::from_le_bytes(
        raw.get(8..16)
            .and_then(|s| s.try_into().ok())
            .ok_or(Errno::Efault)?,
    );
    if secs < 0 || !(0..1_000_000_000).contains(&nsecs) {
        return Err(Errno::Einval);
    }
    Ok(Duration::new(
        u64::try_from(secs).unwrap_or(0),
        u32::try_from(nsecs).unwrap_or(0),
    ))
}

fn compute_abs_deadline(state: &StoreState, realtime: bool, target: Duration) -> Instant {
    let cur = if realtime {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::from_secs(1_700_000_000))
    } else {
        state.boot_instant.elapsed()
    };
    let delta = target.saturating_sub(cur);
    Instant::now().checked_add(delta).unwrap_or_else(Instant::now)
}

fn sys_clock_nanosleep(
    caller: &mut Caller<'_, StoreState>,
    clk_id: i32,
    flags: i32,
    req_ptr: u64,
) -> wasmtime::Result<Result<i64, Errno>> {
    if (flags & TIMER_ABSTIME) == 0 {
        return sys_nanosleep(caller, req_ptr);
    }
    let mem = match caller.data().active_proc() {
        Ok(p) => p.memory,
        Err(e) => return Ok(Err(e)),
    };
    let target = match read_timespec_duration(caller, mem, req_ptr) {
        Ok(d) => d,
        Err(e) => return Ok(Err(e)),
    };
    let deadline = compute_abs_deadline(caller.data(), clk_id == 0, target);
    while Instant::now() < deadline {
        if check_and_deliver_signals(caller, true, true)? {
            return Ok(Err(Errno::Eintr));
        }
        caller.data_mut().set_active_wait(WaitReason::Sleep(deadline));
        caller.suspend_fiber()?;
    }
    Ok(Ok(0))
}

fn guest_read_u32(caller: &Caller<'_, StoreState>, mem: Memory, addr: u64) -> Result<u32, Errno> {
    let raw = guest_read(caller, mem, addr, 4)?;
    let arr: [u8; 4] = raw.get(..4).and_then(|s| s.try_into().ok()).ok_or(Errno::Efault)?;
    Ok(u32::from_le_bytes(arr))
}

#[allow(clippy::too_many_lines)]
fn sys_futex(
    caller: &mut Caller<'_, StoreState>,
    uaddr: u64,
    op_i32: i32,
    val_i32: i32,
    timeout_or_val2: u64,
    uaddr2: u64,
    val3_i32: i32,
) -> wasmtime::Result<Result<i64, Errno>> {
    if (uaddr & 3) != 0 {
        return Ok(Err(Errno::Einval));
    }
    let (mem, mem_id) = match caller.data().active_proc() {
        Ok(p) => (p.memory, p.mem_id),
        Err(e) => return Ok(Err(e)),
    };
    let op = u32::from_ne_bytes(op_i32.to_ne_bytes());
    let val = u32::from_ne_bytes(val_i32.to_ne_bytes());
    let val3 = u32::from_ne_bytes(val3_i32.to_ne_bytes());
    let realtime = (op & FUTEX_CLOCK_REALTIME) != 0;
    let cmd = op & !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
    let key: FutexKey = (mem_id, uaddr);

    match cmd {
        FUTEX_WAIT | FUTEX_WAIT_BITSET => {
            let bitset = if cmd == FUTEX_WAIT { u32::MAX } else { val3 };
            if bitset == 0 || (realtime && cmd == FUTEX_WAIT) {
                return Ok(Err(Errno::Einval));
            }
            let cur = match guest_read_u32(caller, mem, uaddr) {
                Ok(v) => v,
                Err(e) => return Ok(Err(e)),
            };
            if cur != val {
                return Ok(Err(Errno::Eagain));
            }
            let deadline = if timeout_or_val2 == 0 {
                None
            } else {
                let dur = match read_timespec_duration(caller, mem, timeout_or_val2) {
                    Ok(d) => d,
                    Err(e) => return Ok(Err(e)),
                };
                if cmd == FUTEX_WAIT {
                    Some(Instant::now().checked_add(dur).unwrap_or_else(Instant::now))
                } else {
                    Some(compute_abs_deadline(caller.data(), realtime, dur))
                }
            };
            if let Some(dl) = deadline {
                if Instant::now() >= dl {
                    return Ok(Err(Errno::Etimedout));
                }
            }

            let my_tid = caller.data().current_tid;
            caller.data_mut().futex_waiters.push_back(FutexWaiter {
                tid: my_tid,
                key,
                bitset,
            });

            loop {
                let cur_key = caller
                    .data()
                    .futex_waiters
                    .iter()
                    .find(|w| w.tid == my_tid)
                    .map(|w| w.key);
                let Some(wait_key) = cur_key else {
                    // Woken explicitly by `FUTEX_WAKE` / `clear_child_tid`!
                    return Ok(Ok(0));
                };
                if check_and_deliver_signals(caller, true, true)? {
                    caller.data_mut().futex_waiters.retain(|w| w.tid != my_tid);
                    return Ok(Err(Errno::Eintr));
                }
                if deadline.is_some_and(|dl| Instant::now() >= dl) {
                    caller.data_mut().futex_waiters.retain(|w| w.tid != my_tid);
                    return Ok(Err(Errno::Etimedout));
                }
                caller.data_mut().set_active_wait(WaitReason::Futex {
                    key: wait_key,
                    deadline,
                });
                if let Err(err) = caller.suspend_fiber() {
                    caller.data_mut().futex_waiters.retain(|w| w.tid != my_tid);
                    return Err(err);
                }
            }
        }
        FUTEX_WAKE | FUTEX_WAKE_BITSET => {
            let bitset = if cmd == FUTEX_WAKE { u32::MAX } else { val3 };
            if bitset == 0 {
                return Ok(Err(Errno::Einval));
            }
            let woken = caller.data_mut().futex_wake(key, bitset, val);
            Ok(Ok(i64::from(woken)))
        }
        FUTEX_REQUEUE | FUTEX_CMP_REQUEUE => {
            if (uaddr2 & 3) != 0 {
                return Ok(Err(Errno::Einval));
            }
            if cmd == FUTEX_CMP_REQUEUE {
                let cur = match guest_read_u32(caller, mem, uaddr) {
                    Ok(v) => v,
                    Err(e) => return Ok(Err(e)),
                };
                if cur != val3 {
                    return Ok(Err(Errno::Eagain));
                }
            }
            let max_requeue = u32::try_from(timeout_or_val2 & 0xffff_ffff).unwrap_or(0);
            let target_key: FutexKey = (mem_id, uaddr2);
            let woken = caller.data_mut().futex_wake(key, u32::MAX, val);
            let moved = caller.data_mut().futex_requeue(key, target_key, max_requeue);
            let ret = if cmd == FUTEX_CMP_REQUEUE {
                woken.saturating_add(moved)
            } else {
                woken
            };
            Ok(Ok(i64::from(ret)))
        }
        FUTEX_WAKE_OP => {
            if (uaddr2 & 3) != 0 {
                return Ok(Err(Errno::Einval));
            }
            let old = match guest_read_u32(caller, mem, uaddr2) {
                Ok(v) => v,
                Err(e) => return Ok(Err(e)),
            };
            let mut oparg = (val3 >> 12) & 0xfff;
            if ((val3 >> 28) & 8) != 0 {
                oparg = 1_u32.checked_shl(oparg).unwrap_or(0);
            }
            let new_val = match (val3 >> 28) & 7 {
                0 => oparg,
                1 => old.wrapping_add(oparg),
                2 => old | oparg,
                3 => old & !oparg,
                4 => old ^ oparg,
                _ => return Ok(Err(Errno::Enosys)),
            };
            if let Err(e) = guest_write(caller, mem, uaddr2, &new_val.to_le_bytes()) {
                return Ok(Err(e));
            }
            let cmparg = val3 & 0xfff;
            let old_s = i32::from_ne_bytes(old.to_ne_bytes());
            let cmp_s = i32::from_ne_bytes(cmparg.to_ne_bytes());
            let hit = match (val3 >> 24) & 0xf {
                0 => old == cmparg,
                1 => old != cmparg,
                2 => old_s < cmp_s,
                3 => old_s <= cmp_s,
                4 => old_s > cmp_s,
                5 => old_s >= cmp_s,
                _ => return Ok(Err(Errno::Enosys)),
            };
            let val2 = u32::try_from(timeout_or_val2 & 0xffff_ffff).unwrap_or(0);
            let target_key: FutexKey = (mem_id, uaddr2);
            let mut woken = caller.data_mut().futex_wake(key, u32::MAX, val);
            if hit {
                woken = woken.saturating_add(caller.data_mut().futex_wake(target_key, u32::MAX, val2));
            }
            Ok(Ok(i64::from(woken)))
        }
        _ => Ok(Err(Errno::Enosys)),
    }
}

fn sys_set_robust_list(caller: &mut Caller<'_, StoreState>, head: u64, len: u64) -> Result<i64, Errno> {
    if len != 24 {
        return Err(Errno::Einval);
    }
    caller.data_mut().active_thread_mut()?.robust_list_head = head;
    Ok(0)
}

fn sys_get_robust_list(
    caller: &mut Caller<'_, StoreState>,
    pid: i32,
    head_ptr: u64,
    len_ptr: u64,
) -> Result<i64, Errno> {
    if pid < 0 {
        return Err(Errno::Einval);
    }
    let target_tid = if pid == 0 {
        caller.data().current_tid
    } else {
        pid
    };
    let head = caller
        .data()
        .threads
        .get(&target_tid)
        .map(|t| t.robust_list_head)
        .ok_or(Errno::Esrch)?;
    let mem = caller.data().active_proc()?.memory;
    if head_ptr != 0 {
        guest_write(caller, mem, head_ptr, &head.to_le_bytes())?;
    }
    if len_ptr != 0 {
        guest_write(caller, mem, len_ptr, &24_u64.to_le_bytes())?;
    }
    Ok(0)
}

fn sys_tkill(
    caller: &mut Caller<'_, StoreState>,
    tgid_opt: Option<i32>,
    tid: i32,
    sig: i32,
) -> Result<i64, Errno> {
    if tid <= 0 || !(0..=64).contains(&sig) || tgid_opt.is_some_and(|tg| tg <= 0) {
        return Err(Errno::Einval);
    }
    let thread_pid = caller
        .data()
        .threads
        .get(&tid)
        .map(|t| t.pid)
        .ok_or(Errno::Esrch)?;
    if let Some(tgid) = tgid_opt {
        if thread_pid != tgid {
            return Err(Errno::Esrch);
        }
    }
    let sig_u8 = u8::try_from(sig).unwrap_or(0);
    if sig_u8 != 0 {
        let s = caller.data_mut();
        let sender = s.current_pid;
        s.send_signal_to_tid(tid, sig_u8);
        s.sig2
            .note_sent(signals_v2::Target::Thread(tid), sig_u8, true, sender);
    }
    Ok(0)
}

fn sys_sched_getparam(caller: &mut Caller<'_, StoreState>, pid: i32, param_ptr: u64) -> Result<i64, Errno> {
    if pid < 0 || param_ptr == 0 {
        return Err(Errno::Einval);
    }
    if pid > 0
        && !caller.data().processes.contains_key(&pid)
        && !caller.data().threads.contains_key(&pid)
    {
        return Err(Errno::Esrch);
    }
    let mem = caller.data().active_proc()?.memory;
    guest_write(caller, mem, param_ptr, &0_i32.to_le_bytes())?;
    Ok(0)
}

fn sys_sched_getaffinity(
    caller: &mut Caller<'_, StoreState>,
    pid: i32,
    cpusetsize: u64,
    mask_ptr: u64,
) -> Result<i64, Errno> {
    if pid < 0 || cpusetsize < 8 {
        return Err(Errno::Einval);
    }
    if pid > 0
        && !caller.data().processes.contains_key(&pid)
        && !caller.data().threads.contains_key(&pid)
    {
        return Err(Errno::Esrch);
    }
    let mem = caller.data().active_proc()?.memory;
    // Report 1 online logical vCPU (bit 0 = 1) matching our `1 OS = 1 vCPU = 1 Store` architecture.
    guest_write(caller, mem, mask_ptr, &1_u64.to_le_bytes())?;
    Ok(8)
}

fn sys_sched_rr_get_interval(caller: &mut Caller<'_, StoreState>, tp_ptr: u64) -> Result<i64, Errno> {
    if tp_ptr != 0 {
        let mem = caller.data().active_proc()?.memory;
        let mut ts = [0_u8; 16];
        if let Some(s) = ts.get_mut(8..16) {
            s.copy_from_slice(&2_000_000_i64.to_le_bytes());
        }
        guest_write(caller, mem, tp_ptr, &ts)?;
    }
    Ok(0)
}

fn sys_getcpu(caller: &mut Caller<'_, StoreState>, cpu_ptr: u64, node_ptr: u64) -> Result<i64, Errno> {
    let mem = caller.data().active_proc()?.memory;
    if cpu_ptr != 0 {
        guest_write(caller, mem, cpu_ptr, &0_u32.to_le_bytes())?;
    }
    if node_ptr != 0 {
        guest_write(caller, mem, node_ptr, &0_u32.to_le_bytes())?;
    }
    Ok(0)
}

fn sys_kill(caller: &mut Caller<'_, StoreState>, pid: i32, sig: i32) -> Result<i64, Errno> {
    if !(0..=64).contains(&sig) {
        return Err(Errno::Einval);
    }
    let sig_u8 = u8::try_from(sig).unwrap_or(0);
    let cur_pid = caller.data().current_pid;
    let cur_pgid = caller.data().active_proc()?.pgid;

    if pid > 0 {
        if !caller.data().processes.contains_key(&pid) && !caller.data().zombies.contains_key(&pid) {
            return Err(Errno::Esrch);
        }
        if sig_u8 != 0 {
            let s = caller.data_mut();
            s.send_signal_to_pid(pid, sig_u8);
            s.sig2
                .note_sent(signals_v2::Target::Process(pid), sig_u8, false, cur_pid);
        }
    } else if pid == 0 {
        if sig_u8 != 0 {
            caller.data_mut().send_signal_to_pgid(cur_pgid, sig_u8);
        }
    } else if pid == -1 {
        let targets: Vec<i32> = caller
            .data()
            .processes
            .keys()
            .copied()
            .filter(|&p| p > 1 && p != cur_pid)
            .collect();
        for t in targets {
            if sig_u8 != 0 {
                caller.data_mut().send_signal_to_pid(t, sig_u8);
            }
        }
    } else {
        let pgid = pid.saturating_neg();
        let any = caller.data().processes.values().any(|p| p.pgid == pgid);
        if !any {
            return Err(Errno::Esrch);
        }
        if sig_u8 != 0 {
            caller.data_mut().send_signal_to_pgid(pgid, sig_u8);
        }
    }
    Ok(0)
}

fn sys_rt_sigaction(
    caller: &mut Caller<'_, StoreState>,
    sig: i32,
    act_ptr: u64,
    oact_ptr: u64,
    sigsetsize: u64,
) -> Result<i64, Errno> {
    if sigsetsize != 8 || !(1..=64).contains(&sig) {
        return Err(Errno::Einval);
    }
    let sig_u8 = u8::try_from(sig).map_err(|_| Errno::Einval)?;
    let mem = caller.data().active_proc()?.memory;
    if oact_ptr != 0 {
        let old = caller
            .data()
            .active_proc()?
            .sig_actions
            .get(sig_u8)
            .ok_or(Errno::Einval)?;
        guest_write(caller, mem, oact_ptr, &old.encode())?;
    }
    if act_ptr != 0 {
        let raw = guest_read(caller, mem, act_ptr, 32)?;
        let decoded = KSigAction::decode(&raw)?;
        caller
            .data_mut()
            .active_proc_mut()?
            .sig_actions
            .set(sig_u8, decoded)?;
    }
    Ok(0)
}

fn sys_rt_sigprocmask(
    caller: &mut Caller<'_, StoreState>,
    how: i32,
    set_ptr: u64,
    oset_ptr: u64,
    sigsetsize: u64,
) -> Result<i64, Errno> {
    if sigsetsize != 8 {
        return Err(Errno::Einval);
    }
    let mem = caller.data().active_proc()?.memory;
    if oset_ptr != 0 {
        let cur = caller.data().active_thread()?.sig_blocked;
        guest_write(caller, mem, oset_ptr, &cur.to_le_bytes())?;
    }
    if set_ptr != 0 {
        let raw = guest_read(caller, mem, set_ptr, 8)?;
        let set_val = u64::from_le_bytes(
            raw.get(..8)
                .and_then(|s| s.try_into().ok())
                .ok_or(Errno::Efault)?,
        );
        let t = caller.data_mut().active_thread_mut()?;
        apply_sigprocmask(&mut t.sig_blocked, how, set_val)?;
    }
    Ok(0)
}

fn sys_rt_sigpending(caller: &mut Caller<'_, StoreState>, set_ptr: u64, sigsetsize: u64) -> Result<i64, Errno> {
    if sigsetsize != 8 {
        return Err(Errno::Einval);
    }
    let (mem, pending) = {
        let p = caller.data().active_proc()?;
        let t = caller.data().active_thread()?;
        (p.memory, (p.sig_pending | t.sig_pending) & t.sig_blocked)
    };
    guest_write(caller, mem, set_ptr, &pending.to_le_bytes())?;
    Ok(0)
}

fn sys_rt_sigsuspend(
    caller: &mut Caller<'_, StoreState>,
    mask_ptr: u64,
    sigsetsize: u64,
) -> wasmtime::Result<Result<i64, Errno>> {
    if sigsetsize != 8 {
        return Ok(Err(Errno::Einval));
    }
    let mem = match caller.data().active_proc() {
        Ok(p) => p.memory,
        Err(e) => return Ok(Err(e)),
    };
    let raw = match guest_read(caller, mem, mask_ptr, 8) {
        Ok(r) => r,
        Err(e) => return Ok(Err(e)),
    };
    let Some(new_mask) = raw
        .get(..8)
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .map(u64::from_le_bytes)
    else {
        return Ok(Err(Errno::Efault));
    };
    let sanitized = new_mask & !(sig_bit(SIGKILL) | sig_bit(SIGSTOP));
    let saved_blocked = match caller.data_mut().active_thread_mut() {
        Ok(t) => {
            let old = t.sig_blocked;
            t.sig_blocked = sanitized;
            old
        }
        Err(e) => return Ok(Err(e)),
    };

    loop {
        if check_and_deliver_signals(caller, true, true)? {
            // ABI v2: the handler has not run yet. It runs under the temporary mask, and
            // `rt_sigreturn` restores the original one from the frame.
            signals_v2::stash_suspend_mask(caller, saved_blocked);
            return Ok(Err(Errno::Eintr));
        }
        caller.data_mut().set_active_wait(WaitReason::WaitChild);
        if let Err(err) = caller.suspend_fiber() {
            if let Ok(t) = caller.data_mut().active_thread_mut() {
                t.sig_blocked = saved_blocked;
            }
            return Err(err);
        }
    }
}

fn sys_getresugid(
    caller: &mut Caller<'_, StoreState>,
    r_ptr: u64,
    e_ptr: u64,
    s_ptr: u64,
) -> Result<i64, Errno> {
    let mem = caller.data().active_proc()?.memory;
    for ptr in [r_ptr, e_ptr, s_ptr] {
        if ptr != 0 {
            guest_write(caller, mem, ptr, &0_u32.to_le_bytes())?;
        }
    }
    Ok(0)
}

fn sys_times(caller: &mut Caller<'_, StoreState>, tms_ptr: u64) -> Result<i64, Errno> {
    let elapsed_ms = caller.data().boot_instant.elapsed().as_millis();
    let ticks = i64::try_from(elapsed_ms / 10).unwrap_or(0);
    if tms_ptr != 0 {
        let mem = caller.data().active_proc()?.memory;
        let mut buf = [0_u8; 32];
        if let Some(s) = buf.get_mut(0..8) {
            s.copy_from_slice(&ticks.to_le_bytes());
        }
        guest_write(caller, mem, tms_ptr, &buf)?;
    }
    Ok(ticks.saturating_add(100_000))
}

fn sys_prlimit64(caller: &mut Caller<'_, StoreState>, resource: i32, old_ptr: u64) -> Result<i64, Errno> {
    if old_ptr == 0 {
        return Ok(0);
    }
    let mem = caller.data().active_proc()?.memory;
    let mem_lim = caller.data().budget.limit();
    // Standard Linux `RLIMIT_*`: 3 = STACK, 7 = NOFILE, others = RLIM_INFINITY (`u64::MAX`).
    let (cur, max) = match resource {
        3 => (8 << 20, 16 << 20),
        7 => (1024_u64, 1024_u64),
        9 | 5 => (mem_lim, mem_lim),
        _ => (u64::MAX, u64::MAX),
    };
    let mut rlim = [0_u8; 16];
    if let Some(s) = rlim.get_mut(0..8) {
        s.copy_from_slice(&cur.to_le_bytes());
    }
    if let Some(s) = rlim.get_mut(8..16) {
        s.copy_from_slice(&max.to_le_bytes());
    }
    guest_write(caller, mem, old_ptr, &rlim)?;
    Ok(0)
}

fn sys_getrusage(caller: &mut Caller<'_, StoreState>, usage_ptr: u64) -> Result<i64, Errno> {
    if usage_ptr == 0 {
        return Ok(0);
    }
    let elapsed = caller.data().boot_instant.elapsed();
    let mem = caller.data().active_proc()?.memory;
    let mut buf = [0_u8; 144];
    let secs = i64::try_from(elapsed.as_secs()).unwrap_or(0);
    let usecs = i64::from(elapsed.subsec_micros());
    if let Some(s) = buf.get_mut(0..8) {
        s.copy_from_slice(&secs.to_le_bytes());
    }
    if let Some(s) = buf.get_mut(8..16) {
        s.copy_from_slice(&usecs.to_le_bytes());
    }
    guest_write(caller, mem, usage_ptr, &buf)?;
    Ok(0)
}

fn sys_setitimer(caller: &mut Caller<'_, StoreState>, ovalue_ptr: u64) -> Result<i64, Errno> {
    if ovalue_ptr != 0 {
        let mem = caller.data().active_proc()?.memory;
        guest_write(caller, mem, ovalue_ptr, &[0_u8; 32])?;
    }
    Ok(0)
}

// ============================================================================
// Socket, Epoll (`WaitQueue` + `ready_list`), and EventFd Syscall Handlers
// ============================================================================

fn lookup_socket_fd(state: &StoreState, fd: i32) -> Result<(u64, bool), Errno> {
    let p = state.active_proc()?;
    let entry = p.fds.get(&fd).ok_or(Errno::Ebadf)?;
    let ofd = state.open_files.get(&entry.ofd_id).ok_or(Errno::Ebadf)?;
    match ofd.kind {
        OpenFileKind::Socket(sock_id) => Ok((sock_id, (ofd.status_flags & O_NONBLOCK) != 0)),
        _ => Err(Errno::Enotsock),
    }
}

fn write_sockaddr_out(
    caller: &mut Caller<'_, StoreState>,
    mem: Memory,
    addr_ptr: u64,
    addrlen_ptr: u64,
    encoded: &[u8],
) -> Result<(), Errno> {
    if addrlen_ptr == 0 {
        return Ok(());
    }
    let raw_len = guest_read(caller, mem, addrlen_ptr, 4)?;
    let max_len = raw_len
        .get(..4)
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map_or(0, u32::from_le_bytes);
    if addr_ptr != 0 && max_len > 0 {
        let take = usize::try_from(max_len).unwrap_or(0).min(encoded.len());
        if let Some(slice) = encoded.get(..take) {
            guest_write(caller, mem, addr_ptr, slice)?;
        }
    }
    let actual_len = u32::try_from(encoded.len()).unwrap_or(0);
    guest_write(caller, mem, addrlen_ptr, &actual_len.to_le_bytes())
}

fn sys_eventfd2(caller: &mut Caller<'_, StoreState>, initval: i32, flags: i32) -> Result<i64, Errno> {
    let init_u32 = u32::try_from(initval.max(0)).unwrap_or(0);
    let cloexec = (flags & O_CLOEXEC) != 0;
    let status = if (flags & O_NONBLOCK) != 0 {
        O_RDWR | O_NONBLOCK
    } else {
        O_RDWR
    };
    let state = caller.data_mut();
    let efd_id = state.net.create_eventfd(init_u32, (flags & EFD_SEMAPHORE) != 0);
    let ofd_id = state.alloc_ofd(OpenFileKind::EventFd(efd_id), status);
    let p = state.active_proc_mut()?;
    let fd = alloc_lowest_fd(&p.fds, 0)?;
    p.fds.insert(fd, FdEntry { ofd_id, cloexec });
    Ok(i64::from(fd))
}

fn sys_epoll_create1(caller: &mut Caller<'_, StoreState>, flags: i32) -> Result<i64, Errno> {
    if (flags & !O_CLOEXEC) != 0 {
        return Err(Errno::Einval);
    }
    let cloexec = (flags & O_CLOEXEC) != 0;
    let state = caller.data_mut();
    let ep_id = state.net.create_epoll();
    let ofd_id = state.alloc_ofd(OpenFileKind::Epoll(ep_id), O_RDWR);
    let p = state.active_proc_mut()?;
    let fd = alloc_lowest_fd(&p.fds, 0)?;
    p.fds.insert(fd, FdEntry { ofd_id, cloexec });
    Ok(i64::from(fd))
}

fn sys_epoll_ctl(
    caller: &mut Caller<'_, StoreState>,
    epfd: i32,
    op: i32,
    fd: i32,
    event_ptr: u64,
) -> Result<i64, Errno> {
    if epfd == fd {
        return Err(Errno::Einval);
    }
    let (mem, ep_id, target_ofd_id, target_wq, target_kind) = {
        let s = caller.data();
        let p = s.active_proc()?;
        let ep_entry = p.fds.get(&epfd).ok_or(Errno::Ebadf)?;
        let ep_ofd = s.open_files.get(&ep_entry.ofd_id).ok_or(Errno::Ebadf)?;
        let OpenFileKind::Epoll(ep_id) = ep_ofd.kind else {
            return Err(Errno::Einval);
        };
        let t_entry = p.fds.get(&fd).ok_or(Errno::Ebadf)?;
        let t_ofd = s.open_files.get(&t_entry.ofd_id).ok_or(Errno::Ebadf)?;
        if matches!(t_ofd.kind, OpenFileKind::VfsFile { .. }) {
            return Err(Errno::Eperm);
        }
        (p.memory, ep_id, t_entry.ofd_id, t_ofd.wq.clone(), t_ofd.kind.clone())
    };

    let key = (fd, target_ofd_id);
    if op == EPOLL_CTL_DEL {
        let ep = caller.data_mut().net.epolls.get_mut(&ep_id).ok_or(Errno::Ebadf)?;
        let removed = ep.regs.remove(&key).ok_or(Errno::Enoent)?;
        removed.wait_queue.unsubscribe(ep_id, key);
        return Ok(0);
    }

    if op != EPOLL_CTL_ADD && op != EPOLL_CTL_MOD {
        return Err(Errno::Einval);
    }
    // 16-byte `struct epoll_event { uint32_t events; uint32_t __pad; uint64_t data; }` on `wasm64`!
    let raw = guest_read(caller, mem, event_ptr, 16)?;
    let events = raw
        .get(0..4)
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map_or(0, u32::from_le_bytes);
    let data = raw
        .get(8..16)
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .map_or(0, u64::from_le_bytes);

    if let OpenFileKind::Socket(sid) = target_kind {
        caller.data().net.arm_socket_notifiers(sid);
    }

    let ep = caller.data_mut().net.epolls.get_mut(&ep_id).ok_or(Errno::Ebadf)?;
    if op == EPOLL_CTL_ADD && ep.regs.contains_key(&key) {
        return Err(Errno::Eexist);
    }
    if op == EPOLL_CTL_MOD && !ep.regs.contains_key(&key) {
        return Err(Errno::Enoent);
    }
    let reg = EpollReg {
        events: events & !(EPOLLET | EPOLLONESHOT),
        data,
        edge_triggered: (events & EPOLLET) != 0,
        oneshot: (events & EPOLLONESHOT) != 0,
        disabled: false,
        wait_queue: target_wq.clone(),
    };
    target_wq.subscribe(ep_id, key, reg.events, Arc::clone(&ep.ready_state));
    ep.regs.insert(key, reg);
    // Immediately queue `key` on `ready_state` so already-ready descriptors fire on `epoll_wait`!
    ep.enqueue_key(key);
    Ok(0)
}

#[allow(clippy::too_many_lines)]
fn sys_epoll_pwait(
    caller: &mut Caller<'_, StoreState>,
    epfd: i32,
    events_ptr: u64,
    maxevents: i32,
    timeout_ms_opt: Option<i32>,
    timeout_ts_opt: Option<u64>,
) -> wasmtime::Result<Result<i64, Errno>> {
    if maxevents <= 0 || maxevents > (1 << 20) {
        return Ok(Err(Errno::Einval));
    }
    let max_usize = usize::try_from(maxevents).unwrap_or(0);
    let (mem, ep_id) = {
        let s = caller.data();
        let Ok(p) = s.active_proc() else {
            return Ok(Err(Errno::Esrch));
        };
        let Some(ep_entry) = p.fds.get(&epfd) else {
            return Ok(Err(Errno::Ebadf));
        };
        let Some(ep_ofd) = s.open_files.get(&ep_entry.ofd_id) else {
            return Ok(Err(Errno::Ebadf));
        };
        let OpenFileKind::Epoll(ep_id) = ep_ofd.kind else {
            return Ok(Err(Errno::Einval));
        };
        (p.memory, ep_id)
    };

    let deadline = if let Some(ms) = timeout_ms_opt {
        if ms < 0 {
            None
        } else {
            let dur = Duration::from_millis(u64::try_from(ms).unwrap_or(0));
            Some(Instant::now().checked_add(dur).unwrap_or_else(Instant::now))
        }
    } else if let Some(ts_ptr) = timeout_ts_opt {
        match read_timespec_deadline(caller, mem, ts_ptr) {
            Ok(d) => d,
            Err(e) => return Ok(Err(e)),
        }
    } else {
        None
    };

    loop {
        if check_and_deliver_signals(caller, true, false)? {
            return Ok(Err(Errno::Eintr));
        }

        // Drain up to `queue.len()` candidate keys from the O(1) `ready_state` queue!
        let ready_state_arc = match caller.data().net.epolls.get(&ep_id) {
            Some(ep) => Arc::clone(&ep.ready_state),
            None => return Ok(Err(Errno::Ebadf)),
        };
        let batch_keys: Vec<(i32, u64)> = {
            let Ok(mut rs) = ready_state_arc.lock() else {
                return Ok(Err(Errno::Eio));
            };
            let n = rs.queue.len();
            let mut popped = Vec::with_capacity(n);
            for _ in 0..n {
                if let Some(k) = rs.queue.pop_front() {
                    rs.queued_set.insert(k, false);
                    popped.push(k);
                }
            }
            popped
        };

        let mut out_bytes = Vec::new();
        let mut emitted = 0_usize;
        let mut requeue_keys = Vec::new();

        for (idx, &key) in batch_keys.iter().enumerate() {
            if emitted >= max_usize {
                // Preserve unconsumed ready keys (`EPOLLET` safety when `maxevents` is small!).
                if let Some(rest) = batch_keys.get(idx..) {
                    requeue_keys.extend_from_slice(rest);
                }
                break;
            }
            let live_ev = poll_ofd_events(caller.data(), key.1);
            if let Some(ep) = caller.data_mut().net.epolls.get_mut(&ep_id) {
                if let Some(reg) = ep.regs.get_mut(&key) {
                    if reg.disabled {
                        continue;
                    }
                    let rev = live_ev & (reg.events | POLLERR | POLLHUP);
                    if rev != 0 {
                        out_bytes.extend_from_slice(&rev.to_le_bytes());
                        out_bytes.extend_from_slice(&0_u32.to_le_bytes());
                        out_bytes.extend_from_slice(&reg.data.to_le_bytes());
                        emitted = emitted.saturating_add(1);
                        if reg.oneshot {
                            reg.disabled = true;
                        } else if !reg.edge_triggered {
                            requeue_keys.push(key);
                        }
                    }
                }
            }
        }

        if !requeue_keys.is_empty() {
            if let Ok(mut rs) = ready_state_arc.lock() {
                for k in requeue_keys {
                    if !rs.queued_set.get(&k).copied().unwrap_or(false) {
                        rs.queued_set.insert(k, true);
                        rs.queue.push_back(k);
                    }
                }
            }
        }

        if emitted > 0 || deadline.is_some_and(|dl| Instant::now() >= dl) {
            if !out_bytes.is_empty() {
                let mem = match caller.data().active_proc() {
                    Ok(p) => p.memory,
                    Err(e) => return Ok(Err(e)),
                };
                if let Err(e) = guest_write(caller, mem, events_ptr, &out_bytes) {
                    return Ok(Err(e));
                }
            }
            return Ok(Ok(i64::try_from(emitted).unwrap_or(0)));
        }

        caller.data_mut().set_active_wait(WaitReason::Poll { deadline });
        caller.suspend_fiber()?;
    }
}

fn sys_socket(
    caller: &mut Caller<'_, StoreState>,
    domain: i32,
    sock_type: i32,
    protocol: i32,
) -> Result<i64, Errno> {
    let state = caller.data_mut();
    let (sock_id, nonblock, cloexec) = state.net.create_socket(domain, sock_type, protocol)?;
    let status = if nonblock { O_RDWR | O_NONBLOCK } else { O_RDWR };
    let ofd_id = state.alloc_ofd(OpenFileKind::Socket(sock_id), status);
    let p = state.active_proc_mut()?;
    let fd = alloc_lowest_fd(&p.fds, 0)?;
    p.fds.insert(fd, FdEntry { ofd_id, cloexec });
    Ok(i64::from(fd))
}

fn sys_socketpair(
    caller: &mut Caller<'_, StoreState>,
    domain: i32,
    sock_type: i32,
    protocol: i32,
    sv_ptr: u64,
) -> Result<i64, Errno> {
    let (mem, fd_a, fd_b) = {
        let state = caller.data_mut();
        let (id_a, id_b, nonblock, cloexec) =
            state.net.create_socketpair(domain, sock_type, protocol)?;
        let status = if nonblock { O_RDWR | O_NONBLOCK } else { O_RDWR };
        let ofd_a = state.alloc_ofd(OpenFileKind::Socket(id_a), status);
        let ofd_b = state.alloc_ofd(OpenFileKind::Socket(id_b), status);
        let p = state.active_proc_mut()?;
        let fd_a = alloc_lowest_fd(&p.fds, 0)?;
        p.fds.insert(fd_a, FdEntry { ofd_id: ofd_a, cloexec });
        let fd_b = alloc_lowest_fd(&p.fds, 0)?;
        p.fds.insert(fd_b, FdEntry { ofd_id: ofd_b, cloexec });
        (p.memory, fd_a, fd_b)
    };
    let mut pair = [0_u8; 8];
    if let Some(s) = pair.get_mut(0..4) {
        s.copy_from_slice(&fd_a.to_le_bytes());
    }
    if let Some(s) = pair.get_mut(4..8) {
        s.copy_from_slice(&fd_b.to_le_bytes());
    }
    guest_write(caller, mem, sv_ptr, &pair)?;
    Ok(0)
}

fn sys_bind(caller: &mut Caller<'_, StoreState>, fd: i32, addr_ptr: u64, addrlen: i32) -> Result<i64, Errno> {
    if !(2..=128).contains(&addrlen) {
        return Err(Errno::Einval);
    }
    let (mem, cwd, umask, sock_id) = {
        let s = caller.data();
        let (sock_id, _) = lookup_socket_fd(s, fd)?;
        let p = s.active_proc()?;
        (p.memory, p.cwd.clone(), p.umask, sock_id)
    };
    let raw = guest_read(caller, mem, addr_ptr, u64::try_from(addrlen).unwrap_or(0))?;
    let parsed = GuestSockAddr::decode(&raw, &cwd)?;
    if let GuestSockAddr::UnixPath(ref p) = parsed {
        caller.data_mut().vfs.create_unix_socket(p, 0o777 & !umask)?;
    }
    let _ = caller.data_mut().net.bind_socket(sock_id, parsed)?;
    Ok(0)
}

fn sys_listen(caller: &mut Caller<'_, StoreState>, fd: i32, _backlog: i32) -> Result<i64, Errno> {
    let (sock_id, _) = lookup_socket_fd(caller.data(), fd)?;
    caller.data_mut().net.listen_socket(sock_id)?;
    Ok(0)
}

fn sys_accept4(
    caller: &mut Caller<'_, StoreState>,
    fd: i32,
    addr_ptr: u64,
    addrlen_ptr: u64,
    flags: i32,
) -> wasmtime::Result<Result<i64, Errno>> {
    loop {
        if check_and_deliver_signals(caller, true, false)? {
            return Ok(Err(Errno::Eintr));
        }
        let (sock_id, listener_nonblock, sock_family) = {
            let s = caller.data();
            let (sid, nb) = match lookup_socket_fd(s, fd) {
                Ok(v) => v,
                Err(e) => return Ok(Err(e)),
            };
            let fam = s.net.sockets.get(&sid).map_or(2, |e| e.domain);
            (sid, nb, fam)
        };

        match caller.data_mut().net.try_accept(sock_id, flags) {
            Ok(Some((new_sock_id, peer_addr, child_nb, child_cloexec))) => {
                let (mem, new_fd) = {
                    let state = caller.data_mut();
                    let status = if child_nb { O_RDWR | O_NONBLOCK } else { O_RDWR };
                    let ofd_id = state.alloc_ofd(OpenFileKind::Socket(new_sock_id), status);
                    let p = match state.active_proc_mut() {
                        Ok(p) => p,
                        Err(e) => return Ok(Err(e)),
                    };
                    let new_fd = match alloc_lowest_fd(&p.fds, 0) {
                        Ok(f) => f,
                        Err(e) => return Ok(Err(e)),
                    };
                    p.fds.insert(
                        new_fd,
                        FdEntry {
                            ofd_id,
                            cloexec: child_cloexec,
                        },
                    );
                    (p.memory, new_fd)
                };
                if addr_ptr != 0 && addrlen_ptr != 0 {
                    let encoded = peer_addr.encode_for_family(sock_family);
                    if let Err(e) = write_sockaddr_out(caller, mem, addr_ptr, addrlen_ptr, &encoded) {
                        return Ok(Err(e));
                    }
                }
                return Ok(Ok(i64::from(new_fd)));
            }
            Ok(None) => {
                if listener_nonblock {
                    return Ok(Err(Errno::Eagain));
                }
                caller.data_mut().set_active_wait(WaitReason::NetIo);
                caller.suspend_fiber()?;
            }
            Err(e) => return Ok(Err(e)),
        }
    }
}

fn sys_connect(
    caller: &mut Caller<'_, StoreState>,
    fd: i32,
    addr_ptr: u64,
    addrlen: i32,
) -> wasmtime::Result<Result<i64, Errno>> {
    if !(2..=128).contains(&addrlen) {
        return Ok(Err(Errno::Einval));
    }
    let (mem, cwd, sock_id, nonblock) = {
        let s = caller.data();
        let (sid, nb) = match lookup_socket_fd(s, fd) {
            Ok(v) => v,
            Err(e) => return Ok(Err(e)),
        };
        let p = match s.active_proc() {
            Ok(p) => p,
            Err(e) => return Ok(Err(e)),
        };
        (p.memory, p.cwd.clone(), sid, nb)
    };
    let raw = match guest_read(caller, mem, addr_ptr, u64::try_from(addrlen).unwrap_or(0)) {
        Ok(r) => r,
        Err(e) => return Ok(Err(e)),
    };
    let target = match GuestSockAddr::decode(&raw, &cwd) {
        Ok(t) => t,
        Err(e) => return Ok(Err(e)),
    };

    loop {
        match caller.data_mut().net.start_or_poll_connect(sock_id, &target) {
            Ok(true) => return Ok(Ok(0)),
            Ok(false) => {
                if nonblock {
                    return Ok(Err(Errno::Einprogress));
                }
                if check_and_deliver_signals(caller, true, false)? {
                    return Ok(Err(Errno::Eintr));
                }
                caller.data_mut().set_active_wait(WaitReason::NetIo);
                caller.suspend_fiber()?;
            }
            Err(e) => return Ok(Err(e)),
        }
    }
}

fn sys_getsockname(
    caller: &mut Caller<'_, StoreState>,
    fd: i32,
    addr_ptr: u64,
    addrlen_ptr: u64,
    peer: bool,
) -> Result<i64, Errno> {
    let (sock_id, _) = lookup_socket_fd(caller.data(), fd)?;
    let (fam, addr) = if peer {
        caller.data().net.getpeername(sock_id)?
    } else {
        caller.data().net.getsockname(sock_id)?
    };
    let mem = caller.data().active_proc()?.memory;
    let encoded = addr.encode_for_family(fam);
    write_sockaddr_out(caller, mem, addr_ptr, addrlen_ptr, &encoded)?;
    Ok(0)
}

#[allow(clippy::too_many_arguments)]
fn sys_sendto(
    caller: &mut Caller<'_, StoreState>,
    fd: i32,
    buf_ptr: u64,
    len: u64,
    flags: i32,
    dest_ptr: u64,
    addrlen: i32,
) -> wasmtime::Result<Result<i64, Errno>> {
    let (mem, cwd, sock_id, sock_nb) = {
        let s = caller.data();
        let (sid, nb) = match lookup_socket_fd(s, fd) {
            Ok(v) => v,
            Err(e) => return Ok(Err(e)),
        };
        let p = match s.active_proc() {
            Ok(p) => p,
            Err(e) => return Ok(Err(e)),
        };
        (p.memory, p.cwd.clone(), sid, nb)
    };
    let payload = match guest_read(caller, mem, buf_ptr, len) {
        Ok(b) => b,
        Err(e) => return Ok(Err(e)),
    };
    let dest_opt = if dest_ptr != 0 && addrlen >= 2 {
        let raw = match guest_read(caller, mem, dest_ptr, u64::try_from(addrlen.min(128)).unwrap_or(0)) {
            Ok(r) => r,
            Err(e) => return Ok(Err(e)),
        };
        match GuestSockAddr::decode(&raw, &cwd) {
            Ok(d) => Some(d),
            Err(e) => return Ok(Err(e)),
        }
    } else {
        None
    };

    let nonblock = sock_nb || (flags & MSG_DONTWAIT) != 0;
    let nosignal = (flags & MSG_NOSIGNAL) != 0;
    let mut sent_total = 0_usize;

    loop {
        if check_and_deliver_signals(caller, true, false)? {
            if sent_total > 0 {
                return Ok(Ok(i64::try_from(sent_total).unwrap_or(0)));
            }
            return Ok(Err(Errno::Eintr));
        }
        let rem = payload.get(sent_total..).unwrap_or(&[]);
        match caller
            .data_mut()
            .net
            .try_send_socket(sock_id, rem, dest_opt.clone(), Vec::new())
        {
            Ok(Some(n)) => {
                sent_total = sent_total.saturating_add(n);
                if sent_total >= payload.len() || dest_opt.is_some() || nonblock {
                    return Ok(Ok(i64::try_from(sent_total).unwrap_or(0)));
                }
            }
            Ok(None) => {
                if sent_total > 0 {
                    return Ok(Ok(i64::try_from(sent_total).unwrap_or(0)));
                }
                if nonblock {
                    return Ok(Err(Errno::Eagain));
                }
                caller.data_mut().set_active_wait(WaitReason::NetIo);
                caller.suspend_fiber()?;
            }
            Err(Errno::Epipe) => {
                if !nosignal {
                    let cur = caller.data().current_pid;
                    caller.data_mut().send_signal_to_pid(cur, SIGPIPE);
                }
                return Ok(Err(Errno::Epipe));
            }
            Err(e) => return Ok(Err(e)),
        }
    }
}

fn sys_recvfrom(
    caller: &mut Caller<'_, StoreState>,
    fd: i32,
    buf_ptr: u64,
    len: u64,
    flags: i32,
    src_ptr: u64,
    addrlen_ptr: u64,
) -> wasmtime::Result<Result<i64, Errno>> {
    let max_len = usize::try_from(len).unwrap_or(usize::MAX).min(1 << 20);
    loop {
        if check_and_deliver_signals(caller, true, false)? {
            return Ok(Err(Errno::Eintr));
        }
        let (mem, sock_id, sock_nb, sock_family) = {
            let s = caller.data();
            let (sid, nb) = match lookup_socket_fd(s, fd) {
                Ok(v) => v,
                Err(e) => return Ok(Err(e)),
            };
            let fam = s.net.sockets.get(&sid).map_or(2, |e| e.domain);
            let p = match s.active_proc() {
                Ok(p) => p,
                Err(e) => return Ok(Err(e)),
            };
            (p.memory, sid, nb, fam)
        };
        let nonblock = sock_nb || (flags & MSG_DONTWAIT) != 0;

        match caller.data_mut().net.try_recv_socket(sock_id, max_len, flags) {
            Ok(Some((bytes, src_opt, orphaned_ofds, _truncated))) => {
                for orphan in orphaned_ofds {
                    caller.data_mut().release_ofd(orphan);
                }
                if let Err(e) = guest_write(caller, mem, buf_ptr, &bytes) {
                    return Ok(Err(e));
                }
                if src_ptr != 0 && addrlen_ptr != 0 {
                    if let Some(src) = src_opt {
                        let enc = src.encode_for_family(sock_family);
                        if let Err(e) = write_sockaddr_out(caller, mem, src_ptr, addrlen_ptr, &enc) {
                            return Ok(Err(e));
                        }
                    } else if let Err(e) = guest_write(caller, mem, addrlen_ptr, &0_u32.to_le_bytes()) {
                        return Ok(Err(e));
                    }
                }
                return Ok(Ok(i64::try_from(bytes.len()).unwrap_or(0)));
            }
            Ok(None) => {
                if nonblock {
                    return Ok(Err(Errno::Eagain));
                }
                caller.data_mut().set_active_wait(WaitReason::NetIo);
                caller.suspend_fiber()?;
            }
            Err(e) => return Ok(Err(e)),
        }
    }
}

fn sys_setsockopt(
    caller: &mut Caller<'_, StoreState>,
    fd: i32,
    level: i32,
    optname: i32,
    optval_ptr: u64,
    optlen: i32,
) -> Result<i64, Errno> {
    let (sock_id, _) = lookup_socket_fd(caller.data(), fd)?;
    let mem = caller.data().active_proc()?.memory;
    let raw = if optval_ptr != 0 && optlen > 0 {
        guest_read(caller, mem, optval_ptr, u64::try_from(optlen.min(256)).unwrap_or(0))?
    } else {
        Vec::new()
    };
    caller.data_mut().net.setsockopt(sock_id, level, optname, &raw)?;
    Ok(0)
}

fn sys_getsockopt(
    caller: &mut Caller<'_, StoreState>,
    fd: i32,
    level: i32,
    optname: i32,
    optval_ptr: u64,
    optlen_ptr: u64,
) -> Result<i64, Errno> {
    let (sock_id, _) = lookup_socket_fd(caller.data(), fd)?;
    let caller_pid = caller.data().current_pid;
    let val = caller.data().net.getsockopt(sock_id, level, optname, caller_pid)?;
    let mem = caller.data().active_proc()?.memory;
    write_sockaddr_out(caller, mem, optval_ptr, optlen_ptr, &val)?;
    Ok(0)
}

fn sys_shutdown(caller: &mut Caller<'_, StoreState>, fd: i32, how: i32) -> Result<i64, Errno> {
    let (sock_id, _) = lookup_socket_fd(caller.data(), fd)?;
    caller.data_mut().net.shutdown_socket(sock_id, how)?;
    Ok(0)
}

#[allow(clippy::too_many_lines)]
fn sys_sendmsg(
    caller: &mut Caller<'_, StoreState>,
    fd: i32,
    msg_ptr: u64,
    flags: i32,
) -> wasmtime::Result<Result<i64, Errno>> {
    // 56-byte `struct msghdr` on 64-bit musl
    let (mem, cwd, sock_id, sock_nb) = {
        let s = caller.data();
        let (sid, nb) = match lookup_socket_fd(s, fd) {
            Ok(v) => v,
            Err(e) => return Ok(Err(e)),
        };
        let p = match s.active_proc() {
            Ok(p) => p,
            Err(e) => return Ok(Err(e)),
        };
        (p.memory, p.cwd.clone(), sid, nb)
    };
    let hdr = match guest_read(caller, mem, msg_ptr, 56) {
        Ok(h) => h,
        Err(e) => return Ok(Err(e)),
    };
    let name_ptr = hdr.get(0..8).and_then(|s| <[u8; 8]>::try_from(s).ok()).map_or(0, u64::from_le_bytes);
    let namelen = hdr.get(8..12).and_then(|s| <[u8; 4]>::try_from(s).ok()).map_or(0, i32::from_le_bytes);
    let iov_ptr = hdr.get(16..24).and_then(|s| <[u8; 8]>::try_from(s).ok()).map_or(0, u64::from_le_bytes);
    let iovlen = hdr.get(24..28).and_then(|s| <[u8; 4]>::try_from(s).ok()).map_or(0, i32::from_le_bytes);
    let ctrl_ptr = hdr.get(32..40).and_then(|s| <[u8; 8]>::try_from(s).ok()).map_or(0, u64::from_le_bytes);
    let ctrllen = hdr.get(40..44).and_then(|s| <[u8; 4]>::try_from(s).ok()).map_or(0, u32::from_le_bytes);

    if !(0..=1024).contains(&iovlen) {
        return Ok(Err(Errno::Emsgsize));
    }
    let dest_opt = if name_ptr != 0 && namelen >= 2 {
        let raw = match guest_read(caller, mem, name_ptr, u64::try_from(namelen.min(128)).unwrap_or(0)) {
            Ok(r) => r,
            Err(e) => return Ok(Err(e)),
        };
        match GuestSockAddr::decode(&raw, &cwd) {
            Ok(d) => Some(d),
            Err(e) => return Ok(Err(e)),
        }
    } else {
        None
    };

    // Gather `iovec` payload
    let mut payload = Vec::new();
    let cnt = u64::try_from(iovlen).unwrap_or(0);
    for i in 0..cnt {
        let Some(ea) = iov_ptr.checked_add(i.saturating_mul(16)) else {
            return Ok(Err(Errno::Efault));
        };
        let raw = match guest_read(caller, mem, ea, 16) {
            Ok(r) => r,
            Err(e) => return Ok(Err(e)),
        };
        let base = raw.get(0..8).and_then(|s| <[u8; 8]>::try_from(s).ok()).map_or(0, u64::from_le_bytes);
        let l = raw.get(8..16).and_then(|s| <[u8; 8]>::try_from(s).ok()).map_or(0, u64::from_le_bytes);
        if l > 0 {
            let chunk = match guest_read(caller, mem, base, l) {
                Ok(c) => c,
                Err(e) => return Ok(Err(e)),
            };
            payload.extend_from_slice(&chunk);
        }
    }

    // Parse optional `SCM_RIGHTS` (`SOL_SOCKET = 1`, `SCM_RIGHTS = 1`)
    let mut rights_ofds = Vec::new();
    if ctrl_ptr != 0 && ctrllen >= 16 {
        let ctrl = match guest_read(caller, mem, ctrl_ptr, u64::from(ctrllen.min(4096))) {
            Ok(c) => c,
            Err(e) => return Ok(Err(e)),
        };
        let mut off = 0_usize;
        while off.saturating_add(16) <= ctrl.len() {
            let cmsg_len = ctrl
                .get(off..off.saturating_add(4))
                .and_then(|s| <[u8; 4]>::try_from(s).ok())
                .map_or(0, u32::from_le_bytes) as usize;
            let level = ctrl
                .get(off.saturating_add(8)..off.saturating_add(12))
                .and_then(|s| <[u8; 4]>::try_from(s).ok())
                .map_or(0, i32::from_le_bytes);
            let ctype = ctrl
                .get(off.saturating_add(12)..off.saturating_add(16))
                .and_then(|s| <[u8; 4]>::try_from(s).ok())
                .map_or(0, i32::from_le_bytes);
            if cmsg_len < 16 || off.saturating_add(cmsg_len) > ctrl.len() {
                break;
            }
            if level == SOL_SOCKET && ctype == 1 {
                let data_bytes = ctrl.get(off.saturating_add(16)..off.saturating_add(cmsg_len)).unwrap_or(&[]);
                for &arr in data_bytes.as_chunks::<4>().0 {
                    let passed_fd = i32::from_le_bytes(arr);
                    let ofd_id = match caller.data().active_proc().and_then(|p| p.fds.get(&passed_fd).ok_or(Errno::Ebadf)) {
                        Ok(e) => e.ofd_id,
                        Err(e) => {
                            for o in rights_ofds {
                                caller.data_mut().release_ofd(o);
                            }
                            return Ok(Err(e));
                        }
                    };
                    caller.data_mut().retain_ofd(ofd_id);
                    rights_ofds.push(ofd_id);
                }
            }
            let aligned = (cmsg_len.saturating_add(7)) & !7_usize;
            off = off.saturating_add(aligned);
        }
    }

    let nonblock = sock_nb || (flags & MSG_DONTWAIT) != 0;
    let nosignal = (flags & MSG_NOSIGNAL) != 0;
    loop {
        if check_and_deliver_signals(caller, true, false)? {
            for o in rights_ofds {
                caller.data_mut().release_ofd(o);
            }
            return Ok(Err(Errno::Eintr));
        }
        match caller
            .data_mut()
            .net
            .try_send_socket(sock_id, &payload, dest_opt.clone(), rights_ofds.clone())
        {
            Ok(Some(n)) => return Ok(Ok(i64::try_from(n).unwrap_or(0))),
            Ok(None) => {
                if nonblock {
                    for o in rights_ofds {
                        caller.data_mut().release_ofd(o);
                    }
                    return Ok(Err(Errno::Eagain));
                }
                caller.data_mut().set_active_wait(WaitReason::NetIo);
                caller.suspend_fiber()?;
            }
            Err(e) => {
                for o in rights_ofds {
                    caller.data_mut().release_ofd(o);
                }
                if e == Errno::Epipe && !nosignal {
                    let cur = caller.data().current_pid;
                    caller.data_mut().send_signal_to_pid(cur, SIGPIPE);
                }
                return Ok(Err(e));
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
fn sys_recvmsg(
    caller: &mut Caller<'_, StoreState>,
    fd: i32,
    msg_ptr: u64,
    flags: i32,
) -> wasmtime::Result<Result<i64, Errno>> {
    let mem = match caller.data().active_proc() {
        Ok(p) => p.memory,
        Err(e) => return Ok(Err(e)),
    };
    let hdr = match guest_read(caller, mem, msg_ptr, 56) {
        Ok(h) => h,
        Err(e) => return Ok(Err(e)),
    };
    let name_ptr = hdr.get(0..8).and_then(|s| <[u8; 8]>::try_from(s).ok()).map_or(0, u64::from_le_bytes);
    let namelen = hdr.get(8..12).and_then(|s| <[u8; 4]>::try_from(s).ok()).map_or(0, u32::from_le_bytes);
    let iov_ptr = hdr.get(16..24).and_then(|s| <[u8; 8]>::try_from(s).ok()).map_or(0, u64::from_le_bytes);
    let iovlen = hdr.get(24..28).and_then(|s| <[u8; 4]>::try_from(s).ok()).map_or(0, i32::from_le_bytes);
    let ctrl_ptr = hdr.get(32..40).and_then(|s| <[u8; 8]>::try_from(s).ok()).map_or(0, u64::from_le_bytes);
    let ctrllen = hdr.get(40..44).and_then(|s| <[u8; 4]>::try_from(s).ok()).map_or(0, u32::from_le_bytes);

    if !(0..=1024).contains(&iovlen) {
        return Ok(Err(Errno::Emsgsize));
    }
    let mut iovs = Vec::new();
    let mut total_cap = 0_usize;
    let cnt = u64::try_from(iovlen).unwrap_or(0);
    for i in 0..cnt {
        let Some(ea) = iov_ptr.checked_add(i.saturating_mul(16)) else {
            return Ok(Err(Errno::Efault));
        };
        let raw = match guest_read(caller, mem, ea, 16) {
            Ok(r) => r,
            Err(e) => return Ok(Err(e)),
        };
        let base = raw.get(0..8).and_then(|s| <[u8; 8]>::try_from(s).ok()).map_or(0, u64::from_le_bytes);
        let l = raw.get(8..16).and_then(|s| <[u8; 8]>::try_from(s).ok()).map_or(0, u64::from_le_bytes);
        let l_usize = usize::try_from(l).unwrap_or(0).min(1 << 20);
        total_cap = total_cap.saturating_add(l_usize);
        iovs.push((base, l_usize));
    }

    loop {
        if check_and_deliver_signals(caller, true, false)? {
            return Ok(Err(Errno::Eintr));
        }
        let (mem, sock_id, sock_nb, sock_family) = {
            let s = caller.data();
            let (sid, nb) = match lookup_socket_fd(s, fd) {
                Ok(v) => v,
                Err(e) => return Ok(Err(e)),
            };
            let fam = s.net.sockets.get(&sid).map_or(2, |e| e.domain);
            let p = match s.active_proc() {
                Ok(p) => p,
                Err(e) => return Ok(Err(e)),
            };
            (p.memory, sid, nb, fam)
        };
        let nonblock = sock_nb || (flags & MSG_DONTWAIT) != 0;

        match caller.data_mut().net.try_recv_socket(sock_id, total_cap, flags) {
            Ok(Some((bytes, src_opt, rights_ofds, truncated))) => {
                // Scatter `bytes` into `iovs`!
                let mut pos = 0_usize;
                for &(base, l_usize) in &iovs {
                    if pos >= bytes.len() || l_usize == 0 {
                        continue;
                    }
                    let take = (bytes.len().saturating_sub(pos)).min(l_usize);
                    if let Some(chunk) = bytes.get(pos..pos.saturating_add(take)) {
                        if let Err(e) = guest_write(caller, mem, base, chunk) {
                            return Ok(Err(e));
                        }
                    }
                    pos = pos.saturating_add(take);
                }

                // Write `msg_name` + `msg_namelen` (offset 8)
                if name_ptr != 0 && namelen > 0 {
                    if let Some(src) = src_opt {
                        let enc = src.encode_for_family(sock_family);
                        let take = usize::try_from(namelen).unwrap_or(0).min(enc.len());
                        if let Some(slice) = enc.get(..take) {
                            let _ = guest_write(caller, mem, name_ptr, slice);
                        }
                        let actual_u32 = u32::try_from(enc.len()).unwrap_or(0);
                        let _ = guest_write(caller, mem, msg_ptr.saturating_add(8), &actual_u32.to_le_bytes());
                    } else {
                        let _ = guest_write(caller, mem, msg_ptr.saturating_add(8), &0_u32.to_le_bytes());
                    }
                }

                // Write `SCM_RIGHTS` if any `ofd_id`s arrived!
                let mut msg_flags_out = if truncated { MSG_TRUNC } else { 0 };
                let cloexec = (flags & MSG_CMSG_CLOEXEC) != 0;
                if !rights_ofds.is_empty() && ctrl_ptr != 0 && ctrllen >= 20 {
                    let mut installed_fds = Vec::with_capacity(rights_ofds.len());
                    for ofd_id in rights_ofds {
                        if let Ok(p) = caller.data_mut().active_proc_mut() {
                            if let Ok(new_fd) = alloc_lowest_fd(&p.fds, 0) {
                                p.fds.insert(new_fd, FdEntry { ofd_id, cloexec });
                                installed_fds.push(new_fd);
                                continue;
                            }
                        }
                        caller.data_mut().release_ofd(ofd_id);
                    }
                    let data_len = installed_fds.len().saturating_mul(4);
                    let cmsg_len = 16_usize.saturating_add(data_len);
                    let aligned_len = (cmsg_len.saturating_add(7)) & !7_usize;
                    if aligned_len <= usize::try_from(ctrllen).unwrap_or(0) {
                        let mut cbuf = vec![0_u8; aligned_len];
                        let len_u32 = u32::try_from(cmsg_len).unwrap_or(0);
                        if let Some(s) = cbuf.get_mut(0..4) {
                            s.copy_from_slice(&len_u32.to_le_bytes());
                        }
                        if let Some(s) = cbuf.get_mut(8..12) {
                            s.copy_from_slice(&SOL_SOCKET.to_le_bytes());
                        }
                        if let Some(s) = cbuf.get_mut(12..16) {
                            s.copy_from_slice(&1_i32.to_le_bytes());
                        }
                        for (idx, &nfd) in installed_fds.iter().enumerate() {
                            let off = 16_usize.saturating_add(idx.saturating_mul(4));
                            if let Some(s) = cbuf.get_mut(off..off.saturating_add(4)) {
                                s.copy_from_slice(&nfd.to_le_bytes());
                            }
                        }
                        let _ = guest_write(caller, mem, ctrl_ptr, &cbuf);
                        let written_ctrl = u32::try_from(aligned_len).unwrap_or(0);
                        let _ = guest_write(caller, mem, msg_ptr.saturating_add(40), &written_ctrl.to_le_bytes());
                    } else {
                        msg_flags_out |= 0x0008; // MSG_CTRUNC
                        let _ = guest_write(caller, mem, msg_ptr.saturating_add(40), &0_u32.to_le_bytes());
                    }
                } else {
                    for o in rights_ofds {
                        caller.data_mut().release_ofd(o);
                    }
                    let _ = guest_write(caller, mem, msg_ptr.saturating_add(40), &0_u32.to_le_bytes());
                }
                let _ = guest_write(caller, mem, msg_ptr.saturating_add(48), &msg_flags_out.to_le_bytes());
                return Ok(Ok(i64::try_from(bytes.len()).unwrap_or(0)));
            }
            Ok(None) => {
                if nonblock {
                    return Ok(Err(Errno::Eagain));
                }
                caller.data_mut().set_active_wait(WaitReason::NetIo);
                caller.suspend_fiber()?;
            }
            Err(e) => return Ok(Err(e)),
        }
    }
}

fn sys_sendmmsg(
    caller: &mut Caller<'_, StoreState>,
    fd: i32,
    msgvec_ptr: u64,
    vlen: i32,
    flags: i32,
) -> wasmtime::Result<Result<i64, Errno>> {
    if vlen <= 0 {
        return Ok(Ok(0));
    }
    let capped = u64::try_from(vlen.min(1024)).unwrap_or(0);
    let mut sent = 0_i64;
    for i in 0..capped {
        // `struct mmsghdr { struct msghdr msg_hdr (56); unsigned int msg_len (4); pad4; }` = 64 bytes
        let Some(entry_ptr) = msgvec_ptr.checked_add(i.saturating_mul(64)) else {
            return Ok(Err(Errno::Efault));
        };
        let eff_flags = if i > 0 { flags | MSG_DONTWAIT } else { flags };
        match sys_sendmsg(caller, fd, entry_ptr, eff_flags)? {
            Ok(n) => {
                let n_u32 = u32::try_from(n.max(0)).unwrap_or(0);
                if let Ok(p) = caller.data().active_proc() {
                    let _ = guest_write(caller, p.memory, entry_ptr.saturating_add(56), &n_u32.to_le_bytes());
                }
                sent = sent.saturating_add(1);
            }
            Err(e) => {
                if sent > 0 {
                    return Ok(Ok(sent));
                }
                return Ok(Err(e));
            }
        }
    }
    Ok(Ok(sent))
}

fn sys_recvmmsg(
    caller: &mut Caller<'_, StoreState>,
    fd: i32,
    msgvec_ptr: u64,
    vlen: i32,
    flags: i32,
) -> wasmtime::Result<Result<i64, Errno>> {
    if vlen <= 0 {
        return Ok(Ok(0));
    }
    let capped = u64::try_from(vlen.min(1024)).unwrap_or(0);
    let mut recvd = 0_i64;
    for i in 0..capped {
        let Some(entry_ptr) = msgvec_ptr.checked_add(i.saturating_mul(64)) else {
            return Ok(Err(Errno::Efault));
        };
        let eff_flags = if i > 0 { flags | MSG_DONTWAIT } else { flags };
        match sys_recvmsg(caller, fd, entry_ptr, eff_flags)? {
            Ok(n) => {
                let n_u32 = u32::try_from(n.max(0)).unwrap_or(0);
                if let Ok(p) = caller.data().active_proc() {
                    let _ = guest_write(caller, p.memory, entry_ptr.saturating_add(56), &n_u32.to_le_bytes());
                }
                recvd = recvd.saturating_add(1);
            }
            Err(e) => {
                if recvd > 0 {
                    return Ok(Ok(recvd));
                }
                return Ok(Err(e));
            }
        }
    }
    Ok(Ok(recvd))
}

fn sys_setpgid(caller: &mut Caller<'_, StoreState>, target_pid: i32, pgid: i32) -> Result<i64, Errno> {
    if pgid < 0 {
        return Err(Errno::Einval);
    }
    let cur_pid = caller.data().current_pid;
    let pid_key = if target_pid == 0 { cur_pid } else { target_pid };
    let new_pg = if pgid == 0 { pid_key } else { pgid };
    let p = caller
        .data_mut()
        .processes
        .get_mut(&pid_key)
        .ok_or(Errno::Esrch)?;
    p.pgid = new_pg;
    Ok(0)
}

fn sys_getpgid(caller: &Caller<'_, StoreState>, target_pid: i32) -> Result<i64, Errno> {
    let cur_pid = caller.data().current_pid;
    let pid_key = if target_pid == 0 { cur_pid } else { target_pid };
    caller
        .data()
        .processes
        .get(&pid_key)
        .map(|p| i64::from(p.pgid))
        .ok_or(Errno::Esrch)
}

fn sys_getsid(caller: &Caller<'_, StoreState>, target_pid: i32) -> Result<i64, Errno> {
    let cur_pid = caller.data().current_pid;
    let pid_key = if target_pid == 0 { cur_pid } else { target_pid };
    caller
        .data()
        .processes
        .get(&pid_key)
        .map(|p| i64::from(p.sid))
        .ok_or(Errno::Esrch)
}

fn sys_setsid(caller: &mut Caller<'_, StoreState>) -> Result<i64, Errno> {
    let p = caller.data_mut().active_proc_mut()?;
    p.sid = p.pid;
    p.pgid = p.pid;
    Ok(i64::from(p.sid))
}

fn generate_random_bytes(state: &StoreState, n: usize) -> Result<Vec<u8>, Errno> {
    let mut out = vec![0_u8; n];
    state.entropy.fill_bytes(&mut out)?;
    Ok(out)
}

fn sys_getrandom(
    caller: &mut Caller<'_, StoreState>,
    buf_ptr: u64,
    len: u64,
    flags_raw: i32,
) -> Result<i64, Errno> {
    let flags = u32::from_ne_bytes(flags_raw.to_ne_bytes());
    if (flags & !(GRND_NONBLOCK | GRND_RANDOM | GRND_INSECURE)) != 0 {
        return Err(Errno::Einval);
    }
    if (flags & (GRND_RANDOM | GRND_INSECURE)) == (GRND_RANDOM | GRND_INSECURE) {
        return Err(Errno::Einval);
    }
    let mem = caller.data().active_proc()?.memory;
    let capped = usize::try_from(len.min(65_536)).map_err(|_| Errno::Efault)?;
    let limit = u64::try_from(mem.data(&*caller).len()).unwrap_or(0);
    let capped_u64 = u64::try_from(capped).map_err(|_| Errno::Efault)?;
    let _ = GuestAddr::new(buf_ptr).validate_range(capped_u64, limit)?;
    let out = generate_random_bytes(caller.data(), capped)?;
    guest_write(caller, mem, buf_ptr, &out)?;
    Ok(i64::try_from(capped).unwrap_or(0))
}

fn sys_brk(caller: &mut Caller<'_, StoreState>, requested: u64) -> Result<i64, Errno> {
    let (mem, cur_brk) = {
        let p = caller.data().active_proc()?;
        (p.memory, p.brk_pos)
    };
    if requested <= cur_brk {
        return Ok(i64::try_from(cur_brk).unwrap_or(0));
    }
    let cur_mem_bytes = mem.size(&*caller).saturating_mul(WASM_PAGE_SIZE);
    let aligned_cur_brk = cur_brk
        .saturating_add(WASM_PAGE_SIZE.saturating_sub(1))
        & !(WASM_PAGE_SIZE.saturating_sub(1));
    if aligned_cur_brk != cur_mem_bytes {
        return Ok(i64::try_from(cur_brk).unwrap_or(0));
    }
    let needed_pages = requested
        .saturating_add(WASM_PAGE_SIZE.saturating_sub(1))
        / WASM_PAGE_SIZE;
    let cur_pages = mem.size(&*caller);
    if needed_pages > cur_pages {
        let delta = needed_pages.saturating_sub(cur_pages);
        if kernel_memory_grow_on_fiber(caller, mem, delta).is_err() {
            return Ok(i64::try_from(cur_brk).unwrap_or(0));
        }
    }
    if let Ok(p) = caller.data_mut().active_proc_mut() {
        p.brk_pos = requested;
    }
    Ok(i64::try_from(requested).unwrap_or(0))
}

static ZERO_PAGE: [u8; 65_536] = [0_u8; 65_536];

fn insert_free_vma(free_vmas: &mut BTreeMap<u64, u64>, start: u64, len: u64) {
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
        }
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

fn take_free_vma(free_vmas: &mut BTreeMap<u64, u64>, needed: u64) -> Option<u64> {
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

fn remove_free_vma_range(free_vmas: &mut BTreeMap<u64, u64>, start: u64, len: u64) {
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

fn zero_dirty_range<C: AsContextMut>(
    mut ctx: C,
    mem: Memory,
    start: u64,
    len: u64,
) -> Result<(), Errno> {
    if len == 0 {
        return Ok(());
    }
    let total_bytes = u64::try_from(mem.data(&ctx).len()).map_err(|_| Errno::Efault)?;
    let end = GuestAddr::new(start).validate_range(len, total_bytes)?;
    let mut pos = start;
    while pos < end {
        let page_rem = WASM_PAGE_SIZE.saturating_sub(pos & (WASM_PAGE_SIZE.saturating_sub(1)));
        let chunk_u64 = (end.saturating_sub(pos)).min(page_rem);
        let chunk_len = usize::try_from(chunk_u64).map_err(|_| Errno::Efault)?;
        let off = usize::try_from(pos).map_err(|_| Errno::Efault)?;
        let is_dirty = mem
            .data(&ctx)
            .get(off..off.saturating_add(chunk_len))
            .is_some_and(|s| s.iter().any(|&b| b != 0));
        if is_dirty {
            let zeros = ZERO_PAGE.get(..chunk_len).ok_or(Errno::Efault)?;
            mem.write(&mut ctx, off, zeros).map_err(|_| Errno::Efault)?;
        }
        pos = pos.saturating_add(chunk_u64);
    }
    Ok(())
}

fn flush_shared_mmaps_range(
    caller: &mut Caller<'_, StoreState>,
    mem: Memory,
    range_start: u64,
    range_len: u64,
    remove_unmapped: bool,
) -> Result<(), Errno> {
    if range_len == 0 {
        return Ok(());
    }
    let range_end = range_start.saturating_add(range_len);
    let overlapping: Vec<(u64, SharedMmap)> = {
        let Ok(p) = caller.data().active_proc() else {
            return Ok(());
        };
        p.shared_mmaps
            .iter()
            .filter_map(|(&m_start, m)| {
                let m_end = m_start.saturating_add(m.len);
                if m_start < range_end && m_end > range_start {
                    Some((m_start, m.clone()))
                } else {
                    None
                }
            })
            .collect()
    };
    let mem_bytes = mem.size(&*caller).saturating_mul(WASM_PAGE_SIZE);
    for (m_start, m) in overlapping {
        let m_end = m_start.saturating_add(m.len);
        let ov_start = m_start.max(range_start);
        let ov_end = m_end.min(range_end).min(mem_bytes);
        if ov_end > ov_start {
            let ov_len = ov_end.saturating_sub(ov_start);
            let bytes = guest_read(caller, mem, ov_start, ov_len)?;
            let file_off = m.offset.saturating_add(ov_start.saturating_sub(m_start));
            let _ = caller.data_mut().vfs.write_at(&m.path, file_off, &bytes, false);
        }
        if remove_unmapped && range_start <= m_start && range_end >= m_end {
            if let Ok(p) = caller.data_mut().active_proc_mut() {
                p.shared_mmaps.remove(&m_start);
            }
        }
    }
    Ok(())
}

fn sys_msync(caller: &mut Caller<'_, StoreState>, addr: u64, len: u64) -> Result<i64, Errno> {
    let mem = caller.data().active_proc()?.memory;
    flush_shared_mmaps_range(caller, mem, addr, len, false)?;
    Ok(0)
}

fn sys_munmap(caller: &mut Caller<'_, StoreState>, addr: u64, len: u64) -> Result<i64, Errno> {
    const SUBPAGE_MASK: u64 = 4095;
    if len == 0 || (addr & SUBPAGE_MASK) != 0 {
        return Err(Errno::Einval);
    }
    let aligned_4k_len = len.checked_add(SUBPAGE_MASK).ok_or(Errno::Einval)? & !SUBPAGE_MASK;
    let (mem, brk_pos) = {
        let p = caller.data().active_proc()?;
        (p.memory, p.brk_pos)
    };
    flush_shared_mmaps_range(caller, mem, addr, aligned_4k_len, true)?;
    let aligned_brk = brk_pos
        .saturating_add(WASM_PAGE_SIZE.saturating_sub(1))
        & !(WASM_PAGE_SIZE.saturating_sub(1));
    let mem_bytes = mem.size(&*caller).saturating_mul(WASM_PAGE_SIZE);
    if addr < aligned_brk || addr >= mem_bytes {
        return Ok(0);
    }
    if let Ok(p) = caller.data_mut().active_proc_mut() {
        let reclaim_opt = match p.mmap_tails.remove(&addr) {
            Some((orig_4k_len, alloc_64k_len)) if orig_4k_len == aligned_4k_len => {
                Some((addr, alloc_64k_len))
            }
            _ => {
                let page_mask = WASM_PAGE_SIZE.saturating_sub(1);
                let start_64k = addr.saturating_add(page_mask) & !page_mask;
                let raw_end = addr.saturating_add(aligned_4k_len).min(mem_bytes);
                let end_64k = raw_end & !page_mask;
                if end_64k > start_64k {
                    Some((start_64k, end_64k.saturating_sub(start_64k)))
                } else {
                    None
                }
            }
        };
        if let Some((rec_start, rec_len)) = reclaim_opt {
            let clamped_end = rec_start.saturating_add(rec_len).min(mem_bytes);
            let clamped_len = clamped_end.saturating_sub(rec_start);
            if clamped_len > 0 {
                insert_free_vma(&mut p.free_vmas, rec_start, clamped_len);
            }
        }
    }
    Ok(0)
}

fn sys_mmap(
    caller: &mut Caller<'_, StoreState>,
    addr: u64,
    len: u64,
    prot: i32,
    flags: i32,
    fd: i32,
    offset: u64,
) -> Result<i64, Errno> {
    const PROT_WRITE: i32 = 0x2;
    const MAP_SHARED: i32 = 0x01;
    const SUBPAGE_MASK: u64 = 4095;
    if len == 0 {
        return Err(Errno::Einval);
    }
    let mem = caller.data().active_proc()?.memory;
    let pages = len
        .saturating_add(WASM_PAGE_SIZE.saturating_sub(1))
        / WASM_PAGE_SIZE;
    let alloc_bytes = pages.saturating_mul(WASM_PAGE_SIZE);
    let aligned_4k_len = len.saturating_add(SUBPAGE_MASK) & !SUBPAGE_MASK;

    let base_addr = if (flags & MAP_FIXED) != 0 {
        if (addr & SUBPAGE_MASK) != 0 {
            return Err(Errno::Einval);
        }
        let cur_bytes = mem.size(&*caller).saturating_mul(WASM_PAGE_SIZE);
        let needed_end = addr.checked_add(len).ok_or(Errno::Enomem)?;
        if needed_end > cur_bytes {
            let needed_pages = needed_end
                .saturating_add(WASM_PAGE_SIZE.saturating_sub(1))
                / WASM_PAGE_SIZE;
            let cur_pages = mem.size(&*caller);
            if needed_pages > cur_pages {
                kernel_memory_grow_on_fiber(caller, mem, needed_pages.saturating_sub(cur_pages))
                    .map_err(|_| Errno::Enomem)?;
            }
        }
        if let Ok(p) = caller.data_mut().active_proc_mut() {
            p.mmap_tails.remove(&addr);
            let page_mask = WASM_PAGE_SIZE.saturating_sub(1);
            let start_64k = addr & !page_mask;
            let end_64k = needed_end.saturating_add(page_mask) & !page_mask;
            remove_free_vma_range(&mut p.free_vmas, start_64k, end_64k.saturating_sub(start_64k));
        }
        zero_dirty_range(&mut *caller, mem, addr, len)?;
        addr
    } else {
        let reused = caller
            .data_mut()
            .active_proc_mut()
            .ok()
            .and_then(|p| take_free_vma(&mut p.free_vmas, alloc_bytes));
        let base = if let Some(reused_addr) = reused {
            zero_dirty_range(&mut *caller, mem, reused_addr, alloc_bytes)?;
            reused_addr
        } else {
            let old_pages = kernel_memory_grow_on_fiber(caller, mem, pages)
                .map_err(|_| Errno::Enomem)?;
            old_pages.saturating_mul(WASM_PAGE_SIZE)
        };
        if let Ok(p) = caller.data_mut().active_proc_mut() {
            p.mmap_tails.insert(base, (aligned_4k_len, alloc_bytes));
        }
        base
    };

    if (flags & MAP_ANONYMOUS) == 0 {
        // File-backed mapping (`MAP_PRIVATE` or `MAP_SHARED`): populate mapped pages from VFS.
        let path = {
            let s = caller.data();
            let ofd_id = s.active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?.ofd_id;
            let ofd = s.open_files.get(&ofd_id).ok_or(Errno::Ebadf)?;
            match &ofd.kind {
                OpenFileKind::VfsFile { path, .. } => path.clone(),
                _ => return Err(Errno::Enodev),
            }
        };
        let max_len = usize::try_from(len).map_err(|_| Errno::Enomem)?;
        let view = caller.data().build_proc_view();
        let bytes = caller.data().vfs.read_at(&path, offset, max_len, &view)?;
        guest_write(caller, mem, base_addr, &bytes)?;
        if (flags & MAP_SHARED) != 0 && (prot & PROT_WRITE) != 0 {
            if let Ok(p) = caller.data_mut().active_proc_mut() {
                p.shared_mmaps.insert(
                    base_addr,
                    SharedMmap {
                        len,
                        path,
                        offset,
                    },
                );
            }
        }
    }

    Ok(i64::try_from(base_addr).unwrap_or(0))
}

fn child_matches_wait(pid_arg: i32, caller_pgid: i32, cpid: i32, cpgid: i32) -> bool {
    if pid_arg == -1 {
        true
    } else if pid_arg == 0 {
        cpgid == caller_pgid
    } else if pid_arg > 0 {
        cpid == pid_arg
    } else {
        cpgid == pid_arg.saturating_neg()
    }
}

fn sys_wait4(
    caller: &mut Caller<'_, StoreState>,
    pid: i32,
    status_ptr: u64,
    options: i32,
    rusage_ptr: u64,
) -> wasmtime::Result<Result<i64, Errno>> {
    loop {
        if check_and_deliver_signals(caller, true, false)? {
            return Ok(Err(Errno::Eintr));
        }

        let (cur_pid, cur_pgid, mem, nocldstop) = {
            let Ok(p) = caller.data().active_proc() else {
                return Ok(Err(Errno::Esrch));
            };
            let chld_flags = p.sig_actions.get(SIGCHLD).map_or(0, |a| a.flags);
            (p.pid, p.pgid, p.memory, (chld_flags & SA_NOCLDSTOP) != 0)
        };

        // 1. Check exited zombie children first.
        let found_zombie = caller
            .data()
            .zombies
            .iter()
            .find(|(&cpid, z)| z.ppid == cur_pid && child_matches_wait(pid, cur_pgid, cpid, z.pgid))
            .map(|(&cpid, z)| (cpid, z.wait_status));

        if let Some((child_pid, wstatus)) = found_zombie {
            caller.data_mut().zombies.remove(&child_pid);
            if status_ptr != 0 {
                if let Err(e) = guest_write(caller, mem, status_ptr, &wstatus.to_le_bytes()) {
                    return Ok(Err(e));
                }
            }
            if rusage_ptr != 0 {
                if let Err(e) = guest_write(caller, mem, rusage_ptr, &[0_u8; 144]) {
                    return Ok(Err(e));
                }
            }
            return Ok(Ok(i64::from(child_pid)));
        }

        // 2. Check stopped/continued live children (`WUNTRACED` / `WCONTINUED`).
        if (options & WUNTRACED) != 0 && !nocldstop {
            let stopped_child = caller
                .data_mut()
                .processes
                .values_mut()
                .find(|c| {
                    c.ppid == cur_pid
                        && child_matches_wait(pid, cur_pgid, c.pid, c.pgid)
                        && c.stop_report.is_some()
                })
                .and_then(|c| c.stop_report.take().map(|sig| (c.pid, (i32::from(sig) << 8) | 0x7f)));

            if let Some((cpid, wstatus)) = stopped_child {
                if status_ptr != 0 {
                    if let Err(e) = guest_write(caller, mem, status_ptr, &wstatus.to_le_bytes()) {
                        return Ok(Err(e));
                    }
                }
                return Ok(Ok(i64::from(cpid)));
            }
        }

        if (options & WCONTINUED) != 0 {
            let cont_child = caller
                .data_mut()
                .processes
                .values_mut()
                .find(|c| {
                    c.ppid == cur_pid
                        && child_matches_wait(pid, cur_pgid, c.pid, c.pgid)
                        && c.continue_report
                })
                .map(|c| {
                    c.continue_report = false;
                    (c.pid, 0xffff_i32)
                });
            if let Some((cpid, wstatus)) = cont_child {
                if status_ptr != 0 {
                    if let Err(e) = guest_write(caller, mem, status_ptr, &wstatus.to_le_bytes()) {
                        return Ok(Err(e));
                    }
                }
                return Ok(Ok(i64::from(cpid)));
            }
        }

        // 3. Do any matching live children exist at all?
        let has_live_matching = caller
            .data()
            .processes
            .values()
            .any(|c| c.ppid == cur_pid && child_matches_wait(pid, cur_pgid, c.pid, c.pgid));

        if !has_live_matching {
            return Ok(Err(Errno::Echild));
        }

        if (options & WNOHANG) != 0 {
            return Ok(Ok(0));
        }

        // Suspend parent fiber until a child exits, stops, or a signal arrives!
        caller.data_mut().set_active_wait(WaitReason::WaitChild);
        caller.suspend_fiber()?;
    }
}

fn extract_target_header(wasm: &[u8]) -> Result<TargetHeader, KernelError> {
    let magic = wasm.get(..8).ok_or(KernelError::InvalidBinary(Errno::Enoexec))?;
    if magic != b"\0asm\x01\0\0\0" {
        return Err(KernelError::InvalidBinary(Errno::Enoexec));
    }
    let mut pos = 8_usize;
    let mut header: Option<TargetHeader> = None;
    while let Some(&sec_id) = wasm.get(pos) {
        pos = pos.saturating_add(1);
        let (sec_len_u64, next_pos) = read_uleb128(wasm, pos)?;
        let sec_len = usize::try_from(sec_len_u64)
            .map_err(|_| KernelError::InvalidBinary(Errno::Enoexec))?;
        let sec_end = next_pos
            .checked_add(sec_len)
            .ok_or(KernelError::InvalidBinary(Errno::Enoexec))?;
        if sec_end > wasm.len() {
            return Err(KernelError::InvalidBinary(Errno::Enoexec));
        }
        if sec_id == 0 {
            let (name_len_u64, name_start) = read_uleb128(wasm, next_pos)?;
            let name_len = usize::try_from(name_len_u64)
                .map_err(|_| KernelError::InvalidBinary(Errno::Enoexec))?;
            let name_end = name_start
                .checked_add(name_len)
                .ok_or(KernelError::InvalidBinary(Errno::Enoexec))?;
            if name_end <= sec_end {
                let name_bytes = wasm
                    .get(name_start..name_end)
                    .ok_or(KernelError::InvalidBinary(Errno::Enoexec))?;
                if name_bytes == TARGET_SECTION_NAME.as_bytes() {
                    let payload = wasm
                        .get(name_end..sec_end)
                        .ok_or(KernelError::InvalidBinary(Errno::Enoexec))?;
                    header = Some(
                        TargetHeader::decode(payload).map_err(KernelError::InvalidBinary)?,
                    );
                }
            }
        } else if sec_id == 5 {
            // `docs/abi.md` §2.1: a module must not define a memory of its own.
            let (mem_count, _) = read_uleb128(wasm, next_pos)?;
            if mem_count > 0 {
                return Err(KernelError::InvalidBinary(Errno::Enoexec));
            }
        }
        pos = sec_end;
    }
    header.ok_or(KernelError::InvalidBinary(Errno::Enoexec))
}

fn validate_v2_module(wasm: &[u8], module: &Module) -> Result<(), KernelError> {
    let _ = wasm;
    for imp in module.imports() {
        let mod_name = imp.module();
        let sym_name = imp.name();
        match imp.ty() {
            ExternType::Memory(mty) => {
                if !mty.is_64() || mty.is_shared() {
                    return Err(KernelError::InvalidBinary(Errno::Enoexec));
                }
                if mod_name == SUBMILLI_MODULE && sym_name != SUBMILLI_MEMORY_IMPORT {
                    return Err(KernelError::InvalidBinary(Errno::Enoexec));
                }
            }
            ExternType::Table(tty) => {
                if tty.minimum() >= DYN_BASE {
                    return Err(KernelError::InvalidBinary(Errno::Enoexec));
                }
                if mod_name == SUBMILLI_MODULE || mod_name == LINUX_MODULE {
                    return Err(KernelError::InvalidBinary(Errno::Enoexec));
                }
            }
            ExternType::Global(gty) => {
                if mod_name == SUBMILLI_MODULE {
                    if sym_name != SUBMILLI_KERNEL_BLOCK_IMPORT
                        || !matches!(gty.content(), ValType::I64)
                        || gty.mutability() != Mutability::Var
                    {
                        return Err(KernelError::InvalidBinary(Errno::Enoexec));
                    }
                } else if mod_name == LINUX_MODULE {
                    return Err(KernelError::InvalidBinary(Errno::Enoexec));
                }
            }
            ExternType::Func(fty) => {
                if mod_name == SUBMILLI_MODULE {
                    if !is_dyncall_import(mod_name, sym_name) {
                        return Err(KernelError::InvalidBinary(Errno::Enoexec));
                    }
                } else if mod_name == LINUX_MODULE {
                    let Some(spec) = lookup_by_import_name(sym_name) else {
                        return Err(KernelError::InvalidBinary(Errno::Enoexec));
                    };
                    let params_ok = fty.params().len() == spec.params.len()
                        && fty.params().zip(spec.params.iter()).all(|(actual, expected)| {
                            matches!(
                                (actual, expected),
                                (ValType::I32, WasmScalar::I32) | (ValType::I64, WasmScalar::I64)
                            )
                        });
                    let results_ok = fty.results().len() == 1
                        && matches!(fty.results().next(), Some(ValType::I64));
                    if !params_ok || !results_ok {
                        return Err(KernelError::InvalidBinary(Errno::Enoexec));
                    }
                }
            }
            ExternType::Tag(_) => {
                if mod_name == SUBMILLI_MODULE || mod_name == LINUX_MODULE {
                    return Err(KernelError::InvalidBinary(Errno::Enoexec));
                }
            }
        }
    }
    for exp in module.exports() {
        if let ExternType::Table(tty) = exp.ty() {
            if tty.minimum() >= DYN_BASE {
                return Err(KernelError::InvalidBinary(Errno::Enoexec));
            }
        }
    }
    Ok(())
}

fn read_uleb128(bytes: &[u8], mut pos: usize) -> Result<(u64, usize), KernelError> {
    let mut val = 0_u64;
    let mut shift = 0_u32;
    loop {
        if shift >= 64 {
            return Err(KernelError::InvalidBinary(Errno::Enoexec));
        }
        let &byte = bytes
            .get(pos)
            .ok_or(KernelError::InvalidBinary(Errno::Enoexec))?;
        pos = pos.saturating_add(1);
        val |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok((val, pos));
        }
        shift = shift.saturating_add(7);
    }
}

fn find_imported_memory_min(module: &Module) -> Result<u64, KernelError> {
    for imp in module.imports() {
        if imp.module() == SUBMILLI_MODULE && imp.name() == SUBMILLI_MEMORY_IMPORT {
            if let wasmtime::ExternType::Memory(mty) = imp.ty() {
                if !mty.is_64() || mty.is_shared() {
                    return Err(KernelError::InvalidBinary(Errno::Enoexec));
                }
                return Ok(mty.minimum());
            }
        }
    }
    Err(KernelError::MissingExport("submilli.memory"))
}

fn extract_process_globals(
    store: &mut Store<StoreState>,
    instance: &Instance,
) -> Result<(Global, Global), KernelError> {
    let tls_base = match instance.get_export(&mut *store, "__tls_base") {
        Some(Extern::Global(g)) => g,
        _ => return Err(KernelError::MissingExport("__tls_base")),
    };
    let stack_pointer = match instance.get_export(&mut *store, "__stack_pointer") {
        Some(Extern::Global(g)) => g,
        _ => return Err(KernelError::MissingExport("__stack_pointer")),
    };
    Ok((tls_base, stack_pointer))
}

fn write_initial_stack(
    store: &mut Store<StoreState>,
    mem: Memory,
    stack_pointer: &Global,
    argv: &[&str],
    env: &[&str],
    str_area_base: u64,
) -> Result<u64, KernelError> {
    let mut str_cursor = str_area_base;
    let mut argv_ptrs = Vec::with_capacity(argv.len());
    for &arg in argv {
        let ptr = str_cursor;
        let mut bytes = arg.as_bytes().to_vec();
        bytes.push(0);
        let off = usize::try_from(ptr).map_err(|_| KernelError::InvalidBinary(Errno::Efault))?;
        mem.write(&mut *store, off, &bytes)?;
        str_cursor = str_cursor.saturating_add(u64::try_from(bytes.len()).unwrap_or(0));
        argv_ptrs.push(ptr);
    }

    let mut env_ptrs = Vec::with_capacity(env.len());
    for &var in env {
        let ptr = str_cursor;
        let mut bytes = var.as_bytes().to_vec();
        bytes.push(0);
        let off = usize::try_from(ptr).map_err(|_| KernelError::InvalidBinary(Errno::Efault))?;
        mem.write(&mut *store, off, &bytes)?;
        str_cursor = str_cursor.saturating_add(u64::try_from(bytes.len()).unwrap_or(0));
        env_ptrs.push(ptr);
    }

    let random_ptr = (str_cursor.saturating_add(15)) & !15_u64;
    let mut rand_seed = [0_u8; 16];
    store
        .data()
        .entropy
        .fill_bytes(&mut rand_seed)
        .map_err(|e| KernelError::ProcessFault(format!("entropy provider failed: {e:?}")))?;
    let rand_off =
        usize::try_from(random_ptr).map_err(|_| KernelError::InvalidBinary(Errno::Efault))?;
    mem.write(&mut *store, rand_off, &rand_seed)?;
    if str_cursor.saturating_sub(str_area_base) > INITIAL_STACK_RESERVE {
        return Err(KernelError::InvalidBinary(Errno::E2big));
    }

    let mut words: Vec<u64> = Vec::new();
    words.push(u64::try_from(argv_ptrs.len()).unwrap_or(0));
    words.extend_from_slice(&argv_ptrs);
    words.push(0);
    words.extend_from_slice(&env_ptrs);
    words.push(0);
    for (k, v) in [
        (AT_PAGESZ, WASM_PAGE_SIZE),
        (AT_UID, 0),
        (AT_EUID, 0),
        (AT_GID, 0),
        (AT_EGID, 0),
        (AT_HWCAP, AT_HWCAP_RV64GC),
        (AT_SECURE, 0),
        (AT_RANDOM, random_ptr),
        (AT_NULL, 0),
    ] {
        words.push(k);
        words.push(v);
    }

    let sp_high = u64::from_ne_bytes(
        stack_pointer
            .get(&mut *store)
            .i64()
            .unwrap_or(0)
            .to_ne_bytes(),
    );
    let vec_bytes_len = u64::try_from(words.len()).unwrap_or(0).saturating_mul(8);
    let sp_aligned = sp_high.saturating_sub(vec_bytes_len) & !15_u64;

    let mut raw_vec = Vec::with_capacity(words.len().saturating_mul(8));
    for w in words {
        raw_vec.extend_from_slice(&w.to_le_bytes());
    }
    let sp_off =
        usize::try_from(sp_aligned).map_err(|_| KernelError::InvalidBinary(Errno::Efault))?;
    mem.write(&mut *store, sp_off, &raw_vec)?;
    Ok(sp_aligned)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Arc;

    use tokio::sync::mpsc;
    use wasmos_abi::TargetHeader;

    use super::{VmInputEvent, VmRunConfig, WasmOs};
    use crate::tty::WinSize;
    use crate::vfs::BaseImage;

    fn fixture_bin(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name)
    }

    fn run_async<F: std::future::Future>(fut: F) -> F::Output {
        futures::executor::block_on(fut)
    }

    #[test]
    fn executes_non_forking_v2_program_with_zero_fork_instrumentation() {
        let bytes = fs::read(fixture_bin("signals/raise.wasm")).unwrap_or_default();
        assert!(!bytes.is_empty(), "signals/raise.wasm must exist");

        let os = WasmOs::new(64 << 20);
        assert!(os.is_ok());
        let Ok(os) = os else { return };

        let compiled = os.compile(&bytes);
        assert!(compiled.is_ok(), "compile failed: {:?}", compiled.err());
        let Ok((_mod, hdr)) = compiled else { return };
        assert_eq!(hdr.major, 2);
        assert_eq!(hdr.flags & TargetHeader::FLAG_FORK_INSTRUMENTED, 0);

        let res = run_async(os.run_command(&bytes, &["/bin/raise"], &["PATH=/bin"], b""));
        assert!(res.is_ok(), "raise failed: {res:?}");
        let Ok(out) = res else { return };
        assert_eq!(out.exit_code, 0);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "before\nhandler\ngot 10\n"
        );
        assert_eq!(os.budget().used(), 0, "all OS memory released on Store drop");
    }

    #[test]
    fn executes_v2_fork_fixture_with_fork_instrumentation_in_one_store() {
        let bytes = fs::read(fixture_bin("dyncall/fork_through_pointer.wasm")).unwrap_or_default();
        assert!(
            !bytes.is_empty(),
            "dyncall/fork_through_pointer.wasm must exist"
        );

        let os = WasmOs::new(128 << 20);
        assert!(os.is_ok());
        let Ok(os) = os else { return };

        let compiled = os.compile(&bytes);
        assert!(compiled.is_ok(), "compile failed: {:?}", compiled.err());
        let Ok((_mod, hdr)) = compiled else { return };
        assert_eq!(hdr.major, 2);
        assert_ne!(hdr.flags & TargetHeader::FLAG_FORK_INSTRUMENTED, 0);

        let res = run_async(os.run_command(
            &bytes,
            &["/bin/fork_through_pointer"],
            &["USER=root"],
            b"",
        ));
        assert!(res.is_ok(), "fork_through_pointer failed: {res:?}");
        let Ok(out) = res else { return };
        assert_eq!(out.exit_code, 0);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "child\nparent: child exited with 7\n"
        );
        assert_eq!(os.budget().used(), 0);
    }

    #[test]
    fn executes_busybox_vfs_shebang_and_concurrent_tty_pipeline_in_one_store() {
        let bytes = fs::read(fixture_bin("dyncall/busybox-v2.wasm")).unwrap_or_default();
        assert!(!bytes.is_empty(), "dyncall/busybox-v2.wasm must exist");

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        assert!(rt.is_ok());
        let Ok(rt) = rt else { return };

        let os_res = WasmOs::new(256 << 20);
        assert!(os_res.is_ok());
        let Ok(os) = os_res else { return };

        let mut base = BaseImage::new();
        let bb_arc: Arc<[u8]> = Arc::from(bytes);
        base.insert_file("/bin/busybox", 0o755, Arc::clone(&bb_arc));
        for applet in ["sh", "bash", "cat", "grep", "ls", "mkdir", "rm", "ps", "tr", "sed", "uname"] {
            base.insert_symlink(&format!("/bin/{applet}"), "/bin/busybox");
        }
        base.insert_file(
            "/usr/bin/greet",
            0o755,
            b"#!/bin/sh\necho greet_from_shebang:$1\n".as_slice(),
        );

        let (in_tx, in_rx) = mpsc::unbounded_channel();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel();

        // Feed interactive commands over TTY — including `cat | grep MATCH` where
        // `bash` (PID 1), `cat` (PID 2), and `grep` (PID 3) are ALL alive & blocked simultaneously!
        let _ = in_tx.send(VmInputEvent::Input(
            b"mkdir -p /tmp/work && echo hello_vfs > /tmp/work/a.txt\r".to_vec(),
        ));
        let _ = in_tx.send(VmInputEvent::Input(b"/usr/bin/greet world\r".to_vec()));
        let _ = in_tx.send(VmInputEvent::Input(b"cat | grep MATCH\r".to_vec()));
        let _ = in_tx.send(VmInputEvent::Input(b"ignore this line\r".to_vec()));
        let _ = in_tx.send(VmInputEvent::Input(b"line with MATCH inside\r".to_vec()));
        let _ = in_tx.send(VmInputEvent::Input(vec![4])); // Ctrl-D EOF to `cat`!
        let _ = in_tx.send(VmInputEvent::Input(b"cat /tmp/work/a.txt && exit 0\r".to_vec()));
        drop(in_tx);

        let cfg = VmRunConfig {
            base_image: base,
            binds: Vec::new(),
            argv: vec!["/bin/sh".to_string()],
            env: vec![
                "PATH=/usr/bin:/bin".to_string(),
                "HOME=/root".to_string(),
                "TERM=xterm-256color".to_string(),
            ],
            workdir: "/root".to_string(),
            interactive_tty: true,
            raw_host_tty: false,
            initial_winsize: WinSize::default(),
            initial_stdin: Vec::new(),
            network: crate::net::NetworkConfig::default(),
        };

        let run_res = rt.block_on(os.run_vm(cfg, Some(in_rx), Some(out_tx)));
        assert!(run_res.is_ok(), "interactive VM failed: {run_res:?}");
        if let Ok(out) = run_res {
            assert_eq!(out.exit_code, 0);
        }

        let mut combined = Vec::new();
        while let Ok(chunk) = out_rx.try_recv() {
            combined.extend_from_slice(&chunk);
        }
        let text = String::from_utf8_lossy(&combined);
        assert!(
            text.contains("greet_from_shebang:world"),
            "missing shebang output in:\n{text}"
        );
        assert!(
            text.contains("line with MATCH inside"),
            "missing concurrent `cat | grep MATCH` pipeline output in:\n{text}"
        );
        assert!(
            text.contains("hello_vfs"),
            "missing VFS file output in:\n{text}"
        );
        assert_eq!(os.budget().used(), 0, "all Store + VFS + slot memory released");
    }

    fn push_uleb(out: &mut Vec<u8>, mut val: u64) {
        loop {
            let mut b = u8::try_from(val & 0x7f).unwrap_or(0);
            val >>= 7;
            if val != 0 {
                b |= 0x80;
            }
            out.push(b);
            if val == 0 {
                break;
            }
        }
    }

    fn push_sleb(out: &mut Vec<u8>, mut val: i64) {
        loop {
            let mut b = u8::try_from(val & 0x7f).unwrap_or(0);
            val >>= 7;
            let done = (val == 0 && (b & 0x40) == 0) || (val == -1 && (b & 0x40) != 0);
            if !done {
                b |= 0x80;
            }
            out.push(b);
            if done {
                break;
            }
        }
    }

    fn push_section(wasm: &mut Vec<u8>, id: u8, payload: &[u8]) {
        wasm.push(id);
        push_uleb(wasm, u64::try_from(payload.len()).unwrap_or(0));
        wasm.extend_from_slice(payload);
    }

    fn push_str(buf: &mut Vec<u8>, s: &str) {
        push_uleb(buf, u64::try_from(s.len()).unwrap_or(0));
        buf.extend_from_slice(s.as_bytes());
    }

    fn build_preemptive_thread_test_wasm() -> Vec<u8> {
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();

        // Custom section: `submilli.target` (ABI v2)
        let mut custom = Vec::new();
        push_str(&mut custom, "submilli.target");
        custom.extend_from_slice(
            &TargetHeader {
                major: 2,
                minor: 0,
                profile: 0,
                flags: 0,
            }
            .encode(),
        );
        push_section(&mut wasm, 0, &custom);

        // Type section (8 function types: 0..=7)
        let sigs: &[(&[u8], &[u8])] = &[
            (&[0x7e, 0x7e, 0x7e, 0x7e, 0x7e], &[0x7e]), // 0: SYS_thread_clone
            (&[0x7e, 0x7f, 0x7f, 0x7e, 0x7e, 0x7f], &[0x7e]), // 1: SYS_futex
            (&[0x7e, 0x7e], &[0x7e]),                   // 2: SYS_set_robust_list
            (&[], &[0x7e]),                             // 3: SYS_gettid
            (&[0x7f, 0x7e, 0x7e], &[0x7e]),             // 4: SYS_write
            (&[0x7f], &[0x7e]),                         // 5: SYS_exit / SYS_exit_group
            (&[], &[]),                                 // 6: _start () -> ()
            (&[0x7e], &[]),                             // 7: __submilli_thread_start / __wasm_init_tls (i64) -> ()
        ];
        let mut types = Vec::new();
        push_uleb(&mut types, u64::try_from(sigs.len()).unwrap_or(0));
        for (params, results) in sigs {
            types.push(0x60);
            push_uleb(&mut types, u64::try_from(params.len()).unwrap_or(0));
            types.extend_from_slice(params);
            push_uleb(&mut types, u64::try_from(results.len()).unwrap_or(0));
            types.extend_from_slice(results);
        }
        push_section(&mut wasm, 1, &types);

        // Import section: submilli.memory (memory64 min=4) + submilli.__kernel_block + 7 linux imports (funcs 0..=6)
        let mut imps = Vec::new();
        push_uleb(&mut imps, 9);
        push_str(&mut imps, "submilli");
        push_str(&mut imps, "memory");
        imps.push(0x02); // memory
        imps.push(0x04); // memory64 flag (no max)
        push_uleb(&mut imps, 4);

        push_str(&mut imps, "submilli");
        push_str(&mut imps, "__kernel_block");
        imps.push(0x03); // global
        imps.push(0x7e); // i64
        imps.push(0x01); // mut

        let func_imps: &[(&str, u64)] = &[
            ("SYS_thread_clone", 0),
            ("SYS_futex", 1),
            ("SYS_set_robust_list", 2),
            ("SYS_gettid", 3),
            ("SYS_write", 4),
            ("SYS_exit", 5),
            ("SYS_exit_group", 5),
        ];
        for &(name, ty_idx) in func_imps {
            push_str(&mut imps, "linux");
            push_str(&mut imps, name);
            imps.push(0x00);
            push_uleb(&mut imps, ty_idx);
        }
        push_section(&mut wasm, 2, &imps);

        // Function section: 3 defined functions (7 = _start, 8 = __submilli_thread_start, 9 = __wasm_init_tls)
        let mut funcs = Vec::new();
        push_uleb(&mut funcs, 3);
        push_uleb(&mut funcs, 6);
        push_uleb(&mut funcs, 7);
        push_uleb(&mut funcs, 7);
        push_section(&mut wasm, 3, &funcs);

        // Global section: 0=imported __kernel_block, 1=__stack_pointer (0x3_0000), 2=__tls_base (0x1_0000)
        let mut globs = Vec::new();
        push_uleb(&mut globs, 2);
        for init_val in [0x3_0000_i64, 0x1_0000_i64] {
            globs.extend_from_slice(&[0x7e, 0x01, 0x42]);
            push_sleb(&mut globs, init_val);
            globs.push(0x0b);
        }
        push_section(&mut wasm, 6, &globs);

        // Export section
        let mut exps = Vec::new();
        push_uleb(&mut exps, 5);
        for (name, kind, idx) in [
            ("_start", 0x00_u8, 7_u64),
            ("__submilli_thread_start", 0x00, 8),
            ("__wasm_init_tls", 0x00, 9),
            ("__stack_pointer", 0x03, 1),
            ("__tls_base", 0x03, 2),
        ] {
            push_str(&mut exps, name);
            exps.push(kind);
            push_uleb(&mut exps, idx);
        }
        push_section(&mut wasm, 7, &exps);

        let emit_i64_const = |b: &mut Vec<u8>, v: i64| {
            b.push(0x42);
            push_sleb(b, v);
        };
        let emit_i32_const = |b: &mut Vec<u8>, v: i32| {
            b.push(0x41);
            push_sleb(b, i64::from(v));
        };
        let emit_memarg = |b: &mut Vec<u8>, align: u8, off: u64| {
            b.push(align);
            push_uleb(b, off);
        };

        // Func 7: `_start`
        let mut f7 = Vec::new();
        push_uleb(&mut f7, 1); // 1 local decl group: (1 x i32) -> local 0
        push_uleb(&mut f7, 1);
        f7.push(0x7f);
        // boot.wasm_tls (0x1_1010) = 0x1_2000
        emit_i64_const(&mut f7, 0x1_1010);
        emit_i64_const(&mut f7, 0x1_2000);
        f7.push(0x37); // i64.store
        emit_memarg(&mut f7, 3, 0);
        // SYS_thread_clone(flags=0x0121_0f00, sp=0x2_0000, ptid=0, boot=0x1_1000, ctid=0x1_1100)
        emit_i64_const(&mut f7, 0x0121_0f00);
        emit_i64_const(&mut f7, 0x2_0000);
        emit_i64_const(&mut f7, 0);
        emit_i64_const(&mut f7, 0x1_1000);
        emit_i64_const(&mut f7, 0x1_1100);
        f7.push(0x10);
        push_uleb(&mut f7, 0); // call SYS_thread_clone
        f7.push(0x1a); // drop
        // Zero-syscall tight spinloop waiting on `spin_flag` (0x1_1104) == 1 via 2ms epoch preemption!
        f7.extend_from_slice(&[0x03, 0x40]); // loop (void)
        emit_i64_const(&mut f7, 0x1_1104);
        f7.push(0x28); // i32.load
        emit_memarg(&mut f7, 2, 0);
        f7.push(0x45); // i32.eqz
        f7.extend_from_slice(&[0x0d, 0x00, 0x0b]); // br_if 0; end
        // Wait for child thread exit via `futex(&ctid)` (`CLONE_CHILD_CLEARTID`)
        f7.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // block { loop {
        emit_i64_const(&mut f7, 0x1_1100);
        f7.push(0x28); // i32.load ctid
        emit_memarg(&mut f7, 2, 0);
        f7.extend_from_slice(&[0x22, 0x00]); // local.tee 0
        f7.push(0x45); // i32.eqz
        f7.extend_from_slice(&[0x0d, 0x01]); // br_if 1 (break block if ctid == 0)
        emit_i64_const(&mut f7, 0x1_1100);
        emit_i32_const(&mut f7, 0); // FUTEX_WAIT
        f7.extend_from_slice(&[0x20, 0x00]); // local.get 0 (expected val)
        emit_i64_const(&mut f7, 0);
        emit_i64_const(&mut f7, 0);
        emit_i32_const(&mut f7, 0);
        f7.push(0x10);
        push_uleb(&mut f7, 1); // call SYS_futex
        f7.push(0x1a); // drop
        f7.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]); // br 0; end loop; end block
        // Verify `(robust_mutex @ 0x1_1228) & FUTEX_OWNER_DIED (0x4000_0000) != 0`
        emit_i64_const(&mut f7, 0x1_1228);
        f7.push(0x28); // i32.load
        emit_memarg(&mut f7, 2, 0);
        emit_i32_const(&mut f7, 0x4000_0000);
        f7.push(0x71); // i32.and
        f7.push(0x45); // i32.eqz
        f7.extend_from_slice(&[0x04, 0x40]); // if (missing FUTEX_OWNER_DIED) { SYS_exit_group(1) }
        emit_i32_const(&mut f7, 1);
        f7.push(0x10);
        push_uleb(&mut f7, 6);
        f7.push(0x1a);
        f7.push(0x0b); // end if
        // Write "OK\n" (0x0a4b4f) to 0x1_1300 and call SYS_write(1, 0x1_1300, 3)
        emit_i64_const(&mut f7, 0x1_1300);
        emit_i32_const(&mut f7, 0x0a4b4f);
        f7.push(0x36); // i32.store
        emit_memarg(&mut f7, 2, 0);
        emit_i32_const(&mut f7, 1);
        emit_i64_const(&mut f7, 0x1_1300);
        emit_i64_const(&mut f7, 3);
        f7.push(0x10);
        push_uleb(&mut f7, 4); // call SYS_write
        f7.push(0x1a);
        emit_i32_const(&mut f7, 0);
        f7.push(0x10);
        push_uleb(&mut f7, 6); // call SYS_exit_group(0)
        f7.push(0x1a);
        f7.push(0x0b);

        // Func 8: `__submilli_thread_start(boot_ptr: i64)` (param 0 = i64, local 1 = i32 tid)
        let mut f8 = Vec::new();
        push_uleb(&mut f8, 1);
        push_uleb(&mut f8, 1);
        f8.push(0x7f);
        // local 1 = i32.wrap_i64(SYS_gettid())
        f8.push(0x10);
        push_uleb(&mut f8, 3); // SYS_gettid
        f8.push(0xa7); // i32.wrap_i64
        f8.extend_from_slice(&[0x21, 0x01]); // local.set 1
        // Set up robust_list_head @ 0x1_1200 -> node @ 0x1_1220, futex_offset = 8
        emit_i64_const(&mut f8, 0x1_1200);
        emit_i64_const(&mut f8, 0x1_1220);
        f8.push(0x37);
        emit_memarg(&mut f8, 3, 0);
        emit_i64_const(&mut f8, 0x1_1208);
        emit_i64_const(&mut f8, 8);
        f8.push(0x37);
        emit_memarg(&mut f8, 3, 0);
        emit_i64_const(&mut f8, 0x1_1220);
        emit_i64_const(&mut f8, 0x1_1200);
        f8.push(0x37);
        emit_memarg(&mut f8, 3, 0);
        // Lock robust mutex word @ 0x1_1228 = tid | FUTEX_WAITERS (-2147483648i32)
        emit_i64_const(&mut f8, 0x1_1228);
        f8.extend_from_slice(&[0x20, 0x01]); // local.get 1
        emit_i32_const(&mut f8, i32::MIN);
        f8.push(0x72); // i32.or
        f8.push(0x36); // i32.store
        emit_memarg(&mut f8, 2, 0);
        // SYS_set_robust_list(0x1_1200, 24)
        emit_i64_const(&mut f8, 0x1_1200);
        emit_i64_const(&mut f8, 24);
        f8.push(0x10);
        push_uleb(&mut f8, 2);
        f8.push(0x1a);
        // Release main thread's spinloop: spin_flag (0x1_1104) = 1
        emit_i64_const(&mut f8, 0x1_1104);
        emit_i32_const(&mut f8, 1);
        f8.push(0x36);
        emit_memarg(&mut f8, 2, 0);
        // Exit ONLY child thread (`SYS_exit(0)`), triggering robust_list walk + CLONE_CHILD_CLEARTID wake!
        emit_i32_const(&mut f8, 0);
        f8.push(0x10);
        push_uleb(&mut f8, 5);
        f8.push(0x1a);
        f8.push(0x0b);

        // Func 9: `__wasm_init_tls(addr: i64)` -> `__tls_base` (global 2) = addr
        let f9 = vec![0x00, 0x20, 0x00, 0x24, 0x02, 0x0b];

        let mut code = Vec::new();
        push_uleb(&mut code, 3);
        for body in [&f7, &f8, &f9] {
            push_uleb(&mut code, u64::try_from(body.len()).unwrap_or(0));
            code.extend_from_slice(body);
        }
        push_section(&mut wasm, 10, &code);
        wasm
    }

    #[test]
    fn executes_preemptive_threads_futex_and_robust_list_in_one_store() {
        let wasm = build_preemptive_thread_test_wasm();
        let os = WasmOs::new(64 << 20);
        assert!(os.is_ok());
        let Ok(os) = os else { return };

        let res = run_async(os.run_command(&wasm, &["/bin/thread_test"], &[], b""));
        assert!(res.is_ok(), "thread_test failed: {res:?}");
        let Ok(out) = res else { return };
        assert_eq!(out.exit_code, 0, "unexpected exit code: {}", out.exit_code);
        assert_eq!(String::from_utf8_lossy(&out.stdout), "OK\n");
        assert_eq!(os.budget().used(), 0, "all thread + Store memory released");
    }

    fn push_dylink0_section(wasm: &mut Vec<u8>, mem_size: u64, table_size: u64, needed: &[&str]) {
        let mut payload = Vec::new();
        let mut mem_sub = Vec::new();
        push_uleb(&mut mem_sub, mem_size);
        push_uleb(&mut mem_sub, 4); // align 16
        push_uleb(&mut mem_sub, table_size);
        push_uleb(&mut mem_sub, 0);
        payload.push(1); // WASM_DYLINK_MEM_INFO
        push_uleb(&mut payload, u64::try_from(mem_sub.len()).unwrap_or(0));
        payload.extend_from_slice(&mem_sub);

        if !needed.is_empty() {
            let mut need_sub = Vec::new();
            push_uleb(&mut need_sub, u64::try_from(needed.len()).unwrap_or(0));
            for &dep in needed {
                push_str(&mut need_sub, dep);
            }
            payload.push(2); // WASM_DYLINK_NEEDED
            push_uleb(&mut payload, u64::try_from(need_sub.len()).unwrap_or(0));
            payload.extend_from_slice(&need_sub);
        }

        let mut custom = Vec::new();
        push_str(&mut custom, "dylink.0");
        custom.extend_from_slice(&payload);
        push_section(wasm, 0, &custom);
    }

    fn push_target_v2_section(wasm: &mut Vec<u8>, flags: u32) {
        let mut custom = Vec::new();
        push_str(&mut custom, "submilli.target");
        custom.extend_from_slice(
            &TargetHeader {
                major: 2,
                minor: 0,
                profile: 0,
                flags,
            }
            .encode(),
        );
        push_section(wasm, 0, &custom);
    }

    #[test]
    fn executes_v2_dynamic_pie_shared_library_and_dlopen() {
        // Build two ABI v2 `dylink.0` modules:
        // 1. `/usr/lib/libmathx.so`: exports `add_ten(i32) -> i32`
        // 2. `/opt/plugins/libplugin.so`: loaded via `linux.SYS_dlopen` + `linux.SYS_dlsym`, exports `mul_three(i32) -> i32`
        // 3. `/usr/bin/app_pie`: `-pie` main executable with `DT_NEEDED: libmathx.so`, calls
        //    `add_ten(4)` (14), `dlopen("libplugin.so")` + `dlsym("mul_three")` -> `call_indirect(14)` = 42,
        //    verifies `submilli.__kernel_block != 0`, and prints "DYLINK_V2_OK:42\n" (exiting 0).
        let build_lib = |export_name: &str, body_ops: &[u8]| -> Vec<u8> {
            let mut wasm = b"\0asm\x01\0\0\0".to_vec();
            push_dylink0_section(&mut wasm, 64, 0, &[]);
            push_target_v2_section(&mut wasm, 0);

            // Type 0: (i32) -> (i32)
            let mut types = Vec::new();
            push_uleb(&mut types, 1);
            types.extend_from_slice(&[0x60, 0x01, 0x7f, 0x01, 0x7f]);
            push_section(&mut wasm, 1, &types);

            // Imports: submilli.memory, env.__indirect_function_table, env.__memory_base, env.__table_base,
            //          env.__stack_pointer, submilli.__kernel_block
            let mut imps = Vec::new();
            push_uleb(&mut imps, 6);
            push_str(&mut imps, "submilli");
            push_str(&mut imps, "memory");
            imps.extend_from_slice(&[0x02, 0x04, 0x00]);
            push_str(&mut imps, "env");
            push_str(&mut imps, "__indirect_function_table");
            imps.extend_from_slice(&[0x01, 0x70, 0x04, 0x00]);
            for (m, n, mutable) in [
                ("env", "__memory_base", 0x00_u8),
                ("env", "__table_base", 0x00),
                ("env", "__stack_pointer", 0x01),
                ("submilli", "__kernel_block", 0x01),
            ] {
                push_str(&mut imps, m);
                push_str(&mut imps, n);
                imps.extend_from_slice(&[0x03, 0x7e, mutable]);
            }
            push_section(&mut wasm, 2, &imps);

            // Func 0: export_name
            push_section(&mut wasm, 3, &[1, 0]);
            let mut exps = Vec::new();
            push_uleb(&mut exps, 1);
            push_str(&mut exps, export_name);
            exps.extend_from_slice(&[0x00, 0x00]);
            push_section(&mut wasm, 7, &exps);

            let mut body = vec![0x00];
            body.extend_from_slice(body_ops);
            body.push(0x0b);
            let mut code = Vec::new();
            push_uleb(&mut code, 1);
            push_uleb(&mut code, u64::try_from(body.len()).unwrap_or(0));
            code.extend_from_slice(&body);
            push_section(&mut wasm, 10, &code);
            wasm
        };

        // local.get 0; i32.const 10; i32.add
        let mathx_so = build_lib("add_ten", &[0x20, 0x00, 0x41, 10, 0x6a]);
        // local.get 0; i32.const 3; i32.mul
        let plugin_so = build_lib("mul_three", &[0x20, 0x00, 0x41, 3, 0x6c]);

        // Main PIE executable
        let mut app_pie = b"\0asm\x01\0\0\0".to_vec();
        push_dylink0_section(&mut app_pie, 256, 0, &["libmathx.so"]);
        push_target_v2_section(&mut app_pie, 0);

        let sigs: &[(&[u8], &[u8])] = &[
            (&[0x7f], &[0x7f]),                               // 0: (i32) -> (i32)
            (&[0x7e, 0x7f, 0x7e, 0x7e, 0x7e, 0x7e], &[0x7e]), // 1: SYS_dlopen
            (&[0x7e, 0x7e, 0x7e, 0x7e, 0x7e], &[0x7e]),       // 2: SYS_dlsym
            (&[0x7f, 0x7e, 0x7e], &[0x7e]),                   // 3: SYS_write
            (&[0x7f], &[0x7e]),                               // 4: SYS_exit_group
            (&[], &[]),                                       // 5: _start
        ];
        let mut types = Vec::new();
        push_uleb(&mut types, u64::try_from(sigs.len()).unwrap_or(0));
        for (params, results) in sigs {
            types.push(0x60);
            push_uleb(&mut types, u64::try_from(params.len()).unwrap_or(0));
            types.extend_from_slice(params);
            push_uleb(&mut types, u64::try_from(results.len()).unwrap_or(0));
            types.extend_from_slice(results);
        }
        push_section(&mut app_pie, 1, &types);

        let mut imps = Vec::new();
        push_uleb(&mut imps, 11);
        push_str(&mut imps, "submilli");
        push_str(&mut imps, "memory");
        imps.extend_from_slice(&[0x02, 0x04, 0x00]);
        push_str(&mut imps, "env");
        push_str(&mut imps, "__indirect_function_table");
        imps.extend_from_slice(&[0x01, 0x70, 0x04, 0x00]);
        // Globals: 0=__memory_base, 1=__table_base, 2=__stack_pointer, 3=submilli.__kernel_block
        for (m, n, mutable) in [
            ("env", "__memory_base", 0x00_u8),
            ("env", "__table_base", 0x00),
            ("env", "__stack_pointer", 0x01),
            ("submilli", "__kernel_block", 0x01),
        ] {
            push_str(&mut imps, m);
            push_str(&mut imps, n);
            imps.extend_from_slice(&[0x03, 0x7e, mutable]);
        }
        // Funcs: 0=env.add_ten, 1=linux.SYS_dlopen, 2=linux.SYS_dlsym, 3=linux.SYS_write, 4=linux.SYS_exit_group
        for (m, n, ty) in [
            ("env", "add_ten", 0_u64),
            ("linux", "SYS_dlopen", 1),
            ("linux", "SYS_dlsym", 2),
            ("linux", "SYS_write", 3),
            ("linux", "SYS_exit_group", 4),
        ] {
            push_str(&mut imps, m);
            push_str(&mut imps, n);
            imps.push(0x00);
            push_uleb(&mut imps, ty);
        }
        push_section(&mut app_pie, 2, &imps);

        // Func 5 = _start
        push_section(&mut app_pie, 3, &[1, 5]);
        let mut exps = Vec::new();
        push_uleb(&mut exps, 1);
        push_str(&mut exps, "_start");
        exps.extend_from_slice(&[0x00, 0x05]);
        push_section(&mut app_pie, 7, &exps);

        // Data layout at `__memory_base`:
        // +0:   "libplugin.so\0" (13 bytes)
        // +32:  "mul_three\0" (10 bytes)
        // +64:  "DYLINK_V2_OK\n" (13 bytes)
        // +96:  dlsym out slot (8 bytes)
        // +128: ctors buf (64 bytes)
        // +192: err buf (64 bytes)
        let mut body = Vec::new();
        // Locals: 0=handle(i64), 1=slot(i64), 2=res(i32)
        push_uleb(&mut body, 2);
        push_uleb(&mut body, 2);
        body.push(0x7e);
        push_uleb(&mut body, 1);
        body.push(0x7f);
        // Check `submilli.__kernel_block` (global 3) != 0
        body.extend_from_slice(&[0x23, 0x03, 0x50, 0x04, 0x40, 0x41, 10, 0x10, 4, 0x1a, 0x0b]);
        // handle = SYS_dlopen(mem_base + 0, RTLD_NOW=2, mem_base + 128, 8, mem_base + 192, 64)
        body.extend_from_slice(&[0x23, 0x00]); // mem_base
        body.extend_from_slice(&[0x41, 2]); // RTLD_NOW
        body.extend_from_slice(&[0x23, 0x00, 0x42]);
        push_sleb(&mut body, 128);
        body.push(0x7c);
        body.extend_from_slice(&[0x42, 8]);
        body.extend_from_slice(&[0x23, 0x00, 0x42]);
        push_sleb(&mut body, 192);
        body.push(0x7c);
        body.extend_from_slice(&[0x42]);
        push_sleb(&mut body, 64);
        body.extend_from_slice(&[0x10, 1, 0x22, 0x00]); // call SYS_dlopen; local.tee 0
        body.extend_from_slice(&[0x42, 0, 0x57, 0x04, 0x40, 0x41, 11, 0x10, 4, 0x1a, 0x0b]); // if handle <= 0 exit(11)
        // SYS_dlsym(handle, mem_base + 32, mem_base + 96, mem_base + 192, 64)
        body.extend_from_slice(&[0x20, 0x00]);
        body.extend_from_slice(&[0x23, 0x00, 0x42, 32, 0x7c]);
        body.extend_from_slice(&[0x23, 0x00, 0x42]);
        push_sleb(&mut body, 96);
        body.push(0x7c);
        body.extend_from_slice(&[0x23, 0x00, 0x42]);
        push_sleb(&mut body, 192);
        body.push(0x7c);
        body.extend_from_slice(&[0x42]);
        push_sleb(&mut body, 64);
        body.extend_from_slice(&[0x10, 2, 0x42, 0, 0x52, 0x04, 0x40, 0x41, 12, 0x10, 4, 0x1a, 0x0b]);
        // slot = i64.load(mem_base + 96)
        body.extend_from_slice(&[0x23, 0x00, 0x29, 3]);
        push_uleb(&mut body, 96);
        body.extend_from_slice(&[0x21, 0x01]);
        // res = call_indirect[type 0](add_ten(4), slot) -> (4 + 10) * 3 = 42
        body.extend_from_slice(&[0x41, 4, 0x10, 0, 0x20, 0x01, 0x11, 0x00, 0x00, 0x22, 0x02]);
        body.extend_from_slice(&[0x41, 42, 0x47, 0x04, 0x40, 0x41, 13, 0x10, 4, 0x1a, 0x0b]);
        // SYS_write(1, mem_base + 64, 13)
        body.extend_from_slice(&[0x41, 1, 0x23, 0x00, 0x42]);
        push_sleb(&mut body, 64);
        body.push(0x7c);
        body.extend_from_slice(&[0x42, 13, 0x10, 3, 0x1a]);
        // SYS_exit_group(0)
        body.extend_from_slice(&[0x41, 0, 0x10, 4, 0x1a, 0x0b]);

        let mut code = Vec::new();
        push_uleb(&mut code, 1);
        push_uleb(&mut code, u64::try_from(body.len()).unwrap_or(0));
        code.extend_from_slice(&body);
        push_section(&mut app_pie, 10, &code);

        // Active data segments relative to `__memory_base` (global 0)
        let mut data = Vec::new();
        push_uleb(&mut data, 3);
        for (off, bytes) in [
            (0_i64, b"libplugin.so\0".as_slice()),
            (32, b"mul_three\0".as_slice()),
            (64, b"DYLINK_V2_OK\n".as_slice()),
        ] {
            data.push(0x00); // active memory 0
            data.extend_from_slice(&[0x23, 0x00]); // global.get __memory_base
            if off != 0 {
                data.push(0x42);
                push_sleb(&mut data, off);
                data.push(0x7c); // i64.add (extended-const)
            }
            data.push(0x0b);
            push_uleb(&mut data, u64::try_from(bytes.len()).unwrap_or(0));
            data.extend_from_slice(bytes);
        }
        push_section(&mut app_pie, 11, &data);

        assert!(crate::dylink::has_dylink_section(&mathx_so));
        assert!(crate::dylink::has_dylink_section(&plugin_so));
        assert!(crate::dylink::has_dylink_section(&app_pie));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        assert!(rt.is_ok());
        let Ok(rt) = rt else { return };

        let os_res = WasmOs::new(256 << 20);
        assert!(os_res.is_ok());
        let Ok(os) = os_res else { return };

        let mut base = BaseImage::new();
        base.insert_file("/usr/lib/libmathx.so", 0o755, mathx_so);
        base.insert_file("/opt/plugins/libplugin.so", 0o755, plugin_so);
        base.insert_file("/usr/bin/app_pie", 0o755, app_pie);

        let cfg = VmRunConfig {
            base_image: base,
            binds: Vec::new(),
            argv: vec!["/usr/bin/app_pie".to_string()],
            env: vec![
                "PATH=/usr/bin:/bin".to_string(),
                "LD_LIBRARY_PATH=/opt/plugins".to_string(),
            ],
            workdir: "/".to_string(),
            interactive_tty: false,
            raw_host_tty: false,
            initial_winsize: WinSize::default(),
            initial_stdin: Vec::new(),
            network: crate::net::NetworkConfig::default(),
        };

        let res = rt.block_on(os.run_vm(cfg, None, None));
        assert!(res.is_ok(), "dynamic app_pie failed: {res:?}");
        let Ok(out) = res else { return };
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.exit_code, 0,
            "app_pie exited {}!\nstdout: {stdout}\nstderr: {stderr}",
            out.exit_code
        );
        assert_eq!(stdout, "DYLINK_V2_OK\n");
        assert_eq!(
            os.budget().used(),
            0,
            "all dynamic DSO + table + Store memory released"
        );
    }

    #[test]
    fn persists_compiled_modules_in_on_disk_cache_across_instances() {
        let wasm = build_preemptive_thread_test_wasm();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let cache_dir = std::env::temp_dir().join(format!(
            "wasmos-cache-test-{}-{nanos}",
            std::process::id()
        ));

        // 1. Cold engine: compiles module and populates on-disk cache.
        {
            let os = WasmOs::with_cache_dir(64 << 20, Some(&cache_dir));
            assert!(os.is_ok(), "cold WasmOs::with_cache_dir failed: {:?}", os.err());
            let Ok(os) = os else { return };
            let res = run_async(os.run_command(&wasm, &["/bin/thread_test"], &[], b""));
            assert!(res.is_ok(), "cold run failed: {res:?}");
            let Ok(out) = res else { return };
            assert_eq!(out.exit_code, 0);
            assert_eq!(String::from_utf8_lossy(&out.stdout), "OK\n");
            let stats = os.cache_stats();
            assert_eq!(stats, Some((0, 1)), "expected 0 hits and 1 miss on cold run");
        }

        // 2. Warm engine in a brand-new `WasmOs` instance: hits on-disk cache.
        {
            let os = WasmOs::with_cache_dir(64 << 20, Some(&cache_dir));
            assert!(os.is_ok(), "warm WasmOs::with_cache_dir failed: {:?}", os.err());
            let Ok(os) = os else { return };
            let res = run_async(os.run_command(&wasm, &["/bin/thread_test"], &[], b""));
            assert!(res.is_ok(), "warm run failed: {res:?}");
            let Ok(out) = res else { return };
            assert_eq!(out.exit_code, 0);
            assert_eq!(String::from_utf8_lossy(&out.stdout), "OK\n");
            let stats = os.cache_stats();
            assert_eq!(stats, Some((1, 0)), "expected 1 hit and 0 misses on warm run");
        }

        let _ = fs::remove_dir_all(&cache_dir);
    }

    fn build_entropy_test_wasm() -> Vec<u8> {
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();

        // Custom section: `submilli.target` (ABI v2)
        push_target_v2_section(&mut wasm, 0);

        // Type section (5 function types: 0..=4)
        let sigs: &[(&[u8], &[u8])] = &[
            (&[0x7f, 0x7e, 0x7f, 0x7f], &[0x7e]), // 0: SYS_openat(i32, i64, i32, i32) -> i64
            (&[0x7f], &[0x7e]),                   // 1: SYS_close / SYS_exit_group(i32) -> i64
            (&[0x7f, 0x7e, 0x7e], &[0x7e]),       // 2: SYS_read / SYS_write(i32, i64, i64) -> i64
            (&[0x7e, 0x7e, 0x7f], &[0x7e]),       // 3: SYS_getrandom(i64, i64, i32) -> i64
            (&[], &[]),                           // 4: _start () -> ()
        ];
        let mut types = Vec::new();
        push_uleb(&mut types, u64::try_from(sigs.len()).unwrap_or(0));
        for (params, results) in sigs {
            types.push(0x60);
            push_uleb(&mut types, u64::try_from(params.len()).unwrap_or(0));
            types.extend_from_slice(params);
            push_uleb(&mut types, u64::try_from(results.len()).unwrap_or(0));
            types.extend_from_slice(results);
        }
        push_section(&mut wasm, 1, &types);

        // Import section: submilli.memory (memory64 min=4) + 6 linux imports (funcs 0..=5)
        let mut imps = Vec::new();
        push_uleb(&mut imps, 7);
        push_str(&mut imps, "submilli");
        push_str(&mut imps, "memory");
        imps.push(0x02); // memory
        imps.push(0x04); // memory64 flag (no max)
        push_uleb(&mut imps, 4);

        let func_imps: &[(&str, u64)] = &[
            ("SYS_openat", 0),     // func 0
            ("SYS_close", 1),      // func 1
            ("SYS_read", 2),       // func 2
            ("SYS_write", 2),      // func 3
            ("SYS_getrandom", 3),  // func 4
            ("SYS_exit_group", 1), // func 5
        ];
        for &(name, ty_idx) in func_imps {
            push_str(&mut imps, "linux");
            push_str(&mut imps, name);
            imps.push(0x00);
            push_uleb(&mut imps, ty_idx);
        }
        push_section(&mut wasm, 2, &imps);

        // Function section: 1 defined function (6 = _start)
        let mut funcs = Vec::new();
        push_uleb(&mut funcs, 1);
        push_uleb(&mut funcs, 4);
        push_section(&mut wasm, 3, &funcs);

        // Global section: 0=__stack_pointer (0x3_0000), 1=__tls_base (0x1_0000)
        let mut globs = Vec::new();
        push_uleb(&mut globs, 2);
        for init_val in [0x3_0000_i64, 0x1_0000_i64] {
            globs.extend_from_slice(&[0x7e, 0x01, 0x42]);
            push_sleb(&mut globs, init_val);
            globs.push(0x0b);
        }
        push_section(&mut wasm, 6, &globs);

        // Export section
        let mut exps = Vec::new();
        push_uleb(&mut exps, 3);
        for (name, kind, idx) in [
            ("_start", 0x00_u8, 6_u64),
            ("__stack_pointer", 0x03, 0),
            ("__tls_base", 0x03, 1),
        ] {
            push_str(&mut exps, name);
            exps.push(kind);
            push_uleb(&mut exps, idx);
        }
        push_section(&mut wasm, 7, &exps);

        let emit_i64_const = |b: &mut Vec<u8>, v: i64| {
            b.push(0x42);
            push_sleb(b, v);
        };
        let emit_i32_const = |b: &mut Vec<u8>, v: i32| {
            b.push(0x41);
            push_sleb(b, i64::from(v));
        };
        let emit_memarg = |b: &mut Vec<u8>, align: u8, off: u64| {
            b.push(align);
            push_uleb(b, off);
        };

        // Func 6: `_start`
        // Locals: 0=cursor (i64), 1=at_random_ptr (i64), 2=fd (i32)
        let mut f6 = Vec::new();
        push_uleb(&mut f6, 2); // 2 local decl groups
        push_uleb(&mut f6, 2);
        f6.push(0x7e); // locals 0, 1: i64
        push_uleb(&mut f6, 1);
        f6.push(0x7f); // local 2: i32

        // 1. Walk initial stack to find AT_RANDOM (key == 25) and write its 16 bytes to stdout.
        // cursor = __stack_pointer
        f6.extend_from_slice(&[0x23, 0x00, 0x22, 0x00]); // global.get 0; local.tee 0
        // argc = i64.load(cursor); cursor += (argc + 2) * 8
        f6.push(0x29); // i64.load
        emit_memarg(&mut f6, 3, 0);
        emit_i64_const(&mut f6, 2);
        f6.push(0x7c); // i64.add
        emit_i64_const(&mut f6, 8);
        f6.push(0x7e); // i64.mul
        f6.extend_from_slice(&[0x20, 0x00, 0x7c, 0x21, 0x00]); // local.get 0; i64.add; local.set 0

        // Skip envp until NULL: loop { if i64.load(cursor) == 0 { break }; cursor += 8; br 0 }
        f6.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // block { loop {
        f6.extend_from_slice(&[0x20, 0x00, 0x29]); // local.get 0; i64.load
        emit_memarg(&mut f6, 3, 0);
        f6.push(0x50); // i64.eqz
        f6.extend_from_slice(&[0x0d, 0x01]); // br_if 1
        f6.extend_from_slice(&[0x20, 0x00]);
        emit_i64_const(&mut f6, 8);
        f6.extend_from_slice(&[0x7c, 0x21, 0x00]); // cursor += 8
        f6.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]); // br 0; end loop; end block
        // Advance past envp NULL terminator: cursor += 8
        f6.extend_from_slice(&[0x20, 0x00]);
        emit_i64_const(&mut f6, 8);
        f6.extend_from_slice(&[0x7c, 0x21, 0x00]);

        // Scan auxv pairs (key, val) until key == 0 or key == 25 (AT_RANDOM)
        f6.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // block { loop {
        f6.extend_from_slice(&[0x20, 0x00, 0x29]); // key = i64.load(cursor)
        emit_memarg(&mut f6, 3, 0);
        f6.push(0x50); // key == 0?
        f6.extend_from_slice(&[0x04, 0x40]); // if key == 0 { exit_group(2) }
        emit_i32_const(&mut f6, 2);
        f6.push(0x10);
        push_uleb(&mut f6, 5);
        f6.push(0x1a);
        f6.push(0x0b); // end if

        f6.extend_from_slice(&[0x20, 0x00, 0x29]); // key = i64.load(cursor)
        emit_memarg(&mut f6, 3, 0);
        emit_i64_const(&mut f6, 25); // AT_RANDOM
        f6.push(0x51); // i64.eq
        f6.extend_from_slice(&[0x04, 0x40]); // if key == 25
        f6.extend_from_slice(&[0x20, 0x00, 0x29]); // val = i64.load(cursor + 8)
        emit_memarg(&mut f6, 3, 8);
        f6.extend_from_slice(&[0x21, 0x01]); // local.set 1 (at_random_ptr)
        f6.extend_from_slice(&[0x0c, 0x02]); // br 2 (break block)
        f6.push(0x0b); // end if

        f6.extend_from_slice(&[0x20, 0x00]);
        emit_i64_const(&mut f6, 16);
        f6.extend_from_slice(&[0x7c, 0x21, 0x00]); // cursor += 16
        f6.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]); // br 0; end loop; end block

        // SYS_write(1, at_random_ptr, 16)
        emit_i32_const(&mut f6, 1);
        f6.extend_from_slice(&[0x20, 0x01]);
        emit_i64_const(&mut f6, 16);
        f6.push(0x10);
        push_uleb(&mut f6, 3);
        f6.push(0x1a);

        // 2. SYS_getrandom(0x1_0000, 16, 0) -> SYS_write(1, 0x1_0000, 16)
        emit_i64_const(&mut f6, 0x1_0000);
        emit_i64_const(&mut f6, 16);
        emit_i32_const(&mut f6, 0);
        f6.push(0x10);
        push_uleb(&mut f6, 4);
        emit_i64_const(&mut f6, 16);
        f6.push(0x52); // i64.ne
        f6.extend_from_slice(&[0x04, 0x40]);
        emit_i32_const(&mut f6, 3);
        f6.push(0x10);
        push_uleb(&mut f6, 5);
        f6.push(0x1a);
        f6.push(0x0b);

        emit_i32_const(&mut f6, 1);
        emit_i64_const(&mut f6, 0x1_0000);
        emit_i64_const(&mut f6, 16);
        f6.push(0x10);
        push_uleb(&mut f6, 3);
        f6.push(0x1a);

        // 3. Read 16 bytes from `/dev/urandom` (path @ 0x1_0100) and write to stdout
        // 4. Read 16 bytes from `/dev/random` (path @ 0x1_0110) and write to stdout
        for (path_addr, buf_addr, err_code) in [
            (0x1_0100_i64, 0x1_0020_i64, 4_i32),
            (0x1_0110_i64, 0x1_0040_i64, 6_i32),
        ] {
            // fd = SYS_openat(-100, path_addr, 0, 0)
            emit_i32_const(&mut f6, -100);
            emit_i64_const(&mut f6, path_addr);
            emit_i32_const(&mut f6, 0);
            emit_i32_const(&mut f6, 0);
            f6.push(0x10);
            push_uleb(&mut f6, 0);
            f6.push(0xa7); // i32.wrap_i64
            f6.extend_from_slice(&[0x22, 0x02]); // local.tee 2 (fd)
            emit_i32_const(&mut f6, 0);
            f6.push(0x48); // i32.lt_s
            f6.extend_from_slice(&[0x04, 0x40]);
            emit_i32_const(&mut f6, err_code);
            f6.push(0x10);
            push_uleb(&mut f6, 5);
            f6.push(0x1a);
            f6.push(0x0b);

            // n = SYS_read(fd, buf_addr, 16)
            f6.extend_from_slice(&[0x20, 0x02]);
            emit_i64_const(&mut f6, buf_addr);
            emit_i64_const(&mut f6, 16);
            f6.push(0x10);
            push_uleb(&mut f6, 2);
            emit_i64_const(&mut f6, 16);
            f6.push(0x52); // i64.ne
            f6.extend_from_slice(&[0x04, 0x40]);
            emit_i32_const(&mut f6, err_code.saturating_add(1));
            f6.push(0x10);
            push_uleb(&mut f6, 5);
            f6.push(0x1a);
            f6.push(0x0b);

            // SYS_close(fd)
            f6.extend_from_slice(&[0x20, 0x02]);
            f6.push(0x10);
            push_uleb(&mut f6, 1);
            f6.push(0x1a);

            // SYS_write(1, buf_addr, 16)
            emit_i32_const(&mut f6, 1);
            emit_i64_const(&mut f6, buf_addr);
            emit_i64_const(&mut f6, 16);
            f6.push(0x10);
            push_uleb(&mut f6, 3);
            f6.push(0x1a);
        }

        // SYS_exit_group(0)
        emit_i32_const(&mut f6, 0);
        f6.push(0x10);
        push_uleb(&mut f6, 5);
        f6.push(0x1a);
        f6.push(0x0b);

        let mut code = Vec::new();
        push_uleb(&mut code, 1);
        push_uleb(&mut code, u64::try_from(f6.len()).unwrap_or(0));
        code.extend_from_slice(&f6);
        push_section(&mut wasm, 10, &code);

        // Data section: "/dev/urandom\0" @ 0x1_0100 and "/dev/random\0" @ 0x1_0110
        let mut data = Vec::new();
        push_uleb(&mut data, 2);
        for (addr, bytes) in [
            (0x1_0100_i64, b"/dev/urandom\0".as_slice()),
            (0x1_0110_i64, b"/dev/random\0".as_slice()),
        ] {
            data.push(0x00); // active segment, memory 0
            data.push(0x42); // i64.const
            push_sleb(&mut data, addr);
            data.push(0x0b); // end
            push_uleb(&mut data, u64::try_from(bytes.len()).unwrap_or(0));
            data.extend_from_slice(bytes);
        }
        push_section(&mut wasm, 11, &data);

        wasm
    }

    #[test]
    fn two_boots_return_different_entropy_bytes() {
        let wasm = build_entropy_test_wasm();

        let os1 = WasmOs::new(64 << 20);
        assert!(os1.is_ok());
        let Ok(os1) = os1 else { return };
        let res1 = run_async(os1.run_command(&wasm, &["/bin/entropy_test"], &[], b""));
        assert!(res1.is_ok(), "boot 1 failed: {res1:?}");
        let Ok(out1) = res1 else { return };
        assert_eq!(out1.exit_code, 0, "boot 1 exited {}", out1.exit_code);
        assert_eq!(out1.stdout.len(), 64, "expected 64 bytes of entropy output");

        let os2 = WasmOs::new(64 << 20);
        assert!(os2.is_ok());
        let Ok(os2) = os2 else { return };
        let res2 = run_async(os2.run_command(&wasm, &["/bin/entropy_test"], &[], b""));
        assert!(res2.is_ok(), "boot 2 failed: {res2:?}");
        let Ok(out2) = res2 else { return };
        assert_eq!(out2.exit_code, 0, "boot 2 exited {}", out2.exit_code);
        assert_eq!(out2.stdout.len(), 64, "expected 64 bytes of entropy output");

        assert_ne!(
            out1.stdout.get(0..16),
            out2.stdout.get(0..16),
            "AT_RANDOM must differ across boots"
        );
        assert_ne!(
            out1.stdout.get(16..32),
            out2.stdout.get(16..32),
            "getrandom must differ across boots"
        );
        assert_ne!(
            out1.stdout.get(32..48),
            out2.stdout.get(32..48),
            "/dev/urandom must differ across boots"
        );
        assert_ne!(
            out1.stdout.get(48..64),
            out2.stdout.get(48..64),
            "/dev/random must differ across boots"
        );

        // Two consecutive boots on the same WasmOs instance must also differ.
        let res3 = run_async(os1.run_command(&wasm, &["/bin/entropy_test"], &[], b""));
        assert!(res3.is_ok(), "second boot on os1 failed: {res3:?}");
        let Ok(out3) = res3 else { return };
        assert_eq!(out3.exit_code, 0);
        assert_eq!(out3.stdout.len(), 64);
        assert_ne!(out1.stdout.get(0..16), out3.stdout.get(0..16));
        assert_ne!(out1.stdout.get(16..32), out3.stdout.get(16..32));
        assert_ne!(out1.stdout.get(32..48), out3.stdout.get(32..48));
        assert_ne!(out1.stdout.get(48..64), out3.stdout.get(48..64));
        assert_eq!(os1.budget().used(), 0);
        assert_eq!(os2.budget().used(), 0);
    }

    #[test]
    fn deterministic_entropy_provider_pins_guest_randomness() {
        use crate::entropy::{DeterministicEntropy, Entropy};

        let wasm = build_entropy_test_wasm();
        let seed: u64 = 0;

        // Compute the expected 64-byte stream from the deterministic provider.
        let reference = DeterministicEntropy::new(seed);
        let mut expected = [0_u8; 64];
        assert_eq!(reference.fill_bytes(&mut expected), Ok(()));

        // Pin exact SplitMix64(0) bytes for AT_RANDOM (0..16) and getrandom (16..32).
        assert_eq!(
            expected.get(0..16),
            Some(
                [
                    0xaf, 0xcd, 0x1d, 0x7b, 0x39, 0xa8, 0x20, 0xe2,
                    0xf4, 0x65, 0xb9, 0xa1, 0x6a, 0x9e, 0x78, 0x6e,
                ]
                .as_slice()
            )
        );

        let os1 = WasmOs::new(64 << 20)
            .map(|o| o.with_entropy(Arc::new(DeterministicEntropy::new(seed))));
        assert!(os1.is_ok());
        let Ok(os1) = os1 else { return };
        let res1 = run_async(os1.run_command(&wasm, &["/bin/entropy_test"], &[], b""));
        assert!(res1.is_ok(), "deterministic boot 1 failed: {res1:?}");
        let Ok(out1) = res1 else { return };
        assert_eq!(out1.exit_code, 0, "boot 1 exited {}", out1.exit_code);
        assert_eq!(
            out1.stdout.as_slice(),
            expected.as_slice(),
            "AT_RANDOM, getrandom, /dev/urandom, and /dev/random must consume the deterministic stream in order"
        );

        let os2 = WasmOs::new(64 << 20)
            .map(|o| o.with_entropy(Arc::new(DeterministicEntropy::new(seed))));
        assert!(os2.is_ok());
        let Ok(os2) = os2 else { return };
        let res2 = run_async(os2.run_command(&wasm, &["/bin/entropy_test"], &[], b""));
        assert!(res2.is_ok(), "deterministic boot 2 failed: {res2:?}");
        let Ok(out2) = res2 else { return };
        assert_eq!(out2.exit_code, 0);
        assert_eq!(
            out2.stdout, out1.stdout,
            "two boots with the same deterministic seed must produce identical bytes"
        );
        assert_eq!(os1.budget().used(), 0);
        assert_eq!(os2.budget().used(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn guest_cannot_escape_bind_mount_via_host_symlink_or_remove_mount_root() {
        use std::os::unix::fs::symlink;

        let bytes = fs::read(fixture_bin("dyncall/busybox-v2.wasm")).unwrap_or_default();
        assert!(!bytes.is_empty(), "dyncall/busybox-v2.wasm must exist");

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "wasmos-mount-escape-{}-{nanos}",
            std::process::id()
        ));
        let outside = root.join("outside");
        let mount = root.join("mount");
        let mount_sub = mount.join("sub");
        assert!(fs::create_dir_all(&outside).is_ok());
        assert!(fs::create_dir_all(&mount_sub).is_ok());

        let secret = outside.join("secret.txt");
        let dangling = outside.join("created_outside.txt");
        assert!(fs::write(&secret, b"HOST_SECRET\n").is_ok());
        assert!(fs::write(mount.join("inside.txt"), b"INSIDE_DATA\n").is_ok());
        assert!(symlink("../outside/secret.txt", mount.join("rel_escape")).is_ok());
        assert!(symlink(&secret, mount.join("abs_escape")).is_ok());
        assert!(symlink("../outside/created_outside.txt", mount.join("dangling_escape")).is_ok());
        assert!(symlink("../inside.txt", mount_sub.join("good_link")).is_ok());

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        assert!(rt.is_ok());
        let Ok(rt) = rt else {
            let _ = fs::remove_dir_all(&root);
            return;
        };

        let os_res = WasmOs::new(256 << 20);
        assert!(os_res.is_ok());
        let Ok(os) = os_res else {
            let _ = fs::remove_dir_all(&root);
            return;
        };

        let mut base = BaseImage::new();
        let bb_arc: Arc<[u8]> = Arc::from(bytes);
        base.insert_file("/bin/busybox", 0o755, Arc::clone(&bb_arc));
        for applet in ["sh", "cat", "rmdir", "mv"] {
            base.insert_symlink(&format!("/bin/{applet}"), "/bin/busybox");
        }

        let script = "\
            if cat /mnt/rel_escape >/dev/null 2>&1; then echo LEAK_REL; exit 1; fi; \
            if cat /mnt/abs_escape >/dev/null 2>&1; then echo LEAK_ABS; exit 1; fi; \
            if (echo PWN > /mnt/rel_escape) 2>/dev/null; then echo WRITE_REL; exit 1; fi; \
            if (echo PWN > /mnt/abs_escape) 2>/dev/null; then echo WRITE_ABS; exit 1; fi; \
            if (echo PWN > /mnt/dangling_escape) 2>/dev/null; then echo WRITE_DANGLING; exit 1; fi; \
            if rmdir /mnt 2>/dev/null; then echo RMDIR_MOUNT; exit 1; fi; \
            if mv /mnt /mnt2 2>/dev/null; then echo MV_MOUNT; exit 1; fi; \
            cat /mnt/sub/good_link && echo WRITTEN > /mnt/guest_out.txt && echo CONTAINED_OK\
        ";

        let cfg = VmRunConfig {
            base_image: base,
            binds: vec![crate::vfs::BindMount {
                guest_prefix: "/mnt".to_string(),
                host_root: mount.clone(),
                read_only: false,
            }],
            argv: vec!["/bin/sh".to_string(), "-c".to_string(), script.to_string()],
            env: vec!["PATH=/bin".to_string()],
            workdir: "/".to_string(),
            interactive_tty: false,
            raw_host_tty: false,
            initial_winsize: WinSize::default(),
            initial_stdin: Vec::new(),
            network: crate::net::NetworkConfig::default(),
        };

        let run_res = rt.block_on(os.run_vm(cfg, None, None));
        assert!(run_res.is_ok(), "mount containment VM failed: {run_res:?}");
        if let Ok(out) = run_res {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(
                out.exit_code, 0,
                "guest script failed ({}):\nstdout: {stdout}\nstderr: {stderr}",
                out.exit_code
            );
            assert!(stdout.contains("INSIDE_DATA"), "missing internal symlink read: {stdout}");
            assert!(stdout.contains("CONTAINED_OK"), "missing CONTAINED_OK: {stdout}");
            assert!(!stdout.contains("HOST_SECRET"), "host secret leaked into stdout!");
        }

        assert_eq!(fs::read(&secret).ok().as_deref(), Some(b"HOST_SECRET\n".as_slice()));
        assert!(!dangling.exists(), "dangling symlink must not create outside file");
        assert!(mount.exists(), "mount root directory must still exist on host");
        assert_eq!(
            fs::read(mount.join("guest_out.txt")).ok().as_deref(),
            Some(b"WRITTEN\n".as_slice())
        );
        assert_eq!(os.budget().used(), 0);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn guest_truncate_3g_in_256m_os_fails_without_allocating() {
        let bytes = fs::read(fixture_bin("dyncall/busybox-v2.wasm")).unwrap_or_default();
        assert!(!bytes.is_empty(), "dyncall/busybox-v2.wasm must exist");

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        assert!(rt.is_ok());
        let Ok(rt) = rt else { return };

        let os_res = WasmOs::new(256 << 20);
        assert!(os_res.is_ok());
        let Ok(os) = os_res else { return };

        let mut base = BaseImage::new();
        let bb_arc: Arc<[u8]> = Arc::from(bytes);
        base.insert_file("/bin/busybox", 0o755, Arc::clone(&bb_arc));
        for applet in ["sh", "truncate"] {
            base.insert_symlink(&format!("/bin/{applet}"), "/bin/busybox");
        }

        let cfg = VmRunConfig {
            base_image: base,
            binds: Vec::new(),
            argv: vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "if truncate -s 3G /tmp/huge.bin 2>/dev/null; then exit 1; fi; echo TRUNCATE_REJECTED".to_string(),
            ],
            env: vec!["PATH=/bin".to_string()],
            workdir: "/".to_string(),
            interactive_tty: false,
            raw_host_tty: false,
            initial_winsize: WinSize::default(),
            initial_stdin: Vec::new(),
            network: crate::net::NetworkConfig::default(),
        };

        let run_res = rt.block_on(os.run_vm(cfg, None, None));
        assert!(run_res.is_ok(), "truncate test VM failed: {run_res:?}");
        if let Ok(out) = run_res {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.exit_code, 0, "stdout={stdout}\nstderr={stderr}");
            assert!(stdout.contains("TRUNCATE_REJECTED"), "stdout={stdout}");
        }
        assert_eq!(os.budget().used(), 0);
    }

    #[test]
    fn pipe_streams_300mb_in_128mb_os_with_bounded_budget() {
        let bytes = fs::read(fixture_bin("dyncall/busybox-v2.wasm")).unwrap_or_default();
        assert!(!bytes.is_empty(), "dyncall/busybox-v2.wasm must exist");

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        assert!(rt.is_ok());
        let Ok(rt) = rt else { return };

        let os_res = WasmOs::new(128 << 20);
        assert!(os_res.is_ok());
        let Ok(os) = os_res else { return };

        let mut base = BaseImage::new();
        let bb_arc: Arc<[u8]> = Arc::from(bytes);
        base.insert_file("/bin/busybox", 0o755, Arc::clone(&bb_arc));
        for applet in ["sh", "dd", "wc"] {
            base.insert_symlink(&format!("/bin/{applet}"), "/bin/busybox");
        }

        // Stream 300 MiB (4800 * 64 KiB = 314,572,800 bytes) through one pipe in a 128 MiB OS.
        let cfg = VmRunConfig {
            base_image: base,
            binds: Vec::new(),
            argv: vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "dd if=/dev/zero bs=65536 count=4800 2>/dev/null | wc -c".to_string(),
            ],
            env: vec!["PATH=/bin".to_string()],
            workdir: "/".to_string(),
            interactive_tty: false,
            raw_host_tty: false,
            initial_winsize: WinSize::default(),
            initial_stdin: Vec::new(),
            network: crate::net::NetworkConfig::default(),
        };

        let run_res = rt.block_on(os.run_vm(cfg, None, None));
        assert!(run_res.is_ok(), "300 MB pipe test failed: {run_res:?}");
        if let Ok(out) = run_res {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.exit_code, 0, "stdout={stdout}\nstderr={stderr}");
            assert_eq!(
                stdout.trim(),
                "314572800",
                "expected 300 MiB (314572800 bytes) through pipe; stdout={stdout}\nstderr={stderr}"
            );
        }
        assert_eq!(os.budget().used(), 0, "all pipe and process memory must be released");
    }

    #[test]
    fn pipe_ring_buffer_wraps_cleanly_and_releases_budget_on_drop() {
        use super::PipeRingBuf;
        use crate::budget::MemoryBudget;

        let budget = MemoryBudget::new(16);
        {
            let ring = PipeRingBuf::new(&budget, 16);
            assert!(ring.is_ok());
            let Ok(mut ring) = ring else { return };
            assert_eq!(budget.used(), 16);
            assert_eq!(ring.free_space(), 16);

            assert_eq!(ring.write(b"0123456789"), 10);
            assert_eq!(ring.len(), 10);
            assert_eq!(ring.free_space(), 6);
            assert_eq!(ring.read(6), b"012345");
            assert_eq!(ring.len(), 4);
            assert_eq!(ring.free_space(), 12);

            // Wrap around the end of the 16-byte backing slice.
            assert_eq!(ring.write(b"ABCDEFGHIJKLMNOP"), 12);
            assert_eq!(ring.len(), 16);
            assert_eq!(ring.free_space(), 0);
            assert_eq!(ring.write(b"ignored"), 0);
            assert_eq!(ring.read(16), b"6789ABCDEFGHIJKL");
            assert!(ring.is_empty());
            assert_eq!(ring.free_space(), 16);
        }
        assert_eq!(budget.used(), 0);
    }

    mod engine_safepoint_tests {
        use super::*;
        use super::super::{kernel_block, EXPORT_SIGNAL_POLL};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;
        use wasmtime::{
            Caller, Config, Engine, FiberStep, Func, FuncType, Global, Linker, Memory,
            MemoryTypeBuilder, Module, Store, Tag, TagType, ValType,
        };

        type TestResult = wasmtime::Result<()>;
        type DefinedFunc = (u32, Vec<(u32, u8)>, Vec<u8>);

        #[derive(Default)]
        struct WasmMod {
            target_flags: Option<u32>,
            types: Vec<(Vec<u8>, Vec<u8>)>,
            import_mem64_min: Option<u64>,
            import_kb_global: bool,
            import_funcs: Vec<(&'static str, &'static str, u32)>,
            import_tags: Vec<(&'static str, &'static str, u32)>,
            defined_funcs: Vec<DefinedFunc>,
            table64_min: Option<u64>,
            tags: Vec<u32>,
            globals: Vec<(u8, bool, i64)>,
            exports: Vec<(&'static str, u8, u32)>,
            elem_at_2: Vec<u32>,
            data_segs: Vec<(i64, Vec<u8>)>,
        }

        impl WasmMod {
            fn add_type(&mut self, params: &[u8], results: &[u8]) -> u32 {
                let idx = u32::try_from(self.types.len()).unwrap_or(0);
                self.types.push((params.to_vec(), results.to_vec()));
                idx
            }

            fn encode(&self) -> Vec<u8> {
                let mut wasm = b"\0asm\x01\0\0\0".to_vec();

                if let Some(flags) = self.target_flags {
                    let hdr = TargetHeader {
                        major: wasmos_abi::TARGET_ABI_MAJOR,
                        minor: wasmos_abi::TARGET_ABI_MINOR,
                        profile: wasmos_abi::TARGET_PROFILE_WASM64_MUSL,
                        flags,
                    };
                    let mut custom = Vec::new();
                    push_str(&mut custom, wasmos_abi::TARGET_SECTION_NAME);
                    custom.extend_from_slice(&hdr.encode());
                    push_section(&mut wasm, 0, &custom);
                }

                if !self.types.is_empty() {
                    let mut sec = Vec::new();
                    push_uleb(&mut sec, u64::try_from(self.types.len()).unwrap_or(0));
                    for (params, results) in &self.types {
                        sec.push(0x60);
                        push_uleb(&mut sec, u64::try_from(params.len()).unwrap_or(0));
                        sec.extend_from_slice(params);
                        push_uleb(&mut sec, u64::try_from(results.len()).unwrap_or(0));
                        sec.extend_from_slice(results);
                    }
                    push_section(&mut wasm, 1, &sec);
                }

                let imp_count = usize::from(self.import_mem64_min.is_some())
                    .saturating_add(usize::from(self.import_kb_global))
                    .saturating_add(self.import_funcs.len())
                    .saturating_add(self.import_tags.len());
                if imp_count > 0 {
                    let mut sec = Vec::new();
                    push_uleb(&mut sec, u64::try_from(imp_count).unwrap_or(0));
                    if let Some(min_pages) = self.import_mem64_min {
                        push_str(&mut sec, "submilli");
                        push_str(&mut sec, "memory");
                        sec.push(0x02);
                        sec.push(0x04);
                        push_uleb(&mut sec, min_pages);
                    }
                    if self.import_kb_global {
                        push_str(&mut sec, "submilli");
                        push_str(&mut sec, "__kernel_block");
                        sec.push(0x03);
                        sec.push(0x7e);
                        sec.push(0x01);
                    }
                    for &(m, name, ty_idx) in &self.import_funcs {
                        push_str(&mut sec, m);
                        push_str(&mut sec, name);
                        sec.push(0x00);
                        push_uleb(&mut sec, u64::from(ty_idx));
                    }
                    for &(m, name, ty_idx) in &self.import_tags {
                        push_str(&mut sec, m);
                        push_str(&mut sec, name);
                        sec.push(0x04);
                        sec.push(0x00);
                        push_uleb(&mut sec, u64::from(ty_idx));
                    }
                    push_section(&mut wasm, 2, &sec);
                }

                if !self.defined_funcs.is_empty() {
                    let mut sec = Vec::new();
                    push_uleb(&mut sec, u64::try_from(self.defined_funcs.len()).unwrap_or(0));
                    for (ty_idx, _, _) in &self.defined_funcs {
                        push_uleb(&mut sec, u64::from(*ty_idx));
                    }
                    push_section(&mut wasm, 3, &sec);
                }

                if let Some(min_elems) = self.table64_min {
                    let mut sec = Vec::new();
                    push_uleb(&mut sec, 1);
                    sec.push(0x70);
                    sec.push(0x04);
                    push_uleb(&mut sec, min_elems);
                    push_section(&mut wasm, 4, &sec);
                }

                if !self.tags.is_empty() {
                    let mut sec = Vec::new();
                    push_uleb(&mut sec, u64::try_from(self.tags.len()).unwrap_or(0));
                    for &ty_idx in &self.tags {
                        sec.push(0x00);
                        push_uleb(&mut sec, u64::from(ty_idx));
                    }
                    push_section(&mut wasm, 13, &sec);
                }

                if !self.globals.is_empty() {
                    let mut sec = Vec::new();
                    push_uleb(&mut sec, u64::try_from(self.globals.len()).unwrap_or(0));
                    for &(vty, mutable, init) in &self.globals {
                        sec.push(vty);
                        sec.push(u8::from(mutable));
                        sec.push(if vty == 0x7e { 0x42 } else { 0x41 });
                        push_sleb(&mut sec, init);
                        sec.push(0x0b);
                    }
                    push_section(&mut wasm, 6, &sec);
                }

                if !self.exports.is_empty() {
                    let mut sec = Vec::new();
                    push_uleb(&mut sec, u64::try_from(self.exports.len()).unwrap_or(0));
                    for &(name, kind, idx) in &self.exports {
                        push_str(&mut sec, name);
                        sec.push(kind);
                        push_uleb(&mut sec, u64::from(idx));
                    }
                    push_section(&mut wasm, 7, &sec);
                }

                if !self.elem_at_2.is_empty() {
                    let mut sec = Vec::new();
                    push_uleb(&mut sec, 1);
                    sec.push(0x02); // active segment with explicit table index
                    push_uleb(&mut sec, 0); // table 0
                    sec.push(0x42); // i64.const 2
                    push_sleb(&mut sec, 2);
                    sec.push(0x0b);
                    sec.push(0x00); // func indices
                    push_uleb(&mut sec, u64::try_from(self.elem_at_2.len()).unwrap_or(0));
                    for &fidx in &self.elem_at_2 {
                        push_uleb(&mut sec, u64::from(fidx));
                    }
                    push_section(&mut wasm, 9, &sec);
                }

                if !self.defined_funcs.is_empty() {
                    let mut sec = Vec::new();
                    push_uleb(&mut sec, u64::try_from(self.defined_funcs.len()).unwrap_or(0));
                    for (_, locals, ops) in &self.defined_funcs {
                        let mut body = Vec::new();
                        push_uleb(&mut body, u64::try_from(locals.len()).unwrap_or(0));
                        for &(count, vty) in locals {
                            push_uleb(&mut body, u64::from(count));
                            body.push(vty);
                        }
                        body.extend_from_slice(ops);
                        body.push(0x0b);
                        push_uleb(&mut sec, u64::try_from(body.len()).unwrap_or(0));
                        sec.extend_from_slice(&body);
                    }
                    push_section(&mut wasm, 10, &sec);
                }

                if !self.data_segs.is_empty() {
                    let mut sec = Vec::new();
                    push_uleb(&mut sec, u64::try_from(self.data_segs.len()).unwrap_or(0));
                    for (addr, payload) in &self.data_segs {
                        sec.push(0x00);
                        sec.push(0x42);
                        push_sleb(&mut sec, *addr);
                        sec.push(0x0b);
                        push_uleb(&mut sec, u64::try_from(payload.len()).unwrap_or(0));
                        sec.extend_from_slice(payload);
                    }
                    push_section(&mut wasm, 11, &sec);
                }

                wasm
            }
        }

        fn op_i32(b: &mut Vec<u8>, v: i32) {
            b.push(0x41);
            push_sleb(b, i64::from(v));
        }

        fn op_i64(b: &mut Vec<u8>, v: i64) {
            b.push(0x42);
            push_sleb(b, v);
        }

        fn op_mem(b: &mut Vec<u8>, opcode: u8, align: u8, off: u64) {
            b.push(opcode);
            b.push(align);
            push_uleb(b, off);
        }

        fn op_call(b: &mut Vec<u8>, func_idx: u32) {
            b.push(0x10);
            push_uleb(b, u64::from(func_idx));
        }

        fn safepoint_engine() -> wasmtime::Result<Engine> {
            let mut cfg = Config::new();
            cfg.epoch_interruption(true);
            cfg.wasm_memory64(true);
            cfg.wasm_exceptions(true);
            cfg.wasm_tail_call(true);
            Engine::new(&cfg)
        }

        fn step_fiber_until_global_eq(
            engine: &Engine,
            store: &mut Store<()>,
            fid: u64,
            flag_global: &Global,
            expected: i32,
        ) -> TestResult {
            let stop = Arc::new(AtomicBool::new(false));
            let stop_bg = Arc::clone(&stop);
            let eng_bg = engine.clone();
            let handle = std::thread::spawn(move || {
                while !stop_bg.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(1));
                    eng_bg.increment_epoch();
                }
            });
            let res = (|| -> TestResult {
                loop {
                    let step = run_async(store.step_task_fiber(fid))?;
                    assert_eq!(step, FiberStep::Suspended);
                    if flag_global.get(&mut *store).i32() == Some(expected) {
                        return Ok(());
                    }
                }
            })();
            stop.store(true, Ordering::Relaxed);
            let _ = handle.join();
            res
        }

        /// Emit standard ABI v2 `__submilli_signal_poll` loop calling `SYS_sigdeliver` (`deliver_idx`),
        /// dispatching `(param i32)` handler (`handler_ty`) on table 0, and calling `SYS_rt_sigreturn`
        /// (`sigreturn_idx`), updating `sig_depth` via `submilli.__kernel_block` (`kb_global`) and
        /// `__stack_pointer` (`sp_global`).
        fn build_v2_signal_poll_ops(
            deliver_idx: u32,
            sigreturn_idx: u32,
            handler_ty: u32,
            sp_global: u32,
            kb_global: u32,
        ) -> (Vec<(u32, u8)>, Vec<u8>) {
            let mut b = Vec::new();
            b.extend_from_slice(&[0x03, 0x40]); // loop
            b.push(0x23);
            push_uleb(&mut b, u64::from(sp_global));
            op_call(&mut b, deliver_idx);
            b.extend_from_slice(&[0x22, 0x00]); // local.tee 0 (frame)
            b.push(0x50); // i64.eqz
            b.extend_from_slice(&[0x04, 0x40, 0x0f, 0x0b]); // if { return }
            // saved_sp = sp; sp = frame
            b.push(0x23);
            push_uleb(&mut b, u64::from(sp_global));
            b.extend_from_slice(&[0x21, 0x01, 0x20, 0x00, 0x24]);
            push_uleb(&mut b, u64::from(sp_global));
            // kb.sig_depth += 1
            b.push(0x23);
            push_uleb(&mut b, u64::from(kb_global));
            b.push(0x23);
            push_uleb(&mut b, u64::from(kb_global));
            op_mem(&mut b, 0x28, 2, kernel_block::SIG_DEPTH_OFFSET);
            op_i32(&mut b, 1);
            b.push(0x6a);
            op_mem(&mut b, 0x36, 2, kernel_block::SIG_DEPTH_OFFSET);
            // call_indirect(i32.load(frame + 12), i64.load(frame + 0))
            b.extend_from_slice(&[0x20, 0x00]);
            op_mem(&mut b, 0x28, 2, 12);
            b.extend_from_slice(&[0x20, 0x00]);
            op_mem(&mut b, 0x29, 3, 0);
            b.push(0x11);
            push_uleb(&mut b, u64::from(handler_ty));
            push_uleb(&mut b, 0);
            // kb.sig_depth -= 1
            b.push(0x23);
            push_uleb(&mut b, u64::from(kb_global));
            b.push(0x23);
            push_uleb(&mut b, u64::from(kb_global));
            op_mem(&mut b, 0x28, 2, kernel_block::SIG_DEPTH_OFFSET);
            op_i32(&mut b, 1);
            b.push(0x6b);
            op_mem(&mut b, 0x36, 2, kernel_block::SIG_DEPTH_OFFSET);
            // sp = saved_sp
            b.extend_from_slice(&[0x20, 0x01, 0x24]);
            push_uleb(&mut b, u64::from(sp_global));
            // SYS_rt_sigreturn(frame); drop; br 0; end loop
            b.extend_from_slice(&[0x20, 0x00]);
            op_call(&mut b, sigreturn_idx);
            b.extend_from_slice(&[0x1a, 0x0c, 0x00, 0x0b]);
            (vec![(2, 0x7e)], b)
        }

        // M0-20 Test 1: Fast-path loop execution has no spurious polls across normal epoch ticks,
        // and runs the poll only when requested on the Store.
        #[test]
        fn safepoint_fast_path_loop_matches_unpolled_module_without_spurious_polls() -> TestResult {
            let engine = safepoint_engine()?;

            let build_sum_mod = |with_poll: bool| -> Vec<u8> {
                let mut m = WasmMod::default();
                let ty_sum = m.add_type(&[0x7e], &[]); // (i64) -> () (writes result to global 0)
                let ty_poll = m.add_type(&[], &[]); // () -> ()
                m.globals.push((0x7e, true, 0)); // global 0: result_sum

                // locals: param 0 = n (i64), local 1 = i (i64), local 2 = acc (i64)
                let mut sum_ops = Vec::new();
                sum_ops.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // block { loop {
                sum_ops.extend_from_slice(&[0x20, 0x01, 0x20, 0x00, 0x51]); // i == n
                sum_ops.extend_from_slice(&[0x0d, 0x01]); // br_if 1
                sum_ops.extend_from_slice(&[0x20, 0x01]);
                op_i64(&mut sum_ops, 1);
                sum_ops.extend_from_slice(&[0x7c, 0x22, 0x01]); // i = i + 1
                sum_ops.extend_from_slice(&[0x20, 0x02, 0x7c, 0x21, 0x02]); // acc += i
                sum_ops.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]); // br 0; end; end
                sum_ops.extend_from_slice(&[0x20, 0x02, 0x24, 0x00]); // global 0 = acc
                m.defined_funcs.push((ty_sum, vec![(2, 0x7e)], sum_ops));
                m.exports.push(("sum", 0x00, 0));
                m.exports.push(("result_sum", 0x03, 0));

                if with_poll {
                    m.globals.push((0x7f, true, 0)); // global 1: poll_calls
                    let mut poll_ops = Vec::new();
                    poll_ops.extend_from_slice(&[0x23, 0x01]);
                    op_i32(&mut poll_ops, 1);
                    poll_ops.extend_from_slice(&[0x6a, 0x24, 0x01]); // poll_calls += 1
                    m.defined_funcs.push((ty_poll, Vec::new(), poll_ops));
                    m.exports.push((EXPORT_SIGNAL_POLL, 0x00, 1));
                    m.exports.push(("poll_calls", 0x03, 1));
                }
                m.encode()
            };

            let mod_unpolled = Module::new(&engine, build_sum_mod(false))?;
            let mod_polled = Module::new(&engine, build_sum_mod(true))?;
            assert!(!mod_unpolled.serialize()?.is_empty());
            assert!(!mod_polled.serialize()?.is_empty());

            let mut store_u = Store::new(&engine, ());
            store_u.epoch_deadline_release_task_fiber(1);
            store_u.set_epoch_deadline(1);
            let inst_u = run_async(Linker::new(&engine).instantiate_async(&mut store_u, &mod_unpolled))?;
            let sum_u = inst_u.get_typed_func::<i64, ()>(&mut store_u, "sum")?;
            let res_u_g = inst_u
                .get_global(&mut store_u, "result_sum")
                .ok_or_else(|| wasmtime::Error::msg("missing result_sum"))?;
            let fid_u = store_u.spawn_task_fiber(sum_u, 5_000_000_i64)?;
            loop {
                match run_async(store_u.step_task_fiber(fid_u))? {
                    FiberStep::Completed => break,
                    FiberStep::Suspended => {}
                }
            }

            let mut store_p = Store::new(&engine, ());
            store_p.epoch_deadline_release_task_fiber(1);
            store_p.set_epoch_deadline(1);
            let inst_p = run_async(Linker::new(&engine).instantiate_async(&mut store_p, &mod_polled))?;
            let sum_p = inst_p.get_typed_func::<i64, ()>(&mut store_p, "sum")?;
            let res_p_g = inst_p
                .get_global(&mut store_p, "result_sum")
                .ok_or_else(|| wasmtime::Error::msg("missing result_sum"))?;
            let poll_calls_g = inst_p
                .get_global(&mut store_p, "poll_calls")
                .ok_or_else(|| wasmtime::Error::msg("missing poll_calls"))?;

            // Run across forced epoch ticks WITHOUT requesting a signal poll: zero polls may fire.
            engine.increment_epoch();
            let fid_p = store_p.spawn_task_fiber(sum_p.clone(), 5_000_000_i64)?;
            let mut ticks = 0_u32;
            loop {
                match run_async(store_p.step_task_fiber(fid_p))? {
                    FiberStep::Completed => break,
                    FiberStep::Suspended => {
                        ticks = ticks.saturating_add(1);
                    }
                }
            }
            assert!(ticks >= 1, "expected at least one epoch yield");
            assert_eq!(res_u_g.get(&mut store_u).i64(), Some(12_500_002_500_000));
            assert_eq!(res_p_g.get(&mut store_p).i64(), Some(12_500_002_500_000));
            assert_eq!(poll_calls_g.get(&mut store_p).i32(), Some(0));

            // Now request a signal poll and step across one epoch tick: exactly 1 poll fires.
            store_p.set_epoch_deadline(1);
            engine.increment_epoch();
            store_p.request_signal_poll();
            let fid_p2 = store_p.spawn_task_fiber(sum_p, 1000_i64)?;
            assert_eq!(run_async(store_p.step_task_fiber(fid_p2))?, FiberStep::Completed);
            assert_eq!(res_p_g.get(&mut store_p).i64(), Some(500_500));
            assert_eq!(poll_calls_g.get(&mut store_p).i32(), Some(1));
            Ok(())
        }

        // A poll requested while a module that has no `__submilli_signal_poll` is running cannot
        // be made, and must not stop that module from being preempted. The epoch slow path once
        // kept the request bit (bit 63) in the deadline it caches in such a module, and a loop
        // with no calls never reached a deadline again.
        #[test]
        fn requested_poll_in_a_module_without_one_keeps_it_preemptible() -> TestResult {
            let engine = safepoint_engine()?;
            let mut m = WasmMod::default();
            let ty_sum = m.add_type(&[0x7e], &[]); // (i64) -> ()
            m.globals.push((0x7e, true, 0)); // global 0: result
            // param 0 = n, local 1 = i, local 2 = acc; no call inside the loop
            let mut ops = Vec::new();
            ops.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // block { loop {
            ops.extend_from_slice(&[0x20, 0x01, 0x20, 0x00, 0x51, 0x0d, 0x01]); // br_if i == n
            ops.extend_from_slice(&[0x20, 0x01]);
            op_i64(&mut ops, 1);
            ops.extend_from_slice(&[0x7c, 0x22, 0x01]); // i = i + 1
            ops.extend_from_slice(&[0x20, 0x02, 0x7c, 0x21, 0x02]); // acc += i
            ops.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]); // br 0 } }
            ops.extend_from_slice(&[0x20, 0x02, 0x24, 0x00]); // result = acc
            m.defined_funcs.push((ty_sum, vec![(2, 0x7e)], ops));
            m.exports.push(("sum", 0x00, 0));
            m.exports.push(("result", 0x03, 0));
            let module = Module::new(&engine, m.encode())?;

            let mut store = Store::new(&engine, ());
            store.epoch_deadline_release_task_fiber(1);
            store.set_epoch_deadline(1);
            let inst = run_async(Linker::new(&engine).instantiate_async(&mut store, &module))?;
            let sum = inst.get_typed_func::<i64, ()>(&mut store, "sum")?;
            let result = inst
                .get_global(&mut store, "result")
                .ok_or_else(|| wasmtime::Error::msg("missing result"))?;

            let stop = Arc::new(AtomicBool::new(false));
            let ticker = {
                let (engine, stop) = (engine.clone(), Arc::clone(&stop));
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(1));
                        engine.increment_epoch();
                    }
                })
            };
            // Long enough to span many ticks.
            let n: i64 = 400_000_000;
            store.request_signal_poll();
            let fid = store.spawn_task_fiber(sum, n)?;
            let mut suspensions = 0_u32;
            let outcome = loop {
                match run_async(store.step_task_fiber(fid)) {
                    Ok(FiberStep::Completed) => break Ok(()),
                    Ok(FiberStep::Suspended) => suspensions = suspensions.saturating_add(1),
                    Err(e) => break Err(e),
                }
            };
            stop.store(true, Ordering::Relaxed);
            let _ = ticker.join();
            outcome?;

            let expected = n.checked_mul(n.saturating_add(1)).map(|x| x / 2);
            assert_eq!(result.get(&mut store).i64(), expected);
            assert!(
                suspensions >= 2,
                "the loop was preempted {suspensions} times after the poll request"
            );
            Ok(())
        }

        // M0-20 Test 2: A handler interrupts literal `for(;;){}` (`(loop (br 0))`) both when
        // `__submilli_signal_poll` is defined/exported (end-to-end under WasmOs) and when it is
        // imported (`env.__submilli_signal_poll` across linked modules).
        #[test]
        fn engine_safepoint_interrupts_call_free_infinite_loop_static_and_imported() -> TestResult {
            let mut m = WasmMod {
                target_flags: Some(0),
                import_mem64_min: Some(4),
                import_kb_global: true,
                table64_min: Some(4),
                ..WasmMod::default()
            };
            let ty_sigact = m.add_type(&[0x7f, 0x7e, 0x7e, 0x7e], &[0x7e]);
            let ty_tclone = m.add_type(&[0x7e, 0x7e, 0x7e, 0x7e, 0x7e], &[0x7e]);
            let ty_getpid = m.add_type(&[], &[0x7e]);
            let ty_kill = m.add_type(&[0x7f, 0x7f], &[0x7e]);
            let ty_sleep = m.add_type(&[0x7e, 0x7e], &[0x7e]);
            let ty_i64_i64 = m.add_type(&[0x7e], &[0x7e]);
            let ty_write = m.add_type(&[0x7f, 0x7e, 0x7e], &[0x7e]);
            let ty_exit = m.add_type(&[0x7f], &[0x7e]);
            let ty_void = m.add_type(&[], &[]);
            let ty_i64_void = m.add_type(&[0x7e], &[]);
            let ty_handler = m.add_type(&[0x7f], &[]);

            m.import_funcs = vec![
                ("linux", "SYS_rt_sigaction", ty_sigact), // 0
                ("linux", "SYS_thread_clone", ty_tclone), // 1
                ("linux", "SYS_getpid", ty_getpid),       // 2
                ("linux", "SYS_kill", ty_kill),           // 3
                ("linux", "SYS_nanosleep", ty_sleep),     // 4
                ("linux", "SYS_sigdeliver", ty_i64_i64),  // 5
                ("linux", "SYS_rt_sigreturn", ty_i64_i64),// 6
                ("linux", "SYS_write", ty_write),         // 7
                ("linux", "SYS_exit", ty_exit),           // 8
                ("linux", "SYS_exit_group", ty_exit),     // 9
            ];

            // global 0 = imported submilli.__kernel_block, global 1 = __stack_pointer, global 2 = __tls_base
            m.globals = vec![
                (0x7e, true, 0x3_0000),
                (0x7e, true, 0x1_0000),
            ];

            // Func 10: `_start` -> install SIGUSR1 (10) handler = table slot 2 (func 14), spawn worker, `(loop (br 0))`!
            let mut f_start = Vec::new();
            op_i64(&mut f_start, 0x1_2000);
            op_i64(&mut f_start, 2);
            op_mem(&mut f_start, 0x37, 3, 0);
            op_i32(&mut f_start, 10);
            op_i64(&mut f_start, 0x1_2000);
            op_i64(&mut f_start, 0);
            op_i64(&mut f_start, 8);
            op_call(&mut f_start, 0);
            f_start.push(0x1a);
            op_i64(&mut f_start, 0x1_1010);
            op_i64(&mut f_start, 0x1_0800);
            op_mem(&mut f_start, 0x37, 3, 0);
            op_i64(&mut f_start, 0x0121_0f00);
            op_i64(&mut f_start, 0x2_8000);
            op_i64(&mut f_start, 0);
            op_i64(&mut f_start, 0x1_1000);
            op_i64(&mut f_start, 0x1_1100);
            op_call(&mut f_start, 1);
            f_start.push(0x1a);
            op_i64(&mut f_start, 0x1_2100);
            op_i32(&mut f_start, 1);
            op_mem(&mut f_start, 0x36, 2, 0);
            // Literal `for(;;){}`: zero calls and zero memory loads inside the loop!
            f_start.extend_from_slice(&[0x03, 0x40, 0x0c, 0x00, 0x0b]);

            // Func 11: `__submilli_thread_start(boot: i64)`
            let mut f_worker = Vec::new();
            f_worker.extend_from_slice(&[0x03, 0x40]);
            op_i64(&mut f_worker, 0x1_2100);
            op_mem(&mut f_worker, 0x28, 2, 0);
            f_worker.extend_from_slice(&[0x45, 0x0d, 0x00, 0x0b]);
            op_i64(&mut f_worker, 0x1_2208);
            op_i64(&mut f_worker, 6_000_000);
            op_mem(&mut f_worker, 0x37, 3, 0);
            op_i64(&mut f_worker, 0x1_2200);
            op_i64(&mut f_worker, 0);
            op_call(&mut f_worker, 4);
            f_worker.push(0x1a);
            op_call(&mut f_worker, 2);
            f_worker.push(0xa7);
            op_i32(&mut f_worker, 10);
            op_call(&mut f_worker, 3);
            f_worker.push(0x1a);
            f_worker.extend_from_slice(&[0x03, 0x40]);
            op_i64(&mut f_worker, 0x1_2300);
            op_mem(&mut f_worker, 0x28, 2, 0);
            f_worker.extend_from_slice(&[0x45, 0x0d, 0x00, 0x0b]);
            op_i64(&mut f_worker, 0x1_2200);
            op_i64(&mut f_worker, 0);
            op_call(&mut f_worker, 4);
            f_worker.push(0x1a);
            op_call(&mut f_worker, 2);
            f_worker.push(0xa7);
            op_i32(&mut f_worker, 10);
            op_call(&mut f_worker, 3);
            f_worker.push(0x1a);
            op_i32(&mut f_worker, 0);
            op_call(&mut f_worker, 8);
            f_worker.push(0x1a);

            let f_tls = vec![0x20, 0x00, 0x24, 0x02];
            let (poll_locals, f_poll) = build_v2_signal_poll_ops(5, 6, ty_handler, 1, 0);

            let mut f_handler = Vec::new();
            f_handler.extend_from_slice(&[0x20, 0x00]);
            op_i32(&mut f_handler, 10);
            f_handler.push(0x47);
            f_handler.extend_from_slice(&[0x04, 0x40]);
            op_i32(&mut f_handler, 55);
            op_call(&mut f_handler, 9);
            f_handler.extend_from_slice(&[0x1a, 0x0b]);

            f_handler.extend_from_slice(&[0x23, 0x00]);
            op_mem(&mut f_handler, 0x28, 2, kernel_block::SIG_DEPTH_OFFSET);
            op_i32(&mut f_handler, 1);
            f_handler.push(0x47);
            f_handler.extend_from_slice(&[0x04, 0x40]);
            op_i32(&mut f_handler, 56);
            op_call(&mut f_handler, 9);
            f_handler.extend_from_slice(&[0x1a, 0x0b]);

            op_i64(&mut f_handler, 0x1_2300);
            op_i64(&mut f_handler, 0x1_2300);
            op_mem(&mut f_handler, 0x28, 2, 0);
            op_i32(&mut f_handler, 1);
            f_handler.push(0x6a);
            op_mem(&mut f_handler, 0x36, 2, 0);

            op_i64(&mut f_handler, 0x1_2300);
            op_mem(&mut f_handler, 0x28, 2, 0);
            op_i32(&mut f_handler, 1);
            f_handler.push(0x46);
            f_handler.extend_from_slice(&[0x04, 0x40]);
            op_i32(&mut f_handler, 1);
            op_i64(&mut f_handler, 0x1_2400);
            op_i64(&mut f_handler, 4);
            op_call(&mut f_handler, 7);
            f_handler.extend_from_slice(&[0x1a, 0x05]);
            op_i32(&mut f_handler, 1);
            op_i64(&mut f_handler, 0x1_2404);
            op_i64(&mut f_handler, 4);
            op_call(&mut f_handler, 7);
            f_handler.push(0x1a);
            op_i32(&mut f_handler, 0);
            op_call(&mut f_handler, 9);
            f_handler.extend_from_slice(&[0x1a, 0x0b]);

            m.defined_funcs = vec![
                (ty_void, Vec::new(), f_start),
                (ty_i64_void, Vec::new(), f_worker),
                (ty_i64_void, Vec::new(), f_tls),
                (ty_void, poll_locals, f_poll),
                (ty_handler, Vec::new(), f_handler),
            ];
            m.elem_at_2 = vec![14];
            m.exports = vec![
                ("_start", 0x00, 10),
                ("__submilli_thread_start", 0x00, 11),
                ("__wasm_init_tls", 0x00, 12),
                (EXPORT_SIGNAL_POLL, 0x00, 13),
                ("__stack_pointer", 0x03, 1),
                ("__tls_base", 0x03, 2),
                ("__indirect_function_table", 0x01, 0),
            ];
            m.data_segs = vec![(0x1_2400, b"ONE\nTWO\n".to_vec())];

            let os = WasmOs::new(64 << 20).map_err(|e| wasmtime::Error::msg(format!("{e:?}")))?;
            let out = run_async(os.run_command(&m.encode(), &["/bin/spin_sig"], &[], b""))
                .map_err(|e| wasmtime::Error::msg(format!("{e:?}")))?;
            assert_eq!(out.exit_code, 0);
            assert_eq!(out.stdout, b"ONE\nTWO\n");
            assert_eq!(os.budget().used(), 0);

            // Part B: Imported `env.__submilli_signal_poll` interrupts `(loop (br 0))` in a separate module.
            let engine = safepoint_engine()?;
            let mut store = Store::new(&engine, ());
            let tag_ty = TagType::new(FuncType::new(&engine, [ValType::I64], []));
            let done_tag = Tag::new(&mut store, &tag_ty)?;

            let mut libc_m = WasmMod::default();
            let libc_void = libc_m.add_type(&[], &[]);
            let libc_tag_ty = libc_m.add_type(&[0x7e], &[]);
            libc_m.import_tags.push(("env", "done", libc_tag_ty));
            let mut libc_poll_ops = Vec::new();
            op_i64(&mut libc_poll_ops, 42);
            libc_poll_ops.extend_from_slice(&[0x08, 0x00]); // throw tag 0
            libc_m.defined_funcs.push((libc_void, Vec::new(), libc_poll_ops));
            libc_m.exports.push((EXPORT_SIGNAL_POLL, 0x00, 0));

            let mut app_m = WasmMod::default();
            let app_void = app_m.add_type(&[], &[]);
            let app_tag_ty = app_m.add_type(&[0x7e], &[]);
            app_m.import_funcs.push(("env", EXPORT_SIGNAL_POLL, app_void)); // func 0
            app_m.import_tags.push(("env", "done", app_tag_ty)); // tag 0
            app_m.globals.push((0x7e, true, 0)); // global 0: caught_val
            app_m.globals.push((0x7f, true, 0)); // global 1: in_loop
            let mut app_spin = Vec::new();
            app_spin.extend_from_slice(&[0x02, 0x7e]); // block (result i64)
            app_spin.extend_from_slice(&[0x1f, 0x40, 0x01, 0x00, 0x00, 0x00]); // try_table (catch 0 0)
            op_i32(&mut app_spin, 1);
            app_spin.extend_from_slice(&[0x24, 0x01]); // in_loop = 1
            app_spin.extend_from_slice(&[0x03, 0x40, 0x0c, 0x00, 0x0b]); // (loop (br 0))
            app_spin.push(0x0b); // end try_table
            op_i64(&mut app_spin, -1);
            app_spin.push(0x0b); // end block
            app_spin.extend_from_slice(&[0x24, 0x00]); // global.set 0
            app_m.defined_funcs.push((app_void, Vec::new(), app_spin));
            app_m.exports.push(("run", 0x00, 1));
            app_m.exports.push(("caught_val", 0x03, 0));
            app_m.exports.push(("in_loop", 0x03, 1));

            let libc_mod = Module::new(&engine, libc_m.encode())?;
            let app_mod = Module::new(&engine, app_m.encode())?;
            let mut linker = Linker::new(&engine);
            linker.define(&store, "env", "done", done_tag)?;
            let libc_inst = run_async(linker.instantiate_async(&mut store, &libc_mod))?;
            let poll_fn = libc_inst
                .get_func(&mut store, EXPORT_SIGNAL_POLL)
                .ok_or_else(|| wasmtime::Error::msg("missing libc poll"))?;
            linker.define(&store, "env", EXPORT_SIGNAL_POLL, poll_fn)?;
            let app_inst = run_async(linker.instantiate_async(&mut store, &app_mod))?;
            let run_fn = app_inst.get_typed_func::<(), ()>(&mut store, "run")?;
            let caught_g = app_inst
                .get_global(&mut store, "caught_val")
                .ok_or_else(|| wasmtime::Error::msg("missing caught_val"))?;
            let in_loop_g = app_inst
                .get_global(&mut store, "in_loop")
                .ok_or_else(|| wasmtime::Error::msg("missing in_loop"))?;

            store.epoch_deadline_release_task_fiber(1);
            store.set_epoch_deadline(1);
            let fid = store.spawn_task_fiber(run_fn, ())?;
            step_fiber_until_global_eq(&engine, &mut store, fid, &in_loop_g, 1)?;
            store.request_signal_poll();
            assert_eq!(run_async(store.step_task_fiber(fid))?, FiberStep::Completed);
            assert_eq!(caught_g.get(&mut store).i64(), Some(42));
            Ok(())
        }

        // M0-20 Test 3: `siglongjmp` (`throw $__c_longjmp`) from a safepoint-invoked signal handler
        // unwinds out of an uninstrumented `for(;;){}` callee and reaches `sigsetjmp` in its caller.
        #[test]
        fn siglongjmp_from_safepoint_handler_reaches_caller_sigsetjmp() -> TestResult {
            let engine = safepoint_engine()?;
            let mut m = WasmMod {
                table64_min: Some(4),
                ..WasmMod::default()
            };
            let ty_void = m.add_type(&[], &[]); // 0
            let ty_jmp = m.add_type(&[0x7e], &[]); // 1: tag (param i64)
            let ty_handler = m.add_type(&[0x7f], &[]); // 2: (i32) -> ()
            m.tags.push(ty_jmp); // tag 0 = __c_longjmp
            m.globals.push((0x7f, true, 0)); // global 0 = sig_depth
            m.globals.push((0x7e, true, 0)); // global 1 = jumped_val
            m.globals.push((0x7f, true, 0)); // global 2 = in_spin

            // Func 0: `spin_forever` — marks `in_spin = 1`, then pure `(loop (br 0))` (no calls, no try_table!)
            let mut f_spin = Vec::new();
            op_i32(&mut f_spin, 1);
            f_spin.extend_from_slice(&[0x24, 0x02, 0x03, 0x40, 0x0c, 0x00, 0x0b]);

            // Func 1: `caller_with_sigsetjmp` — saves sig_depth, wraps `call $spin_forever` in
            // `try_table (catch $c_longjmp $caught)`, restores sig_depth on catch, stores payload.
            let mut f_caller = Vec::new();
            f_caller.extend_from_slice(&[0x23, 0x00, 0x21, 0x00]); // local 0 = saved sig_depth
            f_caller.extend_from_slice(&[0x02, 0x7e]); // block $caught (result i64)
            f_caller.extend_from_slice(&[0x1f, 0x40, 0x01, 0x00, 0x00, 0x00]); // try_table (catch 0 0)
            op_call(&mut f_caller, 0); // call spin_forever
            f_caller.push(0x0b); // end try_table
            op_i64(&mut f_caller, -1);
            f_caller.push(0x0b); // end block $caught
            f_caller.extend_from_slice(&[0x24, 0x01]); // jumped_val = payload
            f_caller.extend_from_slice(&[0x20, 0x00, 0x24, 0x00]); // restore sig_depth = local 0

            // Func 2: `__submilli_signal_poll` — increments sig_depth, calls table[2](10)
            let mut f_poll = Vec::new();
            f_poll.extend_from_slice(&[0x23, 0x00]);
            op_i32(&mut f_poll, 1);
            f_poll.extend_from_slice(&[0x6a, 0x24, 0x00]);
            op_i32(&mut f_poll, 10);
            op_i64(&mut f_poll, 2);
            f_poll.push(0x11);
            push_uleb(&mut f_poll, u64::from(ty_handler));
            push_uleb(&mut f_poll, 0);

            // Func 3: `handler(signo)` at table[2] — executes `siglongjmp`: `throw 0 (0x5afe_c0de)`
            let mut f_handler = Vec::new();
            op_i64(&mut f_handler, 0x5afe_c0de);
            f_handler.extend_from_slice(&[0x08, 0x00]);

            m.defined_funcs = vec![
                (ty_void, Vec::new(), f_spin),
                (ty_void, vec![(1, 0x7f)], f_caller),
                (ty_void, Vec::new(), f_poll),
                (ty_handler, Vec::new(), f_handler),
            ];
            m.elem_at_2 = vec![3];
            m.exports = vec![
                ("caller", 0x00, 1),
                (EXPORT_SIGNAL_POLL, 0x00, 2),
                ("sig_depth", 0x03, 0),
                ("jumped_val", 0x03, 1),
                ("in_spin", 0x03, 2),
            ];

            let module = Module::new(&engine, m.encode())?;
            let mut store = Store::new(&engine, ());
            let inst = run_async(Linker::new(&engine).instantiate_async(&mut store, &module))?;
            let caller_fn = inst.get_typed_func::<(), ()>(&mut store, "caller")?;
            let sig_depth_g = inst
                .get_global(&mut store, "sig_depth")
                .ok_or_else(|| wasmtime::Error::msg("missing sig_depth"))?;
            let jumped_val_g = inst
                .get_global(&mut store, "jumped_val")
                .ok_or_else(|| wasmtime::Error::msg("missing jumped_val"))?;
            let in_spin_g = inst
                .get_global(&mut store, "in_spin")
                .ok_or_else(|| wasmtime::Error::msg("missing in_spin"))?;

            store.epoch_deadline_release_task_fiber(1);
            store.set_epoch_deadline(1);
            let fid = store.spawn_task_fiber(caller_fn, ())?;
            step_fiber_until_global_eq(&engine, &mut store, fid, &in_spin_g, 1)?;
            store.request_signal_poll();
            assert_eq!(run_async(store.step_task_fiber(fid))?, FiberStep::Completed);
            assert_eq!(jumped_val_g.get(&mut store).i64(), Some(0x5afe_c0de));
            assert_eq!(sig_depth_g.get(&mut store).i32(), Some(0));
            Ok(())
        }

        // M0-20 Test 4: A safepoint poll inside a `try_table` region with zero explicit calls is
        // covered by that `try_table`'s catch clauses, and leaves `epoch_deadline_var` valid on catch.
        #[test]
        fn safepoint_poll_inside_try_table_is_caught_by_enclosing_catch_clause() -> TestResult {
            let engine = safepoint_engine()?;
            let mut m = WasmMod::default();
            let ty_void = m.add_type(&[], &[]); // 0
            let ty_tag = m.add_type(&[0x7e], &[]); // 1
            m.tags.push(ty_tag); // tag 0
            m.globals.push((0x7e, true, 0)); // global 0: out_val
            m.globals.push((0x7f, true, 0)); // global 1: in_try_loop

            let mut f_run = Vec::new();
            f_run.extend_from_slice(&[0x02, 0x7e]); // block (result i64)
            f_run.extend_from_slice(&[0x1f, 0x40, 0x01, 0x00, 0x00, 0x00]); // try_table (catch 0 0)
            op_i32(&mut f_run, 1);
            f_run.extend_from_slice(&[0x24, 0x01]); // in_try_loop = 1 (zero calls inside try_table!)
            f_run.extend_from_slice(&[0x03, 0x40, 0x0c, 0x00, 0x0b]); // loop { br 0 }
            f_run.push(0x0b); // end try_table
            op_i64(&mut f_run, -1);
            f_run.push(0x0b); // end block
            f_run.extend_from_slice(&[0x21, 0x00]); // local 0 (val) = caught value (777)

            f_run.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // post-catch loop: local 1 = i
            f_run.extend_from_slice(&[0x20, 0x01]);
            op_i64(&mut f_run, 100);
            f_run.extend_from_slice(&[0x51, 0x0d, 0x01]);
            f_run.extend_from_slice(&[0x20, 0x01]);
            op_i64(&mut f_run, 1);
            f_run.extend_from_slice(&[0x7c, 0x22, 0x01]);
            f_run.extend_from_slice(&[0x20, 0x00, 0x7c, 0x21, 0x00]);
            f_run.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);
            f_run.extend_from_slice(&[0x20, 0x00, 0x24, 0x00]); // out_val = val (5827)

            let mut f_poll = Vec::new();
            op_i64(&mut f_poll, 777);
            f_poll.extend_from_slice(&[0x08, 0x00]);

            m.defined_funcs = vec![
                (ty_void, vec![(2, 0x7e)], f_run),
                (ty_void, Vec::new(), f_poll),
            ];
            m.exports = vec![
                ("run", 0x00, 0),
                (EXPORT_SIGNAL_POLL, 0x00, 1),
                ("out_val", 0x03, 0),
                ("in_try_loop", 0x03, 1),
            ];

            let module = Module::new(&engine, m.encode())?;
            let mut store = Store::new(&engine, ());
            let inst = run_async(Linker::new(&engine).instantiate_async(&mut store, &module))?;
            let run_fn = inst.get_typed_func::<(), ()>(&mut store, "run")?;
            let out_g = inst
                .get_global(&mut store, "out_val")
                .ok_or_else(|| wasmtime::Error::msg("missing out_val"))?;
            let in_try_g = inst
                .get_global(&mut store, "in_try_loop")
                .ok_or_else(|| wasmtime::Error::msg("missing in_try_loop"))?;

            store.epoch_deadline_release_task_fiber(1);
            store.set_epoch_deadline(1);
            let fid = store.spawn_task_fiber(run_fn, ())?;
            step_fiber_until_global_eq(&engine, &mut store, fid, &in_try_g, 1)?;

            store.request_signal_poll();
            loop {
                match run_async(store.step_task_fiber(fid))? {
                    FiberStep::Completed => break,
                    FiberStep::Suspended => {}
                }
            }
            assert_eq!(out_g.get(&mut store).i64(), Some(5827));
            Ok(())
        }

        // M0-20 Test 5: No signal poll runs during a fork unwind (`STATE_UNWINDING`) or rewind
        // (`STATE_REWINDING`), even when an unmasked handled signal is pending across epoch slices;
        // once `STATE_RUNNING` resumes, the pending signal is delivered.
        #[test]
        fn no_safepoint_poll_runs_during_fork_unwind_or_rewind() -> TestResult {
            let mut m = WasmMod {
                target_flags: Some(TargetHeader::FLAG_FORK_INSTRUMENTED),
                import_mem64_min: Some(4),
                import_kb_global: true,
                table64_min: Some(4),
                ..WasmMod::default()
            };
            let ty_sigact = m.add_type(&[0x7f, 0x7e, 0x7e, 0x7e], &[0x7e]);
            let ty_getpid = m.add_type(&[], &[0x7e]);
            let ty_kill = m.add_type(&[0x7f, 0x7f], &[0x7e]);
            let ty_i64_i64 = m.add_type(&[0x7e], &[0x7e]);
            let ty_wait4 = m.add_type(&[0x7f, 0x7e, 0x7f, 0x7e], &[0x7e]);
            let ty_write = m.add_type(&[0x7f, 0x7e, 0x7e], &[0x7e]);
            let ty_exit = m.add_type(&[0x7f], &[0x7e]);
            let ty_void = m.add_type(&[], &[]);
            let ty_handler = m.add_type(&[0x7f], &[]);

            m.import_funcs = vec![
                ("linux", "SYS_rt_sigaction", ty_sigact), // 0
                ("linux", "SYS_getpid", ty_getpid),       // 1
                ("linux", "SYS_kill", ty_kill),           // 2
                ("linux", "SYS_fork", ty_getpid),         // 3
                ("linux", "SYS_sigdeliver", ty_i64_i64),  // 4
                ("linux", "SYS_rt_sigreturn", ty_i64_i64),// 5
                ("linux", "SYS_wait4", ty_wait4),         // 6
                ("linux", "SYS_write", ty_write),         // 7
                ("linux", "SYS_exit_group", ty_exit),     // 8
            ];
            // global 0 = imported submilli.__kernel_block, global 1 = __stack_pointer, global 2 = __tls_base
            m.globals = vec![
                (0x7e, true, 0x3_0000),
                (0x7e, true, 0x1_0000),
            ];

            let emit_multi_epoch_spin = |b: &mut Vec<u8>, counter_local: u8| {
                op_i64(b, 15_000_000);
                b.extend_from_slice(&[0x21, counter_local]);
                b.extend_from_slice(&[0x03, 0x40]);
                b.extend_from_slice(&[0x20, counter_local]);
                op_i64(b, 1);
                b.extend_from_slice(&[0x7d, 0x22, counter_local]);
                op_i64(b, 0);
                b.extend_from_slice(&[0x55, 0x0d, 0x00, 0x0b]);
            };

            let mut f_dofork = Vec::new();
            f_dofork.extend_from_slice(&[0x23, 0x00]);
            op_mem(&mut f_dofork, 0x28, 2, kernel_block::STATE_OFFSET);
            op_i32(&mut f_dofork, 2);
            f_dofork.push(0x46);
            f_dofork.extend_from_slice(&[0x04, 0x7e]);
            emit_multi_epoch_spin(&mut f_dofork, 0);
            f_dofork.extend_from_slice(&[0x23, 0x00]);
            op_mem(&mut f_dofork, 0x29, 3, kernel_block::FORK_RESULT_OFFSET);
            f_dofork.extend_from_slice(&[0x21, 0x01]);
            f_dofork.extend_from_slice(&[0x23, 0x00]);
            op_i32(&mut f_dofork, 0);
            op_mem(&mut f_dofork, 0x36, 2, kernel_block::STATE_OFFSET);
            f_dofork.extend_from_slice(&[0x20, 0x01, 0x05]);
            // Send SIGUSR1 right before `SYS_fork` inside `f_dofork` so there is no Wasm
            // function entry or loop header (and thus no epoch safepoint) between `SYS_kill`
            // and `SYS_fork` entering `STATE_UNWINDING`.
            op_call(&mut f_dofork, 1);
            f_dofork.push(0xa7);
            op_i32(&mut f_dofork, 10);
            op_call(&mut f_dofork, 2);
            f_dofork.push(0x1a);
            op_call(&mut f_dofork, 3);
            f_dofork.extend_from_slice(&[0x21, 0x01]);
            f_dofork.extend_from_slice(&[0x23, 0x00]);
            op_mem(&mut f_dofork, 0x28, 2, kernel_block::STATE_OFFSET);
            op_i32(&mut f_dofork, 1);
            f_dofork.push(0x46);
            f_dofork.extend_from_slice(&[0x04, 0x40]);
            emit_multi_epoch_spin(&mut f_dofork, 0);
            f_dofork.push(0x0b);
            f_dofork.extend_from_slice(&[0x20, 0x01, 0x0b]);

            let mut f_start = Vec::new();
            f_start.extend_from_slice(&[0x23, 0x00]);
            op_mem(&mut f_start, 0x28, 2, kernel_block::STATE_OFFSET);
            op_i32(&mut f_start, 2);
            f_start.push(0x47);
            f_start.extend_from_slice(&[0x04, 0x40]);
            op_i64(&mut f_start, 0x1_2000);
            op_i64(&mut f_start, 2);
            op_mem(&mut f_start, 0x37, 3, 0);
            op_i32(&mut f_start, 10);
            op_i64(&mut f_start, 0x1_2000);
            op_i64(&mut f_start, 0);
            op_i64(&mut f_start, 8);
            op_call(&mut f_start, 0);
            f_start.extend_from_slice(&[0x1a, 0x0b]);

            op_call(&mut f_start, 9);
            f_start.extend_from_slice(&[0x21, 0x00]);

            f_start.extend_from_slice(&[0x23, 0x00]);
            op_mem(&mut f_start, 0x28, 2, kernel_block::STATE_OFFSET);
            op_i32(&mut f_start, 1);
            f_start.push(0x46);
            f_start.extend_from_slice(&[0x04, 0x40, 0x0f, 0x0b]);

            f_start.extend_from_slice(&[0x20, 0x00, 0x50, 0x04, 0x40]);
            op_i64(&mut f_start, 0x1_2400);
            op_mem(&mut f_start, 0x28, 2, 0);
            f_start.extend_from_slice(&[0x04, 0x40]);
            op_i32(&mut f_start, 98);
            op_call(&mut f_start, 8);
            f_start.extend_from_slice(&[0x1a, 0x0b]);
            op_i32(&mut f_start, 0);
            op_call(&mut f_start, 8);
            f_start.extend_from_slice(&[0x1a, 0x0b]);

            f_start.extend_from_slice(&[0x03, 0x40]);
            op_i64(&mut f_start, 0x1_2400);
            op_mem(&mut f_start, 0x28, 2, 0);
            f_start.extend_from_slice(&[0x45, 0x0d, 0x00, 0x0b]);

            f_start.extend_from_slice(&[0x20, 0x00, 0xa7]);
            op_i64(&mut f_start, 0x1_2500);
            op_i32(&mut f_start, 0);
            op_i64(&mut f_start, 0);
            op_call(&mut f_start, 6);
            f_start.push(0x1a);
            op_i64(&mut f_start, 0x1_2500);
            op_mem(&mut f_start, 0x28, 2, 0);
            f_start.extend_from_slice(&[0x04, 0x40]);
            op_i32(&mut f_start, 97);
            op_call(&mut f_start, 8);
            f_start.extend_from_slice(&[0x1a, 0x0b]);

            op_i32(&mut f_start, 1);
            op_i64(&mut f_start, 0x1_2600);
            op_i64(&mut f_start, 18);
            op_call(&mut f_start, 7);
            f_start.push(0x1a);
            op_i32(&mut f_start, 0);
            op_call(&mut f_start, 8);
            f_start.push(0x1a);

            let (poll_locals, mut f_poll) = build_v2_signal_poll_ops(4, 5, ty_handler, 1, 0);
            let mut guarded_poll = Vec::new();
            guarded_poll.extend_from_slice(&[0x23, 0x00]);
            op_mem(&mut guarded_poll, 0x28, 2, kernel_block::STATE_OFFSET);
            guarded_poll.extend_from_slice(&[0x04, 0x40]);
            op_i32(&mut guarded_poll, 99);
            op_call(&mut guarded_poll, 8);
            guarded_poll.extend_from_slice(&[0x1a, 0x0b]);
            guarded_poll.append(&mut f_poll);

            let mut f_handler = Vec::new();
            f_handler.extend_from_slice(&[0x23, 0x00]);
            op_mem(&mut f_handler, 0x28, 2, kernel_block::STATE_OFFSET);
            f_handler.extend_from_slice(&[0x04, 0x40]);
            op_i32(&mut f_handler, 99);
            op_call(&mut f_handler, 8);
            f_handler.extend_from_slice(&[0x1a, 0x0b]);
            op_i64(&mut f_handler, 0x1_2400);
            op_i32(&mut f_handler, 1);
            op_mem(&mut f_handler, 0x36, 2, 0);

            m.defined_funcs = vec![
                (ty_getpid, vec![(2, 0x7e)], f_dofork),
                (ty_void, vec![(1, 0x7e)], f_start),
                (ty_void, poll_locals, guarded_poll),
                (ty_handler, Vec::new(), f_handler),
            ];
            m.elem_at_2 = vec![12];
            m.exports = vec![
                ("_start", 0x00, 10),
                (EXPORT_SIGNAL_POLL, 0x00, 11),
                ("__stack_pointer", 0x03, 1),
                ("__tls_base", 0x03, 2),
                ("__indirect_function_table", 0x01, 0),
            ];
            m.data_segs = vec![(0x1_2600, b"FORK_SAFEPOINT_OK\n".to_vec())];

            let os = WasmOs::new(64 << 20).map_err(|e| wasmtime::Error::msg(format!("{e:?}")))?;
            let out = run_async(os.run_command(&m.encode(), &["/bin/fork_sig"], &[], b""))
                .map_err(|e| wasmtime::Error::msg(format!("{e:?}")))?;
            assert_eq!(out.exit_code, 0, "fork_sig failed with exit {}", out.exit_code);
            assert_eq!(out.stdout, b"FORK_SAFEPOINT_OK\n");
            assert_eq!(os.budget().used(), 0);
            Ok(())
        }

        // M0-20 Test 6: No host frame sits under a safepoint-invoked signal handler (even nested
        // handlers and imported `env.__submilli_signal_poll`), so `max_wasm_entry_depth(Some(1))`
        // rejects `Func::call_on_fiber` re-entry while allowing safepoint signal handlers at depth 1.
        #[test]
        fn safepoint_handler_has_no_host_frame_and_preserves_nesting_cap() -> TestResult {
            #[derive(Default)]
            struct DepthState {
                noop: Option<Func>,
                reentry_rejected: bool,
                recorded_depths: Vec<(i32, usize)>,
                engine: Option<Engine>,
            }

            let engine = safepoint_engine()?;
            let mut store = Store::new(
                &engine,
                DepthState {
                    engine: Some(engine.clone()),
                    ..DepthState::default()
                },
            );
            store.set_max_wasm_entry_depth(Some(1));

            let mut linker = Linker::<DepthState>::new(&engine);
            linker.func_wrap(
                "host",
                "verify_reentry_blocked",
                |mut caller: Caller<'_, DepthState>| -> i32 {
                    let depth = caller.wasm_entry_depth();
                    let Some(noop) = caller.data().noop else {
                        return -1;
                    };
                    let res = noop.call_on_fiber(&mut caller, &[], &mut []);
                    if depth == 1 && res.is_err() {
                        caller.data_mut().reentry_rejected = true;
                        if let Some(eng) = caller.data().engine.clone() {
                            eng.increment_epoch();
                        }
                        1
                    } else {
                        0
                    }
                },
            )?;
            linker.func_wrap(
                "host",
                "record_depth",
                |mut caller: Caller<'_, DepthState>, stage: i32| {
                    let depth = caller.wasm_entry_depth();
                    caller.data_mut().recorded_depths.push((stage, depth));
                    if stage == 1 {
                        if let Some(eng) = caller.data().engine.clone() {
                            eng.increment_epoch();
                        }
                        caller.request_signal_poll();
                    }
                },
            )?;

            let mut m = WasmMod {
                import_mem64_min: Some(1),
                ..WasmMod::default()
            };
            let ty_check = m.add_type(&[], &[0x7f]); // 0
            let ty_rec = m.add_type(&[0x7f], &[]); // 1
            let ty_void = m.add_type(&[], &[]); // 2
            m.import_funcs = vec![
                ("host", "verify_reentry_blocked", ty_check), // 0
                ("host", "record_depth", ty_rec),             // 1
            ];
            m.globals = vec![
                (0x7f, true, 0), // global 0: poll_stage (0 -> 1 -> 2 -> 3)
                (0x7f, true, 0), // global 1: done
                (0x7f, true, 0), // global 2: run_result
            ];

            let f_noop = Vec::new();

            let mut f_run = Vec::new();
            op_call(&mut f_run, 0);
            op_i32(&mut f_run, 1);
            f_run.push(0x47);
            f_run.extend_from_slice(&[0x04, 0x40]);
            op_i32(&mut f_run, -10);
            f_run.extend_from_slice(&[0x24, 0x02, 0x0f, 0x0b]);
            f_run.extend_from_slice(&[0x03, 0x40, 0x23, 0x01, 0x45, 0x0d, 0x00, 0x0b]);
            op_i32(&mut f_run, 77);
            f_run.extend_from_slice(&[0x24, 0x02]);

            // Func 4: `sig_handler(stage: i32) -> ()` — records host entry depth; on stage 1,
            // spins in a call-free loop until nested stage 2 handler sets `done = 1`!
            let mut f_sig_handler = Vec::new();
            f_sig_handler.extend_from_slice(&[0x20, 0x00]);
            op_call(&mut f_sig_handler, 1); // record_depth(stage)
            f_sig_handler.extend_from_slice(&[0x20, 0x00]);
            op_i32(&mut f_sig_handler, 1);
            f_sig_handler.push(0x46);
            f_sig_handler.extend_from_slice(&[0x04, 0x40]);
            f_sig_handler.extend_from_slice(&[0x03, 0x40, 0x23, 0x01, 0x45, 0x0d, 0x00, 0x0b]);
            f_sig_handler.push(0x05);
            op_i32(&mut f_sig_handler, 1);
            f_sig_handler.extend_from_slice(&[0x24, 0x01, 0x0b]);

            // Func 5: `__submilli_signal_poll () -> ()` — increments `poll_stage` and calls `sig_handler`
            let mut f_poll = Vec::new();
            f_poll.extend_from_slice(&[0x23, 0x00]);
            op_i32(&mut f_poll, 1);
            f_poll.extend_from_slice(&[0x6a, 0x24, 0x00, 0x23, 0x00]);
            op_call(&mut f_poll, 4);

            m.defined_funcs = vec![
                (ty_void, Vec::new(), f_noop),        // 2
                (ty_void, Vec::new(), f_run),         // 3
                (ty_rec, Vec::new(), f_sig_handler),  // 4
                (ty_void, Vec::new(), f_poll),        // 5
            ];
            m.exports = vec![
                ("noop", 0x00, 2),
                ("run", 0x00, 3),
                (EXPORT_SIGNAL_POLL, 0x00, 5),
                ("run_result", 0x03, 2),
            ];

            let mem = Memory::new(&mut store, MemoryTypeBuilder::new().memory64(true).min(1).build()?)?;
            linker.define(&store, "submilli", "memory", mem)?;
            let module = Module::new(&engine, m.encode())?;
            let inst = run_async(linker.instantiate_async(&mut store, &module))?;
            let noop_fn = inst
                .get_func(&mut store, "noop")
                .ok_or_else(|| wasmtime::Error::msg("missing noop"))?;
            let run_fn = inst.get_typed_func::<(), ()>(&mut store, "run")?;
            let run_res_g = inst
                .get_global(&mut store, "run_result")
                .ok_or_else(|| wasmtime::Error::msg("missing run_result"))?;
            store.data_mut().noop = Some(noop_fn);

            let poll_fn = inst
                .get_func(&mut store, EXPORT_SIGNAL_POLL)
                .ok_or_else(|| wasmtime::Error::msg("missing poll"))?;
            let mut app_m = WasmMod::default();
            let app_void = app_m.add_type(&[], &[]);
            app_m.import_funcs.push(("env", EXPORT_SIGNAL_POLL, app_void));
            let mut app_bounded = Vec::new();
            app_bounded.extend_from_slice(&[0x02, 0x40, 0x03, 0x40, 0x20, 0x00]);
            op_i32(&mut app_bounded, 1000);
            app_bounded.extend_from_slice(&[0x46, 0x0d, 0x01, 0x20, 0x00]);
            op_i32(&mut app_bounded, 1);
            app_bounded.extend_from_slice(&[0x6a, 0x21, 0x00, 0x0c, 0x00, 0x0b, 0x0b]);
            app_m.defined_funcs.push((app_void, vec![(1, 0x7f)], app_bounded));
            app_m.exports.push(("app_loop", 0x00, 1));
            linker.define(&store, "env", EXPORT_SIGNAL_POLL, poll_fn)?;
            let app_mod = Module::new(&engine, app_m.encode())?;
            let app_inst = run_async(linker.instantiate_async(&mut store, &app_mod))?;
            let app_loop_fn = app_inst.get_typed_func::<(), ()>(&mut store, "app_loop")?;

            store.epoch_deadline_release_task_fiber(1);
            store.set_epoch_deadline(1);
            let fid = store.spawn_task_fiber(run_fn, ())?;
            // `verify_reentry_blocked` checks `call_on_fiber` rejection AND bumps the epoch so the
            // subsequent spin loop suspends cleanly!
            assert_eq!(run_async(store.step_task_fiber(fid))?, FiberStep::Suspended);
            assert!(store.data().reentry_rejected, "host->Wasm call_on_fiber must fail at cap 1");

            store.request_signal_poll();
            assert_eq!(run_async(store.step_task_fiber(fid))?, FiberStep::Completed);
            assert_eq!(run_res_g.get(&mut store).i32(), Some(77));

            store.set_epoch_deadline(1);
            engine.increment_epoch();
            store.request_signal_poll();
            let fid2 = store.spawn_task_fiber(app_loop_fn, ())?;
            assert_eq!(run_async(store.step_task_fiber(fid2))?, FiberStep::Completed);

            assert_eq!(
                store.data().recorded_depths,
                vec![(1, 1), (2, 1), (3, 1)],
                "outer, nested, and cross-module imported safepoint handlers must all run at host entry depth 1"
            );
            Ok(())
        }
    }

    mod m0_13_tests {
        use super::{
            push_dylink0_section, push_section, push_sleb, push_str, push_target_v2_section,
            push_uleb, run_async, WasmOs,
        };
        use crate::os::{KernelError, VmRunConfig};
        use crate::tty::WinSize;
        use crate::vfs::BaseImage;
        use wasmos_abi::{Errno, TargetHeader, AT_HWCAP_RV64GC, DYN_BASE};

        #[allow(clippy::too_many_arguments)]
        fn build_minimal_v2_module(
            header_payload: &[u8],
            extra_imports: &[(&str, &str, &[u8])],
            define_own_memory: bool,
            table_min: Option<u64>,
            start_locals: &[(u32, u8)],
            start_body: &[u8],
            data_segs: &[(i64, &[u8])],
            types_extra: &[(&[u8], &[u8])],
        ) -> Vec<u8> {
            let mut wasm = b"\0asm\x01\0\0\0".to_vec();
            let mut custom = Vec::new();
            push_str(&mut custom, "submilli.target");
            custom.extend_from_slice(header_payload);
            push_section(&mut wasm, 0, &custom);

            // Base types: 0 = () -> (), 1 = (i32, i64, i64) -> i64 (SYS_write), 2 = (i32) -> i64 (SYS_exit_group)
            let mut sigs: Vec<(&[u8], &[u8])> = vec![
                (&[], &[]),
                (&[0x7f, 0x7e, 0x7e], &[0x7e]),
                (&[0x7f], &[0x7e]),
            ];
            sigs.extend_from_slice(types_extra);
            let mut types = Vec::new();
            push_uleb(&mut types, u64::try_from(sigs.len()).unwrap_or(0));
            for (params, results) in &sigs {
                types.push(0x60);
                push_uleb(&mut types, u64::try_from(params.len()).unwrap_or(0));
                types.extend_from_slice(params);
                push_uleb(&mut types, u64::try_from(results.len()).unwrap_or(0));
                types.extend_from_slice(results);
            }
            push_section(&mut wasm, 1, &types);

            // Imports: submilli.memory (unless define_own_memory), linux.SYS_write (func 0), linux.SYS_exit_group (func 1), plus extra_imports
            let imp_count = usize::from(!define_own_memory)
                .saturating_add(2)
                .saturating_add(extra_imports.len());
            let mut imps = Vec::new();
            push_uleb(&mut imps, u64::try_from(imp_count).unwrap_or(0));
            if !define_own_memory {
                push_str(&mut imps, "submilli");
                push_str(&mut imps, "memory");
                imps.extend_from_slice(&[0x02, 0x04, 4]);
            }
            for (name, ty_idx) in [("SYS_write", 1_u64), ("SYS_exit_group", 2)] {
                push_str(&mut imps, "linux");
                push_str(&mut imps, name);
                imps.push(0x00);
                push_uleb(&mut imps, ty_idx);
            }
            let mut extra_func_count = 0_u64;
            for &(m, n, desc) in extra_imports {
                push_str(&mut imps, m);
                push_str(&mut imps, n);
                imps.extend_from_slice(desc);
                if desc.first() == Some(&0x00) {
                    extra_func_count = extra_func_count.saturating_add(1);
                }
            }
            push_section(&mut wasm, 2, &imps);

            let start_func_idx = 2_u64.saturating_add(extra_func_count);
            push_section(&mut wasm, 3, &[1, 0]);

            if let Some(min_elems) = table_min {
                let mut tab = Vec::new();
                push_uleb(&mut tab, 1);
                tab.push(0x70); // funcref
                tab.push(0x04); // table64, no max
                push_uleb(&mut tab, min_elems);
                push_section(&mut wasm, 4, &tab);
            }

            if define_own_memory {
                let mut mem = Vec::new();
                push_uleb(&mut mem, 1);
                mem.push(0x04); // memory64
                push_uleb(&mut mem, 4);
                push_section(&mut wasm, 5, &mem);
            }

            // Globals: 0=__stack_pointer (0x3_0000), 1=__tls_base (0x1_0000)
            let mut globs = Vec::new();
            push_uleb(&mut globs, 2);
            for init_val in [0x3_0000_i64, 0x1_0000_i64] {
                globs.extend_from_slice(&[0x7e, 0x01, 0x42]);
                push_sleb(&mut globs, init_val);
                globs.push(0x0b);
            }
            push_section(&mut wasm, 6, &globs);

            let mut exps = Vec::new();
            let exp_count = 3_u64.saturating_add(u64::from(table_min.is_some()));
            push_uleb(&mut exps, exp_count);
            for (name, kind, idx) in [
                ("_start", 0x00_u8, start_func_idx),
                ("__stack_pointer", 0x03, 0),
                ("__tls_base", 0x03, 1),
            ] {
                push_str(&mut exps, name);
                exps.push(kind);
                push_uleb(&mut exps, idx);
            }
            if table_min.is_some() {
                push_str(&mut exps, "__indirect_function_table");
                exps.extend_from_slice(&[0x01, 0x00]);
            }
            push_section(&mut wasm, 7, &exps);

            let mut body = Vec::new();
            push_uleb(&mut body, u64::try_from(start_locals.len()).unwrap_or(0));
            for &(cnt, vty) in start_locals {
                push_uleb(&mut body, u64::from(cnt));
                body.push(vty);
            }
            body.extend_from_slice(start_body);
            body.push(0x0b);
            let mut code = Vec::new();
            push_uleb(&mut code, 1);
            push_uleb(&mut code, u64::try_from(body.len()).unwrap_or(0));
            code.extend_from_slice(&body);
            push_section(&mut wasm, 10, &code);

            if !data_segs.is_empty() {
                let mut data = Vec::new();
                push_uleb(&mut data, u64::try_from(data_segs.len()).unwrap_or(0));
                for &(addr, bytes) in data_segs {
                    data.push(0x00);
                    data.push(0x42);
                    push_sleb(&mut data, addr);
                    data.push(0x0b);
                    push_uleb(&mut data, u64::try_from(bytes.len()).unwrap_or(0));
                    data.extend_from_slice(bytes);
                }
                push_section(&mut wasm, 11, &data);
            }
            wasm
        }

        fn v2_hdr(flags: u32) -> [u8; 16] {
            TargetHeader {
                major: 2,
                minor: 0,
                profile: 0,
                flags,
            }
            .encode()
        }

        #[test]
        fn rejects_v1_header_legacy_imports_and_invalid_v2_modules() {
            let os = WasmOs::new(64 << 20);
            assert!(os.is_ok());
            let Ok(os) = os else { return };

            // 1. ABI v1 target header is rejected with ENOEXEC.
            let v1_mod = build_minimal_v2_module(
                b"smli\x01\0\0\0\0\0\0\0\0\0\0\0",
                &[],
                false,
                None,
                &[],
                &[],
                &[],
                &[],
            );
            assert!(matches!(
                os.compile(&v1_mod),
                Err(KernelError::InvalidBinary(Errno::Enoexec))
            ));

            // 2. Retired flag bit 1 (SIGNAL_POLLS) and unknown flag bit 4 are rejected.
            for bad_flag in [1_u32 << 1, 1_u32 << 4] {
                let bad = build_minimal_v2_module(
                    &v2_hdr(bad_flag),
                    &[],
                    false,
                    None,
                    &[],
                    &[],
                    &[],
                    &[],
                );
                assert!(matches!(
                    os.compile(&bad),
                    Err(KernelError::InvalidBinary(Errno::Enoexec))
                ));
            }

            // 3. Removed `submilli.yield` import is rejected.
            let yield_mod = build_minimal_v2_module(
                &v2_hdr(0),
                &[("submilli", "yield", &[0x00, 0x00])],
                false,
                None,
                &[],
                &[],
                &[],
                &[],
            );
            assert!(matches!(
                os.compile(&yield_mod),
                Err(KernelError::InvalidBinary(Errno::Enoexec))
            ));

            // 4. Unknown `linux.SYS_vfork` import is rejected.
            let vfork_mod = build_minimal_v2_module(
                &v2_hdr(0),
                &[("linux", "SYS_vfork", &[0x00, 0x03])],
                false,
                None,
                &[],
                &[],
                &[],
                &[(&[], &[0x7e])],
            );
            assert!(matches!(
                os.compile(&vfork_mod),
                Err(KernelError::InvalidBinary(Errno::Enoexec))
            ));

            // 5. Module defining its own memory is rejected.
            let own_mem_mod = build_minimal_v2_module(
                &v2_hdr(0),
                &[],
                true,
                None,
                &[],
                &[],
                &[],
                &[],
            );
            assert!(matches!(
                os.compile(&own_mem_mod),
                Err(KernelError::InvalidBinary(Errno::Enoexec))
            ));

            // 6. Module importing a shared memory is rejected (`0x07` = memory64 + max + shared).
            let mut shared_wasm = b"\0asm\x01\0\0\0".to_vec();
            push_target_v2_section(&mut shared_wasm, 0);
            push_section(&mut shared_wasm, 1, &[1, 0x60, 0, 0]);
            let mut imps = Vec::new();
            push_uleb(&mut imps, 1);
            push_str(&mut imps, "submilli");
            push_str(&mut imps, "memory");
            imps.extend_from_slice(&[0x02, 0x07, 4, 8]); // memory64, shared, min=4, max=8
            push_section(&mut shared_wasm, 2, &imps);
            push_section(&mut shared_wasm, 3, &[1, 0]);
            push_section(&mut shared_wasm, 10, &[1, 2, 0, 0x0b]);
            assert!(matches!(
                os.compile(&shared_wasm),
                Err(KernelError::InvalidBinary(Errno::Enoexec))
            ));

            // 7. Legacy `wali.SYS_getpid` cannot link.
            let wali_mod = build_minimal_v2_module(
                &v2_hdr(0),
                &[("wali", "SYS_getpid", &[0x00, 0x03])],
                false,
                None,
                &[],
                &[],
                &[],
                &[(&[], &[0x7e])],
            );
            assert!(run_async(os.run_command(&wali_mod, &["/bin/wali"], &[], b"")).is_err());
        }

        #[test]
        fn wasm_atomics_validate_and_execute_on_unshared_memory() {
            // Exercise `i32.atomic.store`, `i32.atomic.rmw.add`, `i32.atomic.load`,
            // `i64.atomic.rmw.cmpxchg`, and `atomic.fence` on unshared `submilli.memory`.
            let mut body = Vec::new();
            // i32.atomic.store(0x1_1000, 40) -> 0xFE 0x17 align=2 off=0
            body.push(0x42);
            push_sleb(&mut body, 0x1_1000);
            body.extend_from_slice(&[0x41, 40, 0xfe, 0x17, 2, 0]);
            // old = i32.atomic.rmw.add(0x1_1000, 2) -> 0xFE 0x1E align=2 off=0
            body.push(0x42);
            push_sleb(&mut body, 0x1_1000);
            body.extend_from_slice(&[0x41, 2, 0xfe, 0x1e, 2, 0]);
            // check old == 40
            body.extend_from_slice(&[0x41, 40, 0x47, 0x04, 0x40, 0x41, 1, 0x10, 1, 0x1a, 0x0b]);
            // atomic.fence (0xFE 0x03 0x00)
            body.extend_from_slice(&[0xfe, 0x03, 0x00]);
            // val = i32.atomic.load(0x1_1000) -> 0xFE 0x10 align=2 off=0; check val == 42
            body.push(0x42);
            push_sleb(&mut body, 0x1_1000);
            body.extend_from_slice(&[0xfe, 0x10, 2, 0, 0x41, 42, 0x47, 0x04, 0x40, 0x41, 2, 0x10, 1, 0x1a, 0x0b]);
            // i64.atomic.rmw.cmpxchg(0x1_1008, 0, 99) -> 0xFE 0x49 align=3 off=0; returns 0
            body.push(0x42);
            push_sleb(&mut body, 0x1_1008);
            body.extend_from_slice(&[0x42, 0, 0x42]);
            push_sleb(&mut body, 99);
            body.extend_from_slice(&[0xfe, 0x49, 3, 0, 0x42, 0, 0x52, 0x04, 0x40, 0x41, 3, 0x10, 1, 0x1a, 0x0b]);
            // i64.atomic.load(0x1_1008) -> 0xFE 0x11 align=3 off=0; check == 99
            body.push(0x42);
            push_sleb(&mut body, 0x1_1008);
            body.extend_from_slice(&[0xfe, 0x11, 3, 0, 0x42]);
            push_sleb(&mut body, 99);
            body.extend_from_slice(&[0x52, 0x04, 0x40, 0x41, 4, 0x10, 1, 0x1a, 0x0b]);
            // SYS_write(1, 0x1_2000, 11) + SYS_exit_group(0)
            body.push(0x41);
            push_sleb(&mut body, 1);
            body.push(0x42);
            push_sleb(&mut body, 0x1_2000);
            body.extend_from_slice(&[0x42, 11, 0x10, 0, 0x1a, 0x41, 0, 0x10, 1, 0x1a]);

            let wasm = build_minimal_v2_module(
                &v2_hdr(0),
                &[],
                false,
                None,
                &[],
                &body,
                &[(0x1_2000, b"ATOMICS_OK\n")],
                &[],
            );
            let os = WasmOs::new(64 << 20);
            assert!(os.is_ok());
            let Ok(os) = os else { return };
            let out = run_async(os.run_command(&wasm, &["/bin/atomics"], &[], b""));
            assert!(out.is_ok(), "atomics module failed: {out:?}");
            let Ok(out) = out else { return };
            assert_eq!(out.exit_code, 0);
            assert_eq!(out.stdout, b"ATOMICS_OK\n");
            assert_eq!(os.budget().used(), 0);
        }

        #[test]
        fn guest_memory_grow_fails_while_kernel_mmap_succeeds() {
            // Func 2 = linux.SYS_mmap(i64, i64, i32, i32, i32, i64) -> i64
            let mut body = Vec::new();
            // Local 0 = initial memory.size (i64), Local 1 = mmap_ptr (i64)
            body.extend_from_slice(&[0x3f, 0x00, 0x21, 0x00]); // memory.size 0; local.set 0
            // Guest `memory.grow(1)` MUST return -1 (`i64.const -1`)
            body.extend_from_slice(&[0x42, 1, 0x40, 0x00, 0x42, 0x7f, 0x52]); // != -1
            body.extend_from_slice(&[0x04, 0x40, 0x41, 1, 0x10, 1, 0x1a, 0x0b]);
            // Verify `memory.size` did not change
            body.extend_from_slice(&[0x3f, 0x00, 0x20, 0x00, 0x52]);
            body.extend_from_slice(&[0x04, 0x40, 0x41, 2, 0x10, 1, 0x1a, 0x0b]);
            // Kernel `SYS_mmap(0, 65536, PROT_READ|PROT_WRITE=3, MAP_PRIVATE|MAP_ANONYMOUS=0x22, -1, 0)` MUST succeed
            body.extend_from_slice(&[0x42, 0, 0x42]);
            push_sleb(&mut body, 65_536);
            body.extend_from_slice(&[0x41, 3, 0x41, 0x22, 0x41, 0x7f, 0x42, 0, 0x10, 2, 0x22, 0x01]);
            // Check mmap_ptr > 0
            body.extend_from_slice(&[0x42, 0, 0x57, 0x04, 0x40, 0x41, 3, 0x10, 1, 0x1a, 0x0b]);
            // Store and read back 0x1234_5678 at mmap_ptr
            body.extend_from_slice(&[0x20, 0x01, 0x41]);
            push_sleb(&mut body, 0x1234_5678);
            body.extend_from_slice(&[0x36, 2, 0, 0x20, 0x01, 0x28, 2, 0, 0x41]);
            push_sleb(&mut body, 0x1234_5678);
            body.extend_from_slice(&[0x47, 0x04, 0x40, 0x41, 4, 0x10, 1, 0x1a, 0x0b]);
            // Guest `memory.grow(1)` STILL returns -1 after kernel mmap
            body.extend_from_slice(&[0x42, 1, 0x40, 0x00, 0x42, 0x7f, 0x52]);
            body.extend_from_slice(&[0x04, 0x40, 0x41, 5, 0x10, 1, 0x1a, 0x0b]);
            // Write "GROW_DENIED_OK\n"
            body.push(0x41);
            push_sleb(&mut body, 1);
            body.push(0x42);
            push_sleb(&mut body, 0x1_2000);
            body.extend_from_slice(&[0x42, 15, 0x10, 0, 0x1a, 0x41, 0, 0x10, 1, 0x1a]);

            let wasm = build_minimal_v2_module(
                &v2_hdr(0),
                &[("linux", "SYS_mmap", &[0x00, 0x03])],
                false,
                None,
                &[(2, 0x7e)],
                &body,
                &[(0x1_2000, b"GROW_DENIED_OK\n")],
                &[(&[0x7e, 0x7e, 0x7f, 0x7f, 0x7f, 0x7e], &[0x7e])],
            );
            let os = WasmOs::new(64 << 20);
            assert!(os.is_ok());
            let Ok(os) = os else { return };
            let out = run_async(os.run_command(&wasm, &["/bin/memgrow"], &[], b""));
            assert!(out.is_ok(), "memgrow module failed: {out:?}");
            let Ok(out) = out else { return };
            assert_eq!(out.exit_code, 0);
            assert_eq!(out.stdout, b"GROW_DENIED_OK\n");
            assert_eq!(os.budget().used(), 0);
        }

        #[test]
        fn function_table_is_capped_below_dyn_base() {
            let os = WasmOs::new(256 << 20);
            assert!(os.is_ok());
            let Ok(os) = os else { return };

            // 1. Static module declaring table min == DYN_BASE is rejected at compile time.
            let oversized = build_minimal_v2_module(
                &v2_hdr(0),
                &[],
                false,
                Some(DYN_BASE),
                &[],
                &[],
                &[],
                &[],
            );
            assert!(matches!(
                os.compile(&oversized),
                Err(KernelError::InvalidBinary(Errno::Enoexec))
            ));

            // 2. Runtime `table.grow` past `DYN_BASE` returns -1, while growing within bounds succeeds.
            let mut body = Vec::new();
            // `table.grow(ref.null func, 1)` -> old size 4 (succeeds, new size 5)
            body.extend_from_slice(&[0xd0, 0x70, 0x42, 1, 0xfc, 0x0f, 0x00]);
            body.extend_from_slice(&[0x42, 4, 0x52, 0x04, 0x40, 0x41, 1, 0x10, 1, 0x1a, 0x0b]);
            // `table.grow(ref.null func, DYN_BASE - 5)` -> would reach DYN_BASE, MUST return -1!
            body.extend_from_slice(&[0xd0, 0x70, 0x42]);
            push_sleb(&mut body, i64::try_from(DYN_BASE.saturating_sub(5)).unwrap_or(0));
            body.extend_from_slice(&[0xfc, 0x0f, 0x00, 0x42, 0x7f, 0x52]);
            body.extend_from_slice(&[0x04, 0x40, 0x41, 2, 0x10, 1, 0x1a, 0x0b]);
            // `table.size` must still be 5.
            body.extend_from_slice(&[0xfc, 0x10, 0x00, 0x42, 5, 0x52]);
            body.extend_from_slice(&[0x04, 0x40, 0x41, 3, 0x10, 1, 0x1a, 0x0b]);
            // Write "TABLE_CAP_OK\n"
            body.extend_from_slice(&[0x41, 1, 0x42]);
            push_sleb(&mut body, 0x1_2000);
            body.extend_from_slice(&[0x42, 13, 0x10, 0, 0x1a, 0x41, 0, 0x10, 1, 0x1a]);

            let wasm = build_minimal_v2_module(
                &v2_hdr(0),
                &[],
                false,
                Some(4),
                &[],
                &body,
                &[(0x1_2000, b"TABLE_CAP_OK\n")],
                &[],
            );
            let out = run_async(os.run_command(&wasm, &["/bin/tablecap"], &[], b""));
            assert!(out.is_ok(), "tablecap module failed: {out:?}");
            let Ok(out) = out else { return };
            assert_eq!(out.exit_code, 0);
            assert_eq!(out.stdout, b"TABLE_CAP_OK\n");

            // 3. Dynamic `dylink.0` module asking for `table_size >= DYN_BASE` fails to load.
            let mut dyn_big = b"\0asm\x01\0\0\0".to_vec();
            push_dylink0_section(&mut dyn_big, 64, DYN_BASE, &[]);
            push_target_v2_section(&mut dyn_big, 0);
            push_section(&mut dyn_big, 1, &[1, 0x60, 0, 0]);
            let mut imps = Vec::new();
            push_uleb(&mut imps, 2);
            push_str(&mut imps, "submilli");
            push_str(&mut imps, "memory");
            imps.extend_from_slice(&[0x02, 0x04, 0]);
            push_str(&mut imps, "env");
            push_str(&mut imps, "__indirect_function_table");
            imps.extend_from_slice(&[0x01, 0x70, 0x04, 0]);
            push_section(&mut dyn_big, 2, &imps);
            push_section(&mut dyn_big, 3, &[1, 0]);
            let mut exps = Vec::new();
            push_uleb(&mut exps, 1);
            push_str(&mut exps, "_start");
            exps.extend_from_slice(&[0x00, 0x00]);
            push_section(&mut dyn_big, 7, &exps);
            push_section(&mut dyn_big, 10, &[1, 2, 0, 0x0b]);

            let mut base = BaseImage::new();
            base.insert_file("/usr/bin/bigtab", 0o755, dyn_big);
            let cfg = VmRunConfig {
                base_image: base,
                binds: Vec::new(),
                argv: vec!["/usr/bin/bigtab".to_string()],
                env: Vec::new(),
                workdir: "/".to_string(),
                interactive_tty: false,
                raw_host_tty: false,
                initial_winsize: WinSize::default(),
                initial_stdin: Vec::new(),
                network: crate::net::NetworkConfig::default(),
            };
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            assert!(rt.is_ok());
            let Ok(rt) = rt else { return };
            assert!(rt.block_on(os.run_vm(cfg, None, None)).is_err());
            assert_eq!(os.budget().used(), 0);
        }

        #[test]
        fn riscv_syscalls_and_at_hwcap_follow_abi_v2() {
            // Func 2 = linux.SYS_riscv_hwprobe(i64, i64, i64, i64, i32) -> i64
            // Func 3 = linux.SYS_riscv_flush_icache(i64, i64, i64) -> i64
            let mut body = Vec::new();
            // Local 0 = cursor (i64), Local 1 = hwcap (i64)
            // 1. Walk initial stack (`__stack_pointer` = global 0) to find AT_HWCAP (16) == AT_HWCAP_RV64GC (0x112D).
            body.extend_from_slice(&[0x23, 0x00, 0x22, 0x00]); // cursor = sp
            body.extend_from_slice(&[0x29, 3, 0, 0x42, 2, 0x7c, 0x42, 8, 0x7e, 0x20, 0x00, 0x7c, 0x21, 0x00]);
            // skip envp
            body.extend_from_slice(&[0x02, 0x40, 0x03, 0x40, 0x20, 0x00, 0x29, 3, 0, 0x50, 0x0d, 0x01]);
            body.extend_from_slice(&[0x20, 0x00, 0x42, 8, 0x7c, 0x21, 0x00, 0x0c, 0x00, 0x0b, 0x0b]);
            body.extend_from_slice(&[0x20, 0x00, 0x42, 8, 0x7c, 0x21, 0x00]);
            // scan auxv for AT_HWCAP (16)
            body.extend_from_slice(&[0x02, 0x40, 0x03, 0x40, 0x20, 0x00, 0x29, 3, 0, 0x50]);
            body.extend_from_slice(&[0x04, 0x40, 0x41, 10, 0x10, 1, 0x1a, 0x0b]);
            body.extend_from_slice(&[0x20, 0x00, 0x29, 3, 0, 0x42, 16, 0x51, 0x04, 0x40]);
            body.extend_from_slice(&[0x20, 0x00, 0x29, 3, 8, 0x21, 0x01, 0x0c, 0x02, 0x0b]);
            body.extend_from_slice(&[0x20, 0x00, 0x42, 16, 0x7c, 0x21, 0x00, 0x0c, 0x00, 0x0b, 0x0b]);
            // check hwcap == 0x112D
            body.extend_from_slice(&[0x20, 0x01, 0x42]);
            push_sleb(&mut body, i64::try_from(AT_HWCAP_RV64GC).unwrap_or(0));
            body.extend_from_slice(&[0x52, 0x04, 0x40, 0x41, 11, 0x10, 1, 0x1a, 0x0b]);

            // 2. SYS_riscv_hwprobe(0, 0, 0, 0, 0) == -ENOSYS (-38)
            body.extend_from_slice(&[0x42, 0, 0x42, 0, 0x42, 0, 0x42, 0, 0x41, 0, 0x10, 2, 0x42]);
            push_sleb(&mut body, Errno::Enosys.to_syscall_ret());
            body.extend_from_slice(&[0x52, 0x04, 0x40, 0x41, 12, 0x10, 1, 0x1a, 0x0b]);

            // 3. SYS_riscv_flush_icache(0, 0, 0) == 0
            body.extend_from_slice(&[0x42, 0, 0x42, 0, 0x42, 0, 0x10, 3, 0x42, 0, 0x52]);
            body.extend_from_slice(&[0x04, 0x40, 0x41, 13, 0x10, 1, 0x1a, 0x0b]);

            // 4. SYS_riscv_flush_icache(0, 0, 1) == 0
            body.extend_from_slice(&[0x42, 0, 0x42, 0, 0x42, 1, 0x10, 3, 0x42, 0, 0x52]);
            body.extend_from_slice(&[0x04, 0x40, 0x41, 14, 0x10, 1, 0x1a, 0x0b]);

            // 5. SYS_riscv_flush_icache(0, 0, 2) == -EINVAL (-22)
            body.extend_from_slice(&[0x42, 0, 0x42, 0, 0x42, 2, 0x10, 3, 0x42]);
            push_sleb(&mut body, Errno::Einval.to_syscall_ret());
            body.extend_from_slice(&[0x52, 0x04, 0x40, 0x41, 15, 0x10, 1, 0x1a, 0x0b]);

            // Write "RISCV_OK\n"
            body.extend_from_slice(&[0x41, 1, 0x42]);
            push_sleb(&mut body, 0x1_2000);
            body.extend_from_slice(&[0x42, 9, 0x10, 0, 0x1a, 0x41, 0, 0x10, 1, 0x1a]);

            let wasm = build_minimal_v2_module(
                &v2_hdr(0),
                &[
                    ("linux", "SYS_riscv_hwprobe", &[0x00, 0x03]),
                    ("linux", "SYS_riscv_flush_icache", &[0x00, 0x04]),
                ],
                false,
                None,
                &[(2, 0x7e)],
                &body,
                &[(0x1_2000, b"RISCV_OK\n")],
                &[
                    (&[0x7e, 0x7e, 0x7e, 0x7e, 0x7f], &[0x7e]),
                    (&[0x7e, 0x7e, 0x7e], &[0x7e]),
                ],
            );
            let os = WasmOs::new(64 << 20);
            assert!(os.is_ok());
            let Ok(os) = os else { return };
            let out = run_async(os.run_command(&wasm, &["/bin/riscv"], &[], b""));
            assert!(out.is_ok(), "riscv module failed: {out:?}");
            let Ok(out) = out else { return };
            assert_eq!(out.exit_code, 0);
            assert_eq!(out.stdout, b"RISCV_OK\n");
            assert_eq!(os.budget().used(), 0);
        }
    }
}
