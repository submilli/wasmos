//! Engine-free Linux syscall execution seam (`SyscallEnv`, `TestSyscallEnv`, and domain handlers).
//!
//! Upholds `docs/arch.md` §5.2 & Invariant I4: zero Wasmtime types appear anywhere in `syscall/`.
//! Every syscall handler can be unit-tested directly against [`TestSyscallEnv`] (`VecGuestMem` +
//! `FakeClock` + `DeterministicEntropy`).

pub mod dispatch;
pub mod fs;
pub mod harness;
pub mod io;
pub mod mm;
pub mod net;
pub mod poll;
pub mod process;
pub mod seam;
pub mod signal;
pub mod sync;
pub mod time_sys;

pub use self::harness::SyscallHarness;
pub use self::seam::{SyscallBlockState, SyscallControl, SyscallCtx, SyscallOutcome};

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::Instant;

use tokio::sync::mpsc;
use wasmos_abi::linux::{O_RDWR, O_WRONLY};
use wasmos_abi::{Errno, kernel_block};

use crate::budget::{BudgetedVec, MemoryBudget};
use crate::clock::FakeClock;
use crate::entropy::DeterministicEntropy;
use crate::event::WaitQueue;
use crate::fd::{FdEntry, OpenFileKind};
use crate::mem::{GuestMemory, VecGuestMem};
use crate::net::{NetSubsystem, NetworkConfig};
use crate::signal::{SignalActions, SignalsV2};
use crate::state::{KernelState, ProcessEntry, ThreadEntry};
use crate::tty::Tty;
use crate::vfs::{BaseImage, ProcView, Vfs};

/// Control-flow signal returned when a guest fiber exits, is killed by a signal, or aborts a wait.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SuspendError {
    /// Guest thread or process terminated (`SYS_exit`, `SYS_exit_group`, `SIGKILL`, `SIGSEGV`, etc.).
    Terminated(&'static str),
}

/// Abstract VM environment passed to every syscall handler (SOLID Dependency Inversion).
///
/// Production (`wasmos-vm`) implements this over `wasmtime::Caller<'_, StoreState>`;
/// unit tests implement this over [`TestSyscallEnv`].
pub trait SyscallEnv: GuestMemory {
    fn kernel(&self) -> &KernelState;
    fn kernel_mut(&mut self) -> &mut KernelState;

    /// Runs `f` with simultaneous mutable access to `KernelState` and non-growing `GuestMemory`.
    fn with_kernel_and_mem(&mut self, f: &mut dyn FnMut(&mut KernelState, &mut dyn GuestMemory));

    /// Suspends the calling thread's fiber until woken by the scheduler.
    fn suspend(&mut self) -> Result<(), SuspendError>;

    /// Reads the calling thread's current `__stack_pointer` global (`SYS_sigaltstack`).
    fn current_stack_pointer(&mut self) -> Result<u64, Errno>;

    /// Validates and caches a candidate Wasm binary synchronously (`execve` / `SYS_spawn`).
    fn validate_executable(&mut self, wasm_bytes: &[u8]) -> Result<(), Errno>;

    /// Returns `true` if the active process is dynamically linked (`dylink.0`) with loaded DSOs.
    fn is_dynamic_with_modules(&self) -> bool {
        false
    }

    /// VM bridge for `SYS_dlsym` (`dylink.0`).
    fn dl_sym(
        &mut self,
        _handle: i64,
        _name_ptr: u64,
        _out_addr: u64,
        _err_buf: u64,
        _err_cap: u64,
    ) -> i64 {
        -1
    }

    /// VM bridge for `SYS_dlclose` (`dylink.0`).
    fn dl_close(&mut self, _handle: i64) -> i64 {
        -1
    }

    /// VM bridge for `SYS_dladdr` (`dylink.0`).
    fn dl_addr(&mut self, _addr: u64, _info_ptr: u64) -> i64 {
        0
    }
}

/// Extracts a 32-bit signed scalar argument from sign-extended `u64` raw syscall args.
#[must_use]
pub fn arg_i32(args: &[u64], idx: usize) -> i32 {
    let raw = args.get(idx).copied().unwrap_or(0) & 0xffff_ffff;
    let low = u32::try_from(raw).unwrap_or(0);
    i32::from_ne_bytes(low.to_ne_bytes())
}

/// Extracts a 64-bit unsigned scalar argument from raw syscall args.
#[must_use]
pub fn arg_u64(args: &[u64], idx: usize) -> u64 {
    args.get(idx).copied().unwrap_or(0)
}

/// Extracts a 64-bit signed scalar argument from raw syscall args.
#[must_use]
pub fn arg_i64(args: &[u64], idx: usize) -> i64 {
    i64::from_ne_bytes(arg_u64(args, idx).to_ne_bytes())
}

/// Resolves `dirfd` (`AT_FDCWD` or an open `VfsFile` directory/file descriptor) to its base path.
pub fn resolve_dirfd_base(kernel: &KernelState, dirfd: i32) -> Result<String, Errno> {
    if dirfd == wasmos_abi::linux::AT_FDCWD {
        return Ok(kernel.active_proc()?.cwd.clone());
    }
    let fds = &kernel.active_proc()?.fds;
    let entry = fds.get(&dirfd).ok_or(Errno::Ebadf)?;
    let ofd = kernel.open_files.get(&entry.ofd_id).ok_or(Errno::Ebadf)?;
    match &ofd.kind {
        OpenFileKind::VfsFile { path, .. } => Ok(path.clone()),
        _ => Err(Errno::Enotdir),
    }
}

/// Reads a guest path C-string and resolves it relative to `dirfd` inside `Vfs`.
pub fn resolve_at(
    env: &dyn SyscallEnv,
    dirfd: i32,
    path_ptr: u64,
    follow_final_symlink: bool,
) -> Result<(String, ProcView), Errno> {
    let raw_path = env.read_cstr(path_ptr)?;
    if raw_path.is_empty() {
        return Err(Errno::Enoent);
    }
    let k = env.kernel();
    let base_dir = if raw_path.starts_with('/') {
        "/".to_string()
    } else {
        resolve_dirfd_base(k, dirfd)?
    };
    let view = k.build_proc_view();
    let norm = k
        .vfs
        .resolve_path(&base_dir, &raw_path, follow_final_symlink, &view)?;
    Ok((norm, view))
}

/// Applies default actions (`SIGKILL`, `SIGSTOP`, default `Terminate`) for pending unmasked
/// signals and returns `Ok(true)` if a caught signal interrupts a blocking wait.
pub fn check_and_deliver_signals(
    env: &mut dyn SyscallEnv,
    in_blocking_wait: bool,
    always_interrupt: bool,
) -> Result<bool, SuspendError> {
    use crate::signal::{
        DefaultSignalAction, SIG_DFL, SIG_IGN, SIGKILL, SIGSTOP, default_action, dequeue_unmasked,
    };

    loop {
        let next_sig = {
            let k = env.kernel_mut();
            let cur_pid = k.current_pid;
            let cur_tid = k.current_tid;
            let Some(sig_blocked) = k.threads.get(&cur_tid).map(|t| t.sig_blocked) else {
                return Ok(false);
            };
            let held = sig_blocked | k.caught_mask(cur_pid);
            let from_thread = k
                .threads
                .get_mut(&cur_tid)
                .and_then(|t| dequeue_unmasked(&mut t.sig_pending, held));
            let sig = if let Some(sig) = from_thread {
                sig
            } else if let Some(sig) = k
                .processes
                .get_mut(&cur_pid)
                .and_then(|p| dequeue_unmasked(&mut p.sig_pending, held))
            {
                sig
            } else {
                break;
            };
            let act = k
                .processes
                .get(&cur_pid)
                .and_then(|p| p.sig_actions.get(sig))
                .unwrap_or_default();
            (sig, act)
        };
        let (sig, act) = next_sig;

        if sig == SIGKILL {
            if let Ok(p) = env.kernel_mut().active_proc_mut() {
                p.group_exit_status = Some(i32::from(SIGKILL));
            }
            return Err(SuspendError::Terminated("process_killed"));
        }

        if sig == SIGSTOP
            || (act.handler == SIG_DFL && default_action(sig) == DefaultSignalAction::Stop)
        {
            let ppid = if let Ok(p) = env.kernel_mut().active_proc_mut() {
                p.stopped = true;
                p.stop_report = Some(sig);
                p.ppid
            } else {
                0
            };
            env.kernel_mut().wake_wait4_parent(ppid);
            env.suspend()?;
            continue;
        }

        if act.handler == SIG_IGN {
            continue;
        }
        if act.handler == SIG_DFL {
            match default_action(sig) {
                DefaultSignalAction::Ignore | DefaultSignalAction::Continue => continue,
                DefaultSignalAction::Terminate => {
                    if let Ok(p) = env.kernel_mut().active_proc_mut() {
                        p.group_exit_status = Some(i32::from(sig));
                    }
                    return Err(SuspendError::Terminated("process_signal_terminated"));
                }
                DefaultSignalAction::Stop => continue,
            }
        }
    }
    Ok(env
        .kernel_mut()
        .interrupts_wait(in_blocking_wait, always_interrupt))
}

type SuspendHook = Box<dyn FnMut(&mut KernelState, &mut VecGuestMem) -> Result<(), SuspendError>>;

/// Wasmtime-free in-memory syscall test harness (`KernelState` + `VecGuestMem` + `FakeClock`).
pub struct TestSyscallEnv {
    pub kernel: KernelState,
    pub mem: VecGuestMem,
    pub fake_clock: Arc<FakeClock>,
    pub stack_pointer: u64,
    on_suspend: Option<SuspendHook>,
}

impl Default for TestSyscallEnv {
    fn default() -> Self {
        Self::new()
    }
}

impl TestSyscallEnv {
    pub const KB_ADDR: u64 = 0x1_0000;
    pub const INITIAL_BRK: u64 = 0x4_0000;

    #[must_use]
    pub fn new() -> Self {
        let budget = MemoryBudget::new(32 << 20);
        let fake_clock = Arc::new(FakeClock::new(1_700_000_000));
        let (net_tx, _net_rx) = mpsc::unbounded_channel();
        let mut kernel = KernelState {
            budget: Arc::clone(&budget),
            boot_instant: Instant::now(),
            clock: Arc::clone(&fake_clock) as Arc<dyn crate::clock::Clock>,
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
            entropy: Arc::new(DeterministicEntropy::new(7)),
            sig2: SignalsV2::default(),
        };

        let in_ofd = kernel.alloc_ofd(OpenFileKind::StdinPipe, 0);
        let out_ofd = kernel.alloc_ofd(OpenFileKind::StdoutCapture, O_WRONLY);
        let err_ofd = kernel.alloc_ofd(OpenFileKind::StderrCapture, O_WRONLY);
        let mut fds = BTreeMap::new();
        fds.insert(0, FdEntry { ofd_id: in_ofd, cloexec: false });
        fds.insert(1, FdEntry { ofd_id: out_ofd, cloexec: false });
        fds.insert(2, FdEntry { ofd_id: err_ofd, cloexec: false });

        kernel.threads.insert(
            1,
            ThreadEntry {
                tid: 1,
                pid: 1,
                kb_addr: Self::KB_ADDR,
                frame_buf_addr: None,
                extra_tls_vma: None,
                sig_blocked: 0,
                sig_pending: 0,
                clear_child_tid: 0,
                robust_list_head: 0,
                wait_reason: None,
                block_state: SyscallBlockState::Fresh,
                thread_exit_code: None,
                fork_requested: None,
                clone_thread_requested: None,
                dlopen_requested: None,
                dlopen_result: None,
                spawn_requested: None,
                spawn_result: None,
            },
        );
        kernel.processes.insert(
            1,
            ProcessEntry {
                pid: 1,
                ppid: 0,
                pgid: 1,
                sid: 1,
                exe_path: "/bin/test".to_string(),
                argv: vec!["/bin/test".to_string()],
                env: vec!["PATH=/bin".to_string()],
                wasm_bytes: Arc::from(&b"\0asm\x01\0\0\0"[..]),
                is_dynamic: false,
                mem_id: 1,
                brk_pos: Self::INITIAL_BRK,
                free_vmas: BTreeMap::new(),
                mmap_tails: BTreeMap::new(),
                shared_mmaps: BTreeMap::new(),
                fds,
                cwd: "/".to_string(),
                umask: 0o022,
                sig_actions: SignalActions::default(),
                sig_pending: 0,
                stopped: false,
                stop_report: None,
                continue_report: false,
                threads: vec![1],
                group_exit_status: None,
                exec_requested: None,
            },
        );

        let mut mem = VecGuestMem::new(8 * 65_536);
        let kb = kernel_block::KernelBlock::default();
        let _ = mem.write_bytes(Self::KB_ADDR, &kb.encode());
        let _ = O_RDWR;

        Self {
            kernel,
            mem,
            fake_clock,
            stack_pointer: 0x3_0000,
            on_suspend: None,
        }
    }

    pub fn set_on_suspend<F>(&mut self, hook: F)
    where
        F: FnMut(&mut KernelState, &mut VecGuestMem) -> Result<(), SuspendError> + 'static,
    {
        self.on_suspend = Some(Box::new(hook));
    }
}

impl GuestMemory for TestSyscallEnv {
    fn mem_len(&self) -> u64 {
        self.mem.mem_len()
    }

    fn read_into(&self, addr: u64, dst: &mut [u8]) -> Result<(), Errno> {
        self.mem.read_into(addr, dst)
    }

    fn write_bytes(&mut self, addr: u64, src: &[u8]) -> Result<(), Errno> {
        self.mem.write_bytes(addr, src)
    }

    fn grow_pages(&mut self, delta_pages: u64) -> Result<(), Errno> {
        self.mem.grow_pages(delta_pages)
    }
}

impl SyscallEnv for TestSyscallEnv {
    fn kernel(&self) -> &KernelState {
        &self.kernel
    }

    fn kernel_mut(&mut self) -> &mut KernelState {
        &mut self.kernel
    }

    fn with_kernel_and_mem(&mut self, f: &mut dyn FnMut(&mut KernelState, &mut dyn GuestMemory)) {
        f(&mut self.kernel, &mut self.mem);
    }

    fn suspend(&mut self) -> Result<(), SuspendError> {
        if let Some(mut hook) = self.on_suspend.take() {
            let res = hook(&mut self.kernel, &mut self.mem);
            self.on_suspend = Some(hook);
            res
        } else {
            Err(SuspendError::Terminated("unexpected_suspend_in_test"))
        }
    }

    fn current_stack_pointer(&mut self) -> Result<u64, Errno> {
        Ok(self.stack_pointer)
    }

    fn validate_executable(&mut self, wasm_bytes: &[u8]) -> Result<(), Errno> {
        if wasm_bytes.starts_with(b"\0asm\x01\0\0\0") {
            Ok(())
        } else {
            Err(Errno::Enoexec)
        }
    }
}
