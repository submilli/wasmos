//! Wasmtime-free unit-test harness (`SyscallHarness`) for [`SyscallCtx`] handlers (`M1-02`).
//!
//! Runs syscall handlers directly against [`VecGuestMem`], [`FakeClock`], and
//! [`DeterministicEntropy`] with page 0 (`[0, 64 KiB)`) marked `PROT_NONE`, requiring zero
//! guest binaries and zero engine handles (`docs/arch.md` §5.2, §5.3).

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use wasmos_abi::linux::O_WRONLY;
use wasmos_abi::{DEFAULT_TASK_SIZE, Errno, kernel_block};

use super::seam::{
    SyscallCtx, SyscallOutcome, begin_syscall, run_handler_step, run_import_step, run_syscall_step,
};
use crate::budget::{DEFAULT_MAX_VMAS_PER_OS, MemoryBudget};
use crate::clock::FakeClock;
use crate::entropy::DeterministicEntropy;
use crate::event::{NetWakeQueue, WaitQueue};
use crate::fd::{FdEntry, OpenFileDesc, OpenFileKind};
use crate::mem::{GuestMem, GuestMemExt, PagePerm, VecGuestMem};
use crate::net::{NetSubsystem, NetworkConfig};
use crate::oom::OomPolicy;
use crate::signal::{SignalActions, SignalsV2};
use crate::state::{
    FutexTable, KernelState, ProcRunState, ProcessEntry, ThreadEntry, ThreadState, TimerHeap,
};
use crate::tty::Tty;
use crate::vfs::{BaseImage, FsAsyncQueue, Vfs};

const MAX_HARNESS_BLOCK_ITERS: usize = 1_024;

/// Pure-Rust unit-test harness pairing [`KernelState`] with byte-vector [`VecGuestMem`].
pub struct SyscallHarness {
    pub kernel: KernelState,
    pub mem: VecGuestMem,
    pub fake_clock: Arc<FakeClock>,
    pub pid: i32,
    pub tid: i32,
    pub sp: u64,
    scratch_cursor: u64,
}

impl Default for SyscallHarness {
    fn default() -> Self {
        Self::new()
    }
}

impl SyscallHarness {
    pub const KB_ADDR: u64 = 0x1_0000;
    pub const DEFAULT_SP: u64 = 0x1_f000;
    pub const SCRATCH_BASE: u64 = 0x2_0000;
    pub const INITIAL_BRK: u64 = 0x4_0000;

    #[must_use]
    pub fn new() -> Self {
        Self::with_budget_config(32 << 20, OomPolicy::KillOs, DEFAULT_MAX_VMAS_PER_OS, false)
    }

    /// Constructs a [`SyscallHarness`] with explicit memory limit, [`OomPolicy`], VMA cap, and
    /// optional commit-accounting attached to PID 1's [`crate::mm::AddressSpace`].
    #[must_use]
    pub fn with_budget_config(
        limit_bytes: u64,
        policy: OomPolicy,
        max_vmas: u64,
        charge_mm: bool,
    ) -> Self {
        let budget = MemoryBudget::with_config(limit_bytes, policy, max_vmas);
        let fake_clock = Arc::new(FakeClock::new(1_700_000_000));
        let clock = Arc::clone(&fake_clock) as Arc<dyn crate::clock::Clock>;
        let mut vfs = Vfs::from_base_image(&BaseImage::new(), Arc::clone(&budget));
        vfs.set_clock(Arc::clone(&clock));
        let net_wakes = NetWakeQueue::new();
        let mut kernel = KernelState {
            budget: Arc::clone(&budget),
            shm: crate::mm::SharedObjectTable::in_memory(),
            ipc: Default::default(),
            vcpu_count: 1,
            pids_max: crate::state::DEFAULT_PIDS_MAX,
            pids_max_events: 0,
            fiber_stack_bytes: 0,
            clock,
            vfs,
            fs_async: FsAsyncQueue::new(net_wakes.clone()),
            tty: Tty::new(false, false),
            tty_wq: WaitQueue::new(),
            ptys: Default::default(),
            net: NetSubsystem::new(NetworkConfig::default(), Arc::clone(&budget), net_wakes),
            current_pid: 1,
            current_tid: 1,
            next_pid: 2,
            main_pid: 1,
            next_mem_id: 2,
            next_pipe_id: 1,
            next_ofd_id: 1,
            next_fd_table_id: 1,
            open_files: BTreeMap::new(),
            fd_tables: BTreeMap::new(),
            processes: BTreeMap::new(),
            threads: BTreeMap::new(),
            futex_queues: FutexTable::new(),
            timers: TimerHeap::new(),
            timer_objs: Default::default(),
            inotify: Default::default(),
            pidfds: Default::default(),
            zombies: BTreeMap::new(),
            pipes: BTreeMap::new(),
            proc_run_queue: VecDeque::new(),
            sched_hook: None,
            console: crate::console::ConsoleState::captured(&budget, Vec::new()),
            entropy: Arc::new(DeterministicEntropy::new(7)),
            sig2: SignalsV2::default(),
            crashes: crate::crash::CrashLog::new(),
            fork_refusals: crate::fork_policy::ForkRefusalLog::new(),
            uts: crate::uts::Uts::default(),
        };

        let in_ofd = stdio_ofd(&mut kernel, OpenFileKind::StdinPipe, 0);
        let out_ofd = stdio_ofd(&mut kernel, OpenFileKind::StdoutCapture, O_WRONLY);
        let err_ofd = stdio_ofd(&mut kernel, OpenFileKind::StderrCapture, O_WRONLY);
        let fds = BTreeMap::from([
            (0, FdEntry { ofd_id: in_ofd, cloexec: false }),
            (1, FdEntry { ofd_id: out_ofd, cloexec: false }),
            (2, FdEntry { ofd_id: err_ofd, cloexec: false }),
        ]);

        let mut mm = crate::mm::AddressSpace::new_flat(Self::INITIAL_BRK, DEFAULT_TASK_SIZE);
        if charge_mm {
            let _ = mm.charge_initial(&budget, false);
        }

        let fd_table = kernel.alloc_fd_table(fds);
        let mut t1 = ThreadEntry::new(1, 1, Self::KB_ADDR);
        t1.fd_table = fd_table;
        t1.state = ThreadState::Running;
        kernel.threads.insert(1, t1);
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
                wasm_budget: None, charge: None,
                is_dynamic: false,
                loaded_dsos: Vec::new(),
                fork_info: crate::fork_policy::ProcessForkInfo::default_instrumented("/bin/test"),
                mem_id: 1,
                mm,
                dying_fd_tables: Vec::new(),
                rlimits: crate::rlimit::Rlimits::DEFAULT,
                cwd: "/".to_string(),
                umask: 0o022,
                sig_actions: SignalActions::default(),
                sig_pending: crate::signal::SigPending::default(),
                stopped: false,
                stop_report: None,
                continue_report: false,
                threads: vec![1],
                run_state: ProcRunState::Running {
                    woken_while_running: false,
                },
                runnable_threads: VecDeque::new(),
                child_wq: WaitQueue::new(),
                group_exit_status: None,
                child_subreaper: false,
                oom_score_adj: 0,
                dyncall_counts: crate::dyncall_counts::DyncallCounts::default(),
                cpu: crate::cputime::ProcessCpuTime::default(),
            },
        );

        let mut mem = VecGuestMem::new(524_288);
        // Protect page 0 (`[0, 64 KiB)`) as unmapped `PROT_NONE` (`docs/arch.md` §6.1).
        mem.set_page_perm(0, PagePerm::NONE);
        let kb = kernel_block::KernelBlock::default();
        let _ = mem.write_struct(Self::KB_ADDR, &kb);

        Self {
            kernel,
            mem,
            fake_clock,
            pid: 1,
            tid: 1,
            sp: Self::DEFAULT_SP,
            scratch_cursor: Self::SCRATCH_BASE,
        }
    }

    /// Grows `VecGuestMem` by `pages` and makes the new pages readable and writable, as scratch
    /// space for a test. Growth alone leaves them unmapped, as it does for a process memory.
    pub fn grow_scratch(&mut self, pages: u64) -> Result<(), Errno> {
        let old_len = self.mem.mem_len();
        self.mem.grow_pages(pages)?;
        let added = self.mem.mem_len().saturating_sub(old_len);
        self.mem.protect_pages(old_len, added, PagePerm::RW)
    }

    /// Bump-allocates a 16-byte-aligned zeroed buffer in `VecGuestMem` above page 1.
    pub fn alloc(&mut self, bytes: u64) -> u64 {
        let aligned = self.scratch_cursor.saturating_add(15) & !15;
        self.scratch_cursor = aligned.saturating_add(bytes.max(16));
        aligned
    }

    /// Allocates and writes a NUL-terminated C string into `VecGuestMem`, returning its address.
    pub fn alloc_cstr(&mut self, s: &str) -> u64 {
        let len = u64::try_from(s.len().saturating_add(1)).unwrap_or(16);
        let addr = self.alloc(len);
        let _ = self.mem.put_cstr(addr, s);
        addr
    }

    /// Invokes a closure directly with a constructed [`SyscallCtx`].
    pub fn call<R>(&mut self, f: impl FnOnce(&mut SyscallCtx<'_>) -> R) -> R {
        let mut ctx = SyscallCtx::new(
            &mut self.kernel,
            self.pid,
            self.tid,
            self.sp,
            &mut self.mem,
        );
        f(&mut ctx)
    }

    /// Resets `self.tid`'s [`SyscallBlockState`] to `Fresh` before stepping a new syscall.
    pub fn begin(&mut self) {
        begin_syscall(&mut self.kernel, self.tid);
    }

    fn prepare_harness_step(&mut self) {
        let is_stopped = self
            .kernel
            .processes
            .get(&self.pid)
            .is_some_and(|p| p.stopped);
        if !is_stopped {
            if let Some(t) = self.kernel.threads.get_mut(&self.tid) {
                if t.state == ThreadState::Runnable {
                    t.state = ThreadState::Running;
                    t.woken_while_running = false;
                }
            }
            if let Some(p) = self.kernel.processes.get_mut(&self.pid) {
                p.runnable_threads.retain(|&cand| cand != self.tid);
                p.run_state = ProcRunState::Running {
                    woken_while_running: false,
                };
            }
        }
    }

    fn after_block_hook(&mut self) {
        let now = self.kernel.clock.now_instant();
        let _ = self.kernel.wake_expired_timers(now);
        self.kernel.flush_net_wakes();
        if self
            .kernel
            .threads
            .get(&self.tid)
            .is_some_and(|t| t.state == ThreadState::Blocked)
        {
            let _ = self.kernel.wake_thread(self.tid);
        }
    }

    /// Runs one full seam step (pre/post signals + `syscall_exit` epilogue) for `handler`.
    pub fn step_fn(
        &mut self,
        handler: impl FnOnce(&mut SyscallCtx<'_>) -> SyscallOutcome,
    ) -> SyscallOutcome {
        self.prepare_harness_step();
        self.call(|ctx| run_handler_step(ctx, handler))
    }

    /// Runs one full seam step for `sys_nr` (`wasmos_abi::syscalls::nr::*`).
    pub fn step_nr(&mut self, sys_nr: u32, args: &[u64]) -> SyscallOutcome {
        self.prepare_harness_step();
        self.call(|ctx| run_syscall_step(ctx, sys_nr, args))
    }

    /// Runs one full seam step for any `linux.SYS_*` import (numbered, synthetic, or `SYS__syscall`).
    pub fn step_import(
        &mut self,
        import_name: &str,
        nr_opt: Option<u32>,
        args: &[u64],
    ) -> SyscallOutcome {
        self.prepare_harness_step();
        self.call(|ctx| run_import_step(ctx, import_name, nr_opt, args))
    }

    /// Drives the `docs/arch.md` §5.2 seam loop (`Block` -> `on_block` -> retry) until `Done` or `Control`.
    pub fn run_nr_with_wakeup(
        &mut self,
        sys_nr: u32,
        args: &[u64],
        mut on_block: impl FnMut(&mut KernelState, &mut VecGuestMem),
    ) -> SyscallOutcome {
        self.begin();
        for _ in 0..MAX_HARNESS_BLOCK_ITERS {
            let out = self.step_nr(sys_nr, args);
            if out != SyscallOutcome::Block {
                return out;
            }
            on_block(&mut self.kernel, &mut self.mem);
            self.after_block_hook();
        }
        SyscallOutcome::Block
    }

    /// Drives the seam loop for an arbitrary handler closure (`Block` -> `on_block` -> retry).
    pub fn run_fn_with_wakeup(
        &mut self,
        mut handler: impl FnMut(&mut SyscallCtx<'_>) -> SyscallOutcome,
        mut on_block: impl FnMut(&mut KernelState, &mut VecGuestMem),
    ) -> SyscallOutcome {
        self.begin();
        for _ in 0..MAX_HARNESS_BLOCK_ITERS {
            self.prepare_harness_step();
            let out = self.call(|ctx| run_handler_step(ctx, &mut handler));
            if out != SyscallOutcome::Block {
                return out;
            }
            on_block(&mut self.kernel, &mut self.mem);
            self.after_block_hook();
        }
        SyscallOutcome::Block
    }
}

/// Opens one of the harness's own three descriptions. Unlike [`KernelState::alloc_ofd`] it
/// charges nothing, and neither do the harness's process and thread: a test starts from a
/// budget that holds only what the test itself makes, whatever its size.
fn stdio_ofd(kernel: &mut KernelState, kind: OpenFileKind, status_flags: i32) -> u64 {
    let id = kernel.next_ofd_id;
    kernel.next_ofd_id = kernel.next_ofd_id.saturating_add(1);
    kernel.open_files.insert(
        id,
        OpenFileDesc {
            kind,
            status_flags,
            ref_count: 1,
            charge: kernel.budget.reservation(),
            pins: 0,
            wq: WaitQueue::new(),
            pos_owner: None,
            pos_wq: WaitQueue::new(),
            ino: 0,
            host: None,
            unlinked: false,
        },
    );
    id
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use wasmos_abi::RESTART_SYSCALL;
    use wasmos_abi::linux::POLLIN;

    use super::*;
    use crate::mem::GuestMem;
    use crate::signal::{KSigAction, SA_RESTART, SIGCONT, SIGKILL, SIGSTOP, SIGUSR1};
    use crate::syscall::seam::SyscallControl;

    #[test]
    fn seam_handles_restartable_block_sa_restart_control_and_post_sigstop_idempotence() {
        let mut h = SyscallHarness::new();
        if let Some(p) = h.kernel.processes.get_mut(&1) {
            let _ = p.sig_actions.set(
                SIGUSR1,
                KSigAction { handler: 8, flags: SA_RESTART, restorer: 0, mask: 0 },
            );
        }

        // 1. Restartable wait (`restartable = true`) interrupted by `SA_RESTART` handler -> `RESTART_SYSCALL`
        //    and `signal_pending = 1` published in `VecGuestMem` kernel block.
        let child_wq = h
            .kernel
            .processes
            .get(&1)
            .map_or_else(WaitQueue::new, |p| p.child_wq.clone());
        let wq_for_step = child_wq.clone();
        h.begin();
        let step1 = h.step_fn(|ctx| {
            if let Some(sig_out) = ctx.check_signals_for_wait(true) {
                return sig_out;
            }
            ctx.block_on_wq(&wq_for_step, POLLIN)
        });
        assert_eq!(step1, SyscallOutcome::Block);
        assert!(
            h.kernel
                .threads
                .get(&1)
                .is_some_and(|t| t.is_waiting_on(&child_wq))
        );

        h.kernel.send_signal_to_pid(1, SIGUSR1);
        let step2 = h.step_fn(|ctx| {
            if let Some(sig_out) = ctx.check_signals_for_wait(true) {
                return sig_out;
            }
            SyscallOutcome::ok(0)
        });
        assert_eq!(step2, SyscallOutcome::Done(RESTART_SYSCALL));
        assert_eq!(
            h.mem.read_u32(SyscallHarness::KB_ADDR.saturating_add(kernel_block::SIGNAL_PENDING_OFFSET)),
            Ok(1)
        );
        // Clear pending `SIGUSR1` before next scenario.
        if let Some(p) = h.kernel.processes.get_mut(&1) {
            p.sig_pending.clear();
        }

        // 2. Post-handler `SIGSTOP` stashes `Completed(ret)` so `SIGCONT` finishes without re-running handler!
        let runs = AtomicUsize::new(0);
        h.begin();
        let stop_step = h.step_fn(|ctx| {
            let _ = runs.fetch_add(1, Ordering::SeqCst);
            ctx.kernel.send_signal_to_pid(1, SIGSTOP);
            SyscallOutcome::ok(77)
        });
        assert_eq!(stop_step, SyscallOutcome::Block);
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert_eq!(h.kernel.processes.get(&1).map(|p| p.stopped), Some(true));

        h.kernel.send_signal_to_pid(1, SIGCONT);
        let resume_step = h.step_fn(|_ctx| {
            let _ = runs.fetch_add(1, Ordering::SeqCst);
            SyscallOutcome::ok(999)
        });
        assert_eq!(resume_step, SyscallOutcome::Done(77));
        assert_eq!(runs.load(Ordering::SeqCst), 1);

        // 3. Pre-entry `SIGKILL` returns `Control(TerminateSignal { sig: SIGKILL })`.
        h.kernel.send_signal_to_pid(1, SIGKILL);
        assert_eq!(
            h.step_fn(|_ctx| SyscallOutcome::ok(0)),
            SyscallOutcome::Control(SyscallControl::TerminateSignal { sig: SIGKILL })
        );
    }
}
