//! Engine-free synchronous syscall seam (`SyscallCtx`, `SyscallOutcome`, `SyscallControl`).
//!
//! Implements `docs/arch.md` §4.3, §4.4, and §5.2:
//! - Every syscall handler is a plain synchronous function over [`SyscallCtx`] returning
//!   [`SyscallOutcome::Done`], [`SyscallOutcome::Block`], or [`SyscallOutcome::Control`].
//! - Handlers hold no type of the engine's and cannot suspend across a borrow of [`KernelState`]
//!   (Invariants I4, I5, I6).

#![forbid(unsafe_code)]

use std::time::Instant;

use wasmos_abi::Errno;

use super::dispatch::{lookup_nr_handler, resolve_syscall};
use crate::budget::OomDiagnosis;
use crate::dylink::DlopenRequest;
use crate::event::WaitQueue;
use crate::mem::{AbiStruct, GuestMem, GuestMemExt};
use crate::signal::delivery::syscall_exit_mem;
use crate::signal::{
    DefaultSignalAction, SIG_DFL, SIG_IGN, SIGKILL, SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU,
    default_action, dequeue_from_pair, sig_bit,
};
use crate::state::{
    ExecRequest, ForkRequest, FutexKey, KernelState, SpawnRequest, ThreadCloneRequest,
};

/// Per-thread state preserved across [`SyscallOutcome::Block`] and [`SyscallControl::GrowMemory`]
/// re-evaluations of one syscall, and cleared automatically when a syscall starts or finishes
/// (`docs/arch.md` §4.3, §5.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SyscallBlockState {
    #[default]
    Fresh,
    /// Cached absolute `Instant` deadline computed on first entry of a relative-timeout syscall.
    Deadline(Option<Instant>),
    /// Active `FUTEX_WAIT` / `FUTEX_WAIT_BITSET` / `FUTEX_WAIT_REQUEUE_PI` waiter.
    FutexWaiting {
        key: FutexKey,
        bitset: u32,
        deadline: Option<Instant>,
        expected_val: Option<u32>,
        woken: bool,
    },
    /// Active `FUTEX_LOCK_PI` / `FUTEX_LOCK_PI2` (or PI-requeued `FUTEX_WAIT_REQUEUE_PI`) waiter.
    FutexPiWaiting {
        key: FutexKey,
        deadline: Option<Instant>,
        acquired: bool,
    },
    /// `rt_sigsuspend` original signal mask saved on first entry.
    SigSuspend { saved_mask: u64 },
    /// Active `rt_sigtimedwait` waiter (`wait_mask` excludes `SIGKILL | SIGSTOP`).
    SigTimedWait {
        wait_mask: u64,
        deadline: Option<Instant>,
    },
    /// `pselect6` / `ppoll` / `epoll_pwait*` cached deadline and optional saved signal mask.
    PollWait {
        deadline: Option<Instant>,
        saved_mask: Option<u64>,
    },
    /// Bytes already transferred in a multi-chunk blocking `write` / `sendto`.
    PartialTransfer { transferred: usize },
    /// Progress across a scatter-gather blocking `readv` / `writev`.
    IovTransfer {
        iov_idx: usize,
        cur_off: usize,
        total: usize,
    },
    /// Blocking `openat` waiting for a peer reader or writer on a named pipe (FIFO).
    FifoOpen {
        pipe_id: u32,
        is_reader: bool,
        peer_counter: u64,
    },
    /// Blocking `fcntl(F_SETLKW)` waiter with resolved VFS lock key, lock type, and byte range.
    LockWait {
        key: crate::vfs::VfsLockKey,
        kind: i16,
        start: u64,
        end: u64,
    },
    /// Blocked `semop` on set `semid`, waiting on `sem_num` for zero or an increase (abi §17.4).
    SemWait { semid: i32, sem_num: u16, zero: bool, deadline: Option<Instant> },
    /// Blocked `msgsnd` / `msgrcv` on message queue `msqid` (`docs/abi.md` §17.3).
    MsgWait { msqid: i32 },
    /// Linear memory grown by the VM in response to [`SyscallControl::GrowMemory`].
    MemoryGrown { base_addr: u64, pages: u64 },
    /// VM memory growth failed (`ENOMEM`) in response to [`SyscallControl::GrowMemory`].
    MemoryGrowFailed,
    /// Completed return value stashed when a post-handler `SIGSTOP` pauses before guest return.
    Completed(i64),
}

/// Engine-level control operations requested by a syscall handler (`docs/arch.md` §5.2).
///
/// Carried out by the VM / vCPU loop outside the kernel lock after [`SyscallCtx`] is dropped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyscallControl {
    /// `SYS_fork` / `SYS_clone` (fork mode): guest kernel block is `STATE_UNWINDING`;
    /// return `0` to Wasm so instrumented frames unwind to entry before cloning.
    Fork(ForkRequest),
    /// `SYS_spawn`: validate & instantiate child process, resume caller with pid or `-errno`.
    Spawn(Box<SpawnRequest>),
    /// `SYS_execve`: validate & replace the calling process image (or return `-ENOEXEC`).
    Exec(Box<ExecRequest>),
    /// `SYS_thread_clone`: suspend caller, spawn sibling fiber, resume caller with `child_tid`.
    CloneThread(ThreadCloneRequest),
    /// `SYS_dlopen`: suspend caller, load/link shared object(s), resume caller with handle or `-1`.
    Dlopen(DlopenRequest),
    /// `SYS_dlsym`: resolve symbol in the active process's VM dynamic-link table.
    DlSym {
        handle: i64,
        name: String,
        out_addr: u64,
        err_buf: u64,
        err_cap: u64,
    },
    /// `SYS_dlclose`: validate/close a dynamic-library handle in the VM.
    DlClose { handle: i64 },
    /// `SYS_dladdr`: resolve an address to its DSO/symbol info in the VM.
    DlAddr { addr: u64, info_ptr: u64 },
    /// A dynamic linker mapped part of a file with `PROT_EXEC`: the bytes at `offset` of the
    /// file `path` are at `addr`. The VM binds the translated code of the file to where it is
    /// loaded, and the call returns `result` (`docs/abi.md` §16.10).
    MapCode { result: i64, addr: u64, offset: u64, path: String },
    /// Grow the active process's linear memory by `delta_pages` 64 KiB Wasm pages and re-enter.
    GrowMemory { delta_pages: u64 },
    /// `SYS_exit`: terminate only the calling thread with `code`.
    ExitThread { code: i32 },
    /// `SYS_exit_group`: terminate all threads in the calling process with exit `code`.
    ExitGroup { code: i32 },
    /// Terminate all threads in the calling process due to uncaught/fatal signal `sig`.
    TerminateSignal { sig: u8 },
    /// Terminate the entire OS under `OomPolicy::KillOs` with the captured OOM diagnosis
    /// (`docs/arch.md` §6.4; `docs/arch-plan.md` M3-05).
    OomKill(Box<OomDiagnosis>),
    /// `SYS_sched_yield`: yield the current time slice once and return `0` when resumed.
    Yield,
}

/// Outcome of one synchronous kernel syscall handler invocation (`docs/arch.md` §5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyscallOutcome {
    /// Return `v` directly to the guest (`>= 0` on success, `-errno` on error, or `RESTART_SYSCALL`).
    Done(i64),
    /// Calling thread registered on a wait queue; unlock kernel, suspend fiber, and re-invoke on wakeup.
    Block,
    /// Unlock kernel, suspend/unwind fiber, and let the VM / vCPU loop perform `req`.
    Control(SyscallControl),
}

impl SyscallOutcome {
    #[must_use]
    pub const fn ok(val: i64) -> Self {
        Self::Done(val)
    }

    #[must_use]
    pub const fn err(errno: Errno) -> Self {
        Self::Done(errno.to_syscall_ret())
    }

    #[must_use]
    pub fn from_result(res: Result<i64, Errno>) -> Self {
        match res {
            Ok(v) => Self::Done(v),
            Err(e) => Self::Done(e.to_syscall_ret()),
        }
    }
}

impl From<Result<i64, Errno>> for SyscallOutcome {
    fn from(res: Result<i64, Errno>) -> Self {
        Self::from_result(res)
    }
}

/// Execution context passed to every kernel syscall handler (`docs/arch.md` §5.2).
///
/// Bundles the locked [`KernelState`], the calling thread's `(pid, tid)` identity and stack
/// pointer, and a [`GuestMem`] accessor for the caller's address space.
pub struct SyscallCtx<'a> {
    pub kernel: &'a mut KernelState,
    pub pid: i32,
    pub tid: i32,
    pub sp: u64,
    pub mem: &'a mut dyn GuestMem,
}

impl<'a> SyscallCtx<'a> {
    pub fn new(
        kernel: &'a mut KernelState,
        pid: i32,
        tid: i32,
        sp: u64,
        mem: &'a mut dyn GuestMem,
    ) -> Self {
        kernel.current_pid = pid;
        kernel.current_tid = tid;
        Self { kernel, pid, tid, sp, mem }
    }

    pub fn read_struct<T: AbiStruct>(&self, addr: u64) -> Result<T, Errno> {
        self.mem.read_struct(addr)
    }

    pub fn write_struct<T: AbiStruct>(&mut self, addr: u64, val: &T) -> Result<(), Errno> {
        self.mem.write_struct(addr, val)
    }

    pub fn write_opt_struct<T: AbiStruct>(&mut self, addr: u64, val: &T) -> Result<(), Errno> {
        self.mem.write_opt_struct(addr, val)
    }

    #[must_use]
    pub fn block_state(&self) -> SyscallBlockState {
        self.kernel
            .threads
            .get(&self.tid)
            .map_or(SyscallBlockState::Fresh, |t| t.block_state)
    }

    pub fn set_block_state(&mut self, state: SyscallBlockState) {
        if let Some(t) = self.kernel.threads.get_mut(&self.tid) {
            t.block_state = state;
        }
    }

    pub fn clear_block_state(&mut self) {
        self.clear_block_state_opts(false);
    }

    fn clear_block_state_opts(&mut self, preserve_munmap: bool) {
        self.kernel.cleanup_thread_wait(self.tid);
        self.kernel.cancel_fifo_open(self.tid);
        self.kernel.clear_fs_async_tid_opts(self.tid, preserve_munmap);
        self.kernel.clear_spawn_draft(self.tid);
        if let Some(t) = self.kernel.threads.get_mut(&self.tid) {
            t.block_state = SyscallBlockState::Fresh;
            t.syscall_iovs = None;
        }
    }

    /// Registers the calling thread on `wq` for `mask` and marks it [`crate::state::ThreadState::Blocked`].
    pub fn block_on_wq(&mut self, wq: &WaitQueue, mask: u32) -> SyscallOutcome {
        self.kernel.clear_fs_async_tid(self.tid);
        self.kernel
            .block_thread(self.tid, &[(wq.clone(), mask)], None);
        SyscallOutcome::Block
    }

    /// Registers the calling thread on `wqs` + optional `deadline` and marks it `Blocked`.
    pub fn block_on_wqs(
        &mut self,
        wqs: &[(WaitQueue, u32)],
        deadline: Option<Instant>,
    ) -> SyscallOutcome {
        self.kernel.clear_fs_async_tid(self.tid);
        self.kernel.block_thread(self.tid, wqs, deadline);
        SyscallOutcome::Block
    }

    /// Marks the calling thread `Blocked` until `deadline` (or an interrupting signal).
    pub fn block_until_deadline(&mut self, deadline: Instant) -> SyscallOutcome {
        self.kernel.clear_fs_async_tid(self.tid);
        self.kernel.block_thread(self.tid, &[], Some(deadline));
        SyscallOutcome::Block
    }

    /// Marks the calling thread `Blocked` until an unmasked signal arrives (`rt_sigsuspend`).
    pub fn block_until_signal(&mut self) -> SyscallOutcome {
        self.kernel.clear_fs_async_tid(self.tid);
        self.kernel.block_thread(self.tid, &[], None);
        SyscallOutcome::Block
    }

    /// Enqueues the calling thread on per-key futex queue `key` + optional `deadline` and marks it `Blocked`.
    pub fn block_on_futex(
        &mut self,
        key: FutexKey,
        bitset: u32,
        deadline: Option<Instant>,
    ) -> SyscallOutcome {
        self.kernel.clear_fs_async_tid(self.tid);
        self.kernel
            .block_thread_futex(self.tid, key, bitset, deadline);
        SyscallOutcome::Block
    }

    /// Processes pending unmasked default-action signals (`SIGKILL` first, `SIGSTOP`, default `Terminate`).
    pub fn check_default_signals(&mut self) -> Option<SyscallOutcome> {
        let stop_mask =
            sig_bit(SIGSTOP) | sig_bit(SIGTSTP) | sig_bit(SIGTTIN) | sig_bit(SIGTTOU);
        if self.kernel.has_pending_sigkill(self.pid, self.tid) {
            if let Some(t) = self.kernel.threads.get_mut(&self.tid) {
                t.sig_pending.flush_mask(sig_bit(SIGKILL));
            }
            if let Some(p) = self.kernel.processes.get_mut(&self.pid) {
                p.sig_pending.flush_mask(sig_bit(SIGKILL));
                let _ = p.latch_group_exit(i32::from(SIGKILL));
            }
            return Some(SyscallOutcome::Control(SyscallControl::TerminateSignal {
                sig: SIGKILL,
            }));
        }
        let wait_held = match self.block_state() {
            SyscallBlockState::SigTimedWait { wait_mask, .. } => {
                wait_mask & !(sig_bit(SIGKILL) | sig_bit(SIGSTOP))
            }
            _ => 0,
        };
        loop {
            let sig_blocked = self.kernel.threads.get(&self.tid).map(|t| t.sig_blocked)?;
            let defer_stop = if self.kernel.has_inflight_fs_op(self.tid) {
                stop_mask
            } else {
                0
            };
            let held =
                (sig_blocked | self.kernel.caught_mask(self.pid) | defer_stop | wait_held)
                    & !sig_bit(SIGKILL);
            let (sig, _) = match (
                self.kernel.threads.get_mut(&self.tid),
                self.kernel.processes.get_mut(&self.pid),
            ) {
                (Some(t), Some(p)) => dequeue_from_pair(&mut t.sig_pending, &mut p.sig_pending, held)?,
                (Some(t), None) => t.sig_pending.dequeue_unmasked(held)?,
                (None, Some(p)) => p.sig_pending.dequeue_unmasked(held)?,
                (None, None) => return None,
            };
            let act = self
                .kernel
                .processes
                .get(&self.pid)
                .and_then(|p| p.sig_actions.get(sig))
                .unwrap_or_default();

            if sig == SIGKILL {
                if let Some(p) = self.kernel.processes.get_mut(&self.pid) {
                    let _ = p.latch_group_exit(i32::from(SIGKILL));
                }
                return Some(SyscallOutcome::Control(SyscallControl::TerminateSignal {
                    sig: SIGKILL,
                }));
            }

            if sig == SIGSTOP
                || (act.handler == SIG_DFL && default_action(sig) == DefaultSignalAction::Stop)
            {
                self.kernel.stop_process(self.pid, sig);
                return Some(SyscallOutcome::Block);
            }

            if act.handler == SIG_IGN {
                continue;
            }
            if act.handler == SIG_DFL {
                match default_action(sig) {
                    DefaultSignalAction::Ignore | DefaultSignalAction::Continue => continue,
                    DefaultSignalAction::Terminate => {
                        if let Some(p) = self.kernel.processes.get_mut(&self.pid) {
                            let _ = p.latch_group_exit(i32::from(sig));
                        }
                        return Some(SyscallOutcome::Control(SyscallControl::TerminateSignal {
                            sig,
                        }));
                    }
                    DefaultSignalAction::Stop => continue,
                }
            }
        }
    }

    /// Checks for default-action signals and caught unmasked signals before blocking on a wait.
    ///
    /// Pass `restartable = true` when `SA_RESTART` should convert `EINTR` to `RESTART_SYSCALL`
    /// at syscall exit, or `restartable = false` for syscalls like `nanosleep` that never auto-restart.
    pub fn check_signals_for_wait(&mut self, restartable: bool) -> Option<SyscallOutcome> {
        if let Some(out) = self.check_default_signals() {
            return Some(out);
        }
        if self.kernel.interrupts_wait(true, !restartable) {
            return Some(SyscallOutcome::err(Errno::Eintr));
        }
        None
    }
}

/// Resets `tid`'s [`SyscallBlockState`] to [`SyscallBlockState::Fresh`] before a new syscall begins.
pub fn begin_syscall(kernel: &mut KernelState, tid: i32) {
    kernel.clear_fs_async_tid(tid);
    kernel.clear_spawn_draft(tid);
    if let Some(t) = kernel.threads.get_mut(&tid) {
        t.block_state = SyscallBlockState::Fresh;
        t.fsize_refused = false;
        t.syscall_iovs = None;
    }
}

/// Runs a single locked step of `handler` with pre/post signal handling, CPU slice pause on
/// blocking/control transitions, and the `syscall_exit` epilogue.
///
/// Fast synchronous syscalls (`SyscallOutcome::Done(_)`) stay inside the active vCPU CPU-time
/// slice without reading `KernelState::clock` on entry and exit; total CPU time (`user_ns +
/// sys_ns`) remains exact, while `Block` / `Control` outcomes flush and pause the slice.
pub fn run_handler_step(
    ctx: &mut SyscallCtx<'_>,
    handler: impl FnOnce(&mut SyscallCtx<'_>) -> SyscallOutcome,
) -> SyscallOutcome {
    let was_active = ctx
        .kernel
        .threads
        .get(&ctx.tid)
        .is_some_and(|t| t.cpu.slice_start.is_some());
    let outcome = run_handler_step_inner(ctx, handler);
    if was_active {
        match &outcome {
            SyscallOutcome::Done(_) => {
                if ctx.kernel.threads.get(&ctx.tid).is_some_and(|t| t.cpu.in_sys) {
                    ctx.kernel.leave_syscall_cpu(ctx.tid, false);
                }
            }
            SyscallOutcome::Control(SyscallControl::GrowMemory { .. }) => {
                let _ = ctx.kernel.enter_syscall_cpu_if_active(ctx.tid);
            }
            SyscallOutcome::Block | SyscallOutcome::Control(_) => {
                ctx.kernel.end_thread_cpu_slice(ctx.tid);
            }
        }
    }
    outcome
}

fn run_handler_step_inner(
    ctx: &mut SyscallCtx<'_>,
    handler: impl FnOnce(&mut SyscallCtx<'_>) -> SyscallOutcome,
) -> SyscallOutcome {
    ctx.kernel.current_pid = ctx.pid;
    ctx.kernel.current_tid = ctx.tid;

    if let Some(pre_sig) = ctx.check_default_signals() {
        if matches!(pre_sig, SyscallOutcome::Control(_)) {
            let saved = match ctx.block_state() {
                SyscallBlockState::SigSuspend { saved_mask } => Some(saved_mask),
                SyscallBlockState::PollWait { saved_mask, .. } => saved_mask,
                _ => None,
            };
            if let Some(saved_mask) = saved {
                if let Some(t) = ctx.kernel.threads.get_mut(&ctx.tid) {
                    t.sig_blocked = saved_mask;
                }
            }
            let preserve_munmap =
                matches!(pre_sig, SyscallOutcome::Control(SyscallControl::TerminateSignal { .. }));
            ctx.clear_block_state_opts(preserve_munmap);
        }
        return pre_sig;
    }

    if let SyscallBlockState::Completed(stashed_ret) = ctx.block_state() {
        ctx.clear_block_state();
        let final_ret = syscall_exit_mem(ctx.kernel, ctx.mem, stashed_ret);
        return SyscallOutcome::Done(final_ret);
    }

    let out = handler(ctx);
    ctx.kernel.flush_net_wakes();
    match out {
        SyscallOutcome::Done(raw_ret) => {
            ctx.clear_block_state();
            ctx.kernel.settle_fsize(ctx.tid, raw_ret);
            if let Some(post_sig) = ctx.check_default_signals() {
                if post_sig == SyscallOutcome::Block {
                    ctx.set_block_state(SyscallBlockState::Completed(raw_ret));
                }
                return post_sig;
            }
            if ctx.kernel.processes.get(&ctx.pid).is_some_and(|p| p.stopped) {
                ctx.set_block_state(SyscallBlockState::Completed(raw_ret));
                return SyscallOutcome::Block;
            }
            let final_ret = syscall_exit_mem(ctx.kernel, ctx.mem, raw_ret);
            SyscallOutcome::Done(final_ret)
        }
        SyscallOutcome::Block => SyscallOutcome::Block,
        SyscallOutcome::Control(ctrl) => {
            if !matches!(ctrl, SyscallControl::GrowMemory { .. }) {
                ctx.clear_block_state();
            }
            SyscallOutcome::Control(ctrl)
        }
    }
}

/// Runs one locked step of numbered syscall `sys_nr` on `ctx` via the ABI dispatch table.
pub fn run_syscall_step(ctx: &mut SyscallCtx<'_>, sys_nr: u32, args: &[u64]) -> SyscallOutcome {
    let handler = lookup_nr_handler(sys_nr);
    run_handler_step(ctx, |c| handler(c, args))
}

/// Runs one locked step of any `linux.SYS_*` import (numbered, synthetic, or `SYS__syscall`).
pub fn run_import_step(
    ctx: &mut SyscallCtx<'_>,
    import_name: &str,
    nr_opt: Option<u32>,
    args: &[u64],
) -> SyscallOutcome {
    let (_, handler, call_args) = resolve_syscall(import_name, nr_opt, args);
    run_handler_step(ctx, |c| handler(c, call_args))
}

/// Applies the `syscall_exit` epilogue for `(pid, tid)` after a resuming [`SyscallControl`]
/// completes in the VM.
pub fn finish_control_return(
    kernel: &mut KernelState,
    pid: i32,
    tid: i32,
    mem: &mut dyn GuestMem,
    ret: i64,
) -> i64 {
    kernel.current_pid = pid;
    kernel.current_tid = tid;
    kernel.resume_user_cpu_if_running(tid);
    syscall_exit_mem(kernel, mem, ret)
}
