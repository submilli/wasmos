//! Tracked off-vCPU task reclamation (`VcpuTracker`, `OsShutdownGuard`) and background
//! `MAP_SHARED` host bind-mount teardown (`offload_process_exit_teardown`, `spawn_exec_old_vm_teardown`).
//!
//! Ensures slow host bind-mount writebacks on process exit or `execve` run on Tokio's blocking
//! pool without keeping a `vcpu_loop` parked or holding a sibling process starved on 1-vCPU `Os`.

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;

use wasmos_abi::linux::POLLIN;
use wasmos_kernel::event::WaitQueue;
use wasmos_kernel::sched::ProcRunState;
use wasmos_kernel::syscall::mm::BindMmapTeardownPlan;
use wasmos_kernel::vfs::OpDoneSignal;

use crate::error::KernelBug;
use crate::guest_mem::GuestView;
use crate::host::is_in_host_worker;
use crate::lifecycle::finish_kernel_process;
use crate::os::Os;
use crate::process_vm::{PostStep, ProcessVm};

/// Coordinates deterministic reclamation of worker-pool `vcpu_loop` and background `ProcessVm`
/// teardown tasks on OS exit or mid-flight cancellation (`docs/arch-plan.md` M2-03, M2-07),
/// holding zero `Arc<Os>` references.
pub(crate) struct VcpuTracker {
    active: Mutex<usize>,
    cvar: Condvar,
    notify: Notify,
}

impl VcpuTracker {
    #[must_use]
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            active: Mutex::new(0),
            cvar: Condvar::new(),
            notify: Notify::new(),
        })
    }

    pub(crate) fn enter(self: &Arc<Self>) -> VcpuTaskGuard {
        let mut g = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        *g = g.saturating_add(1);
        drop(g);
        VcpuTaskGuard {
            tracker: Arc::clone(self),
        }
    }

    pub(crate) async fn wait_all_exited_async(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let done = {
                let g = self.active.lock().unwrap_or_else(PoisonError::into_inner);
                *g == 0
            };
            if done {
                return;
            }
            notified.await;
        }
    }

    /// Synchronous fallback used only by [`OsShutdownGuard::drop`] on abnormal cancellation
    /// (normal exits await [`Self::wait_all_exited_async`] without blocking any thread).
    /// Bounded to 5 seconds so an externally stalled host writeback cannot hang `Drop` forever;
    /// any still-running background teardown task releases its `ProcessVm`/`Store` and `Arc<Os>`
    /// upon completion without leaking.
    pub(crate) fn wait_all_exited(&self) {
        if is_in_host_worker() {
            return;
        }
        let mut g = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        while *g > 0 {
            let (next, res) = self
                .cvar
                .wait_timeout(g, Duration::from_secs(5))
                .unwrap_or_else(PoisonError::into_inner);
            g = next;
            if res.timed_out() {
                break;
            }
        }
    }
}

pub(crate) struct VcpuTaskGuard {
    tracker: Arc<VcpuTracker>,
}

impl Drop for VcpuTaskGuard {
    fn drop(&mut self) {
        let mut g = self
            .tracker
            .active
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *g = g.saturating_sub(1);
        if *g == 0 {
            self.tracker.cvar.notify_all();
            self.tracker.notify.notify_waiters();
        }
    }
}

/// Asynchronously shuts down remaining scheduler state and awaits all worker/teardown tasks
/// before collecting session output, avoiding blocking the caller's async executor thread.
pub(crate) async fn finish_os_teardown(os: &Os, tracker: &VcpuTracker) {
    os.sched.shutdown_all();
    os.host_socket_tasks().abort_all();
    os.bump_epoch_for_shutdown();
    tracker.wait_all_exited_async().await;
    os.host_socket_tasks().wait_all_stopped().await;
}

/// RAII session guard ensuring all `Parked`, `Queued`, worker-held, and background-teardown
/// [`ProcessVm`]s are dropped on exit, error, or async cancellation so `StoreData -> Arc<Os>`
/// cycles cannot leak.
pub(crate) struct OsShutdownGuard<'a> {
    os: &'a Os,
    tracker: Arc<VcpuTracker>,
}

impl<'a> OsShutdownGuard<'a> {
    #[must_use]
    pub(crate) const fn new(os: &'a Os, tracker: Arc<VcpuTracker>) -> Self {
        Self { os, tracker }
    }
}

impl Drop for OsShutdownGuard<'_> {
    fn drop(&mut self) {
        self.os.sched.shutdown_all();
        self.os.host_socket_tasks().abort_all();
        self.os.bump_epoch_for_shutdown();
        self.tracker.wait_all_exited();
    }
}

struct ExitTeardownGuard {
    os: Arc<Os>,
    pid: i32,
    wait_status: i32,
    completed: bool,
    _task: VcpuTaskGuard,
}

impl ExitTeardownGuard {
    fn enter(os: Arc<Os>, pid: i32, wait_status: i32) -> Self {
        os.sched.inc_inflight_teardowns();
        let task = os.sched.tracker().enter();
        Self {
            os,
            pid,
            wait_status,
            completed: false,
            _task: task,
        }
    }

    fn complete(&mut self) {
        if self.completed {
            return;
        }
        self.completed = true;
        if let Ok(PostStep::ProcessExited { main_exited: true }) =
            finish_kernel_process(&self.os, self.pid, self.wait_status)
        {
            self.os.sched.shutdown();
            self.os.bump_epoch_for_shutdown();
        }
        self.os.sched.dec_inflight_teardowns();
        self.os.sched.notify_all();
    }

    fn abort(mut self) {
        if !self.completed {
            self.completed = true;
            self.os.sched.dec_inflight_teardowns();
            self.os.sched.notify_all();
        }
    }
}

impl Drop for ExitTeardownGuard {
    fn drop(&mut self) {
        self.complete();
    }
}

/// Writes the shared file mappings of an ended process back from its memory, in place. A span
/// on a page that cannot be read is skipped: the plan made its pages readable, so that only
/// happens if the host refused.
fn write_back_shared_mappings(proc_vm: &ProcessVm, plan: &BindMmapTeardownPlan) {
    match GuestView::new(&proc_vm.store, proc_vm.memory) {
        Some(view) => plan.execute_with(
            |start, end| {
                let (Ok(s), Ok(len)) = (
                    u64::try_from(start),
                    end.checked_sub(start).ok_or(()).and_then(|n| u64::try_from(n).map_err(|_| ())),
                ) else {
                    return false;
                };
                view.check_read(s, len).is_ok()
            },
            |start, dst| {
                let addr = u64::try_from(start).ok()?;
                view.read_into(addr, dst).ok()
            },
        ),
        None => plan.execute_with(|_, _| false, |_, _| None),
    }
}

/// Offloads a dying process's bind-mount `MAP_SHARED` writeback and `Store` drop onto Tokio's
/// blocking thread pool, immediately freeing the calling `vcpu_loop` to step other processes.
pub(crate) fn offload_process_exit_teardown(
    proc_vm: Box<ProcessVm>,
    plan: BindMmapTeardownPlan,
    wait_status: i32,
) -> Result<PostStep, KernelBug> {
    let pid = proc_vm.pid;
    let os = Arc::clone(proc_vm.os_arc());
    // Increment `inflight_teardowns` BEFORE `remove_running_for_teardown` drops `running_count`
    // so a sibling vCPU cannot observe `running_count == 0 && inflight_teardowns == 0` (`IdleDeadlock`).
    let guard = ExitTeardownGuard::enter(Arc::clone(&os), pid, wait_status);
    {
        let mut k = match os.lock_kernel() {
            Ok(k) => k,
            Err(bug) => {
                guard.abort();
                return Err(bug);
            }
        };
        k.proc_run_queue.retain(|&p| p != pid);
        let tids = k
            .processes
            .get(&pid)
            .map_or_else(Vec::new, |p| p.threads.clone());
        for tid in tids {
            let _ = k.mark_thread_dead(tid);
            k.sig2.forget_thread(tid);
        }
        if let Some(p) = k.processes.get_mut(&pid) {
            p.threads.clear();
            p.runnable_threads.clear();
            p.run_state = ProcRunState::Parked;
            let _ = p.latch_group_exit(wait_status);
        }
        os.sched.remove_running_for_teardown(pid);
    }

    os.host.worker_pool().spawn_blocking(move || {
        let mut guard = guard;
        write_back_shared_mappings(&proc_vm, &plan);
        drop(proc_vm);
        guard.complete();
    });
    Ok(PostStep::Detached)
}

pub(crate) struct ExecTeardownGuard {
    os: Arc<Os>,
    wq: WaitQueue,
    done: Arc<AtomicBool>,
    done_sig: OpDoneSignal,
    completed: bool,
    _task: VcpuTaskGuard,
}

impl ExecTeardownGuard {
    pub(crate) fn enter(
        os: Arc<Os>,
        wq: WaitQueue,
        done: Arc<AtomicBool>,
        done_sig: OpDoneSignal,
    ) -> Self {
        os.sched.inc_inflight_teardowns();
        let task = os.sched.tracker().enter();
        Self {
            os,
            wq,
            done,
            done_sig,
            completed: false,
            _task: task,
        }
    }

    fn complete(&mut self) {
        if self.completed {
            return;
        }
        self.completed = true;
        self.done.store(true, Ordering::Release);
        self.done_sig.signal();
        // Wake `wq` directly under `os.lock_kernel()` BEFORE decrementing `inflight_teardowns`
        // so no vCPU can observe `inflight_teardowns == 0` while `pid` is still `Blocked`.
        if let Ok(mut k) = self.os.lock_kernel() {
            let _ = k.notify_wq(&self.wq, POLLIN);
        } else {
            self.wq.notify(POLLIN);
        }
        self.os.sched.dec_inflight_teardowns();
        self.os.sched.notify_all();
    }

    pub(crate) fn abort(mut self) {
        if !self.completed {
            self.completed = true;
            self.done.store(true, Ordering::Release);
            self.done_sig.signal();
            self.os.sched.dec_inflight_teardowns();
            self.os.sched.notify_all();
        }
    }
}

impl Drop for ExecTeardownGuard {
    fn drop(&mut self) {
        self.complete();
    }
}

/// Flushes and drops an `execve`-replaced `old_proc_vm` on Tokio's blocking pool, waking `wq`
/// (`new_proc_vm`) once all prior `MAP_SHARED` writes have reached `HostFs`.
pub(crate) fn spawn_exec_old_vm_teardown(
    os: &Arc<Os>,
    old_proc_vm: Box<ProcessVm>,
    plan: BindMmapTeardownPlan,
    guard: ExecTeardownGuard,
) {
    os.host.worker_pool().spawn_blocking(move || {
        let mut guard = guard;
        write_back_shared_mappings(&old_proc_vm, &plan);
        drop(old_proc_vm);
        guard.complete();
    });
}
