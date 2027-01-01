//! Tracked off-vCPU task reclamation (`VcpuTracker`) and background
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
use crate::os_task::is_in_host_worker;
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

    /// Synchronous fallback used only by [`crate::OsHandle`]'s `Drop` on abnormal cancellation
    /// (normal exits await [`Self::wait_all_exited_async`] without blocking any thread).
    /// Bounded to 5 seconds so an externally stalled host writeback cannot hang `Drop` forever;
    /// any still-running background teardown task releases its `ProcessVm`/`Store` and `Arc<Os>`
    /// upon completion without leaking.
    pub(crate) fn wait_all_exited(&self) {
        self.wait_all_exited_with(|| {});
    }

    /// Like [`Self::wait_all_exited`], calling `on_tick` periodically while tasks remain active
    /// (used to bump the Host epoch for any vCPU that armed a slice concurrently with shutdown).
    pub(crate) fn wait_all_exited_with(&self, mut on_tick: impl FnMut()) {
        if is_in_host_worker() {
            return;
        }
        const STEP: Duration = Duration::from_millis(5);
        const MAX_STEPS: usize = 1_000;
        let mut g = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        let mut steps = 0;
        while *g > 0 && steps < MAX_STEPS {
            let (next, res) = self
                .cvar
                .wait_timeout(g, STEP)
                .unwrap_or_else(PoisonError::into_inner);
            g = next;
            if *g > 0 && res.timed_out() {
                steps = steps.saturating_add(1);
                drop(g);
                on_tick();
                g = self.active.lock().unwrap_or_else(PoisonError::into_inner);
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
    crate::dyncall::a64_profile::write();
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
            k.defer_thread_fd_table(pid, tid);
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

    // Nothing awaits this task, so it is a boundary of its own (`docs/arch.md` §13.3): a panic
    // in the writeback or in dropping the `Store` is the OS's fault, and the guard still
    // finishes the process as it unwinds.
    let fault = os.fault().clone();
    os.host.worker_pool().spawn_blocking(move || {
        fault.run("a process teardown", move || {
            let mut guard = guard;
            write_back_shared_mappings(&proc_vm, &plan);
            drop(proc_vm);
            crate::dyncall::a64_profile::write();
            guard.complete();
        });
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
/// (`new_proc_vm`) once all prior `MAP_SHARED` writes have reached the host's files.
pub(crate) fn spawn_exec_old_vm_teardown(
    os: &Arc<Os>,
    old_proc_vm: Box<ProcessVm>,
    plan: BindMmapTeardownPlan,
    guard: ExecTeardownGuard,
) {
    let fault = os.fault().clone();
    os.host.worker_pool().spawn_blocking(move || {
        fault.run("an exec teardown", move || {
            let mut guard = guard;
            write_back_shared_mappings(&old_proc_vm, &plan);
            drop(old_proc_vm);
            guard.complete();
        });
    });
}
