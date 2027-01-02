//! [`OsHandle`]: the embedder's hold on a started [`Os`], the lifecycle states, and the task
//! that supervises a run (`docs/arch.md` §12.2; `docs/arch-plan.md` M7-01).
//!
//! An OS runs on the Host's worker pool, not in the future of whoever started it: the vCPU
//! loops and the event tasks belong to one supervisor task, which tears the OS down when they
//! finish and leaves the output for [`OsHandle::wait`]. The handle is the only owner of the
//! run. Dropping it, or the future of [`OsHandle::wait`], ends the OS and returns only once
//! its threads have stopped and every process's `Store` and mappings are released. The kernel
//! state, and what its filesystem charges, goes with the last reference to the [`Os`].

#![forbid(unsafe_code)]

use std::fmt;
use std::ops::Deref;
use std::sync::Arc;

use tokio::task::JoinHandle;

use crate::epoch::EpochRunGuard;
use crate::error::{KernelBug, OsOutcome, RunOutput};
use crate::os::Os;
use crate::os_shutdown::until_ended;
use crate::os_task::{OsTask, join_bug};
use crate::run_queue::VcpuTracker;
use crate::scheduler::run_vcpu_loops;
use crate::session::collect_run_output;
use crate::teardown::finish_os_teardown;

/// Where an [`Os`] is in its life (`docs/arch.md` §12.2). It only moves forward.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OsState {
    /// Made by [`crate::Host::create_os`]: the namespace and the budget exist, no process does.
    Created,
    /// Started: the main process is booted and the vCPUs run.
    Running,
    /// The embedder asked for a shutdown and the grace period runs ([`Os::shutdown`]), or the
    /// run is over (the main process exited, the memory limit ended the OS, nothing can run
    /// again, or the embedder killed it or dropped the [`OsHandle`]) and what is left is being
    /// torn down.
    ShuttingDown,
    /// Every process, `Store` and task of the OS is gone.
    Ended,
}

/// A started [`Os`] (`docs/arch.md` §12.2).
///
/// It dereferences to the [`Os`], so signals, resizes and statistics go through it
/// (`handle.send_signal(SIGTERM)`); console input goes through the embedder's
/// [`crate::ConsoleWriter`]. [`Self::os`] gives other tasks their own reference.
/// [`Self::wait`] returns what the run produced.
pub struct OsHandle {
    os: Arc<Os>,
    /// The supervisor task. Its output is `None` if it panicked (`docs/arch.md` §13.3).
    run: Option<JoinHandle<Option<RunOutput>>>,
    /// Counts the supervisor task alone: the OS's own tracker is what that task waits on.
    supervisor: Arc<VcpuTracker>,
}

impl OsHandle {
    /// Takes ownership of the run of `os`. From here on, dropping the handle tears `os` down.
    pub(crate) fn new(os: Arc<Os>) -> Self {
        Self { os, run: None, supervisor: VcpuTracker::new() }
    }

    /// Starts the supervisor task on the Host's worker pool. `booted` is false when the main
    /// process could not be loaded within the memory limit: the OS then only winds down.
    pub(crate) fn supervise(&mut self, booted: bool, epoch_run: EpochRunGuard) {
        self.os.mark_started();
        // When the task ends, its future drops first (the vCPU and event tasks it owns, its
        // `Arc<Os>` and the epoch-run guard), then the guard `Drop` waits for.
        let task = OsTask::new(
            "the supervisor",
            self.os.fault(),
            supervise(Arc::clone(&self.os), booted, epoch_run),
            self.supervisor.enter(),
        );
        self.run = Some(self.os.host.worker_pool().spawn(task));
    }

    /// The OS, for a task that outlives this borrow. A reference keeps the kernel state of an
    /// ended OS in memory, and with it what the budget still charges for.
    #[must_use]
    pub const fn os(&self) -> &Arc<Os> {
        &self.os
    }

    /// Waits until the OS has ended and returns its outcome and output (`docs/arch.md` §12.3).
    ///
    /// A kernel bug, a panic or a host failure inside this OS is the outcome
    /// [`crate::OsOutcome::Faulted`] (`docs/arch.md` §13.3): it ends this OS and no other.
    /// Dropping the returned future before it is ready ends the OS, as dropping the handle does.
    pub async fn wait(mut self) -> RunOutput {
        let bug = match self.run.as_mut() {
            None => Some(KernelBug::Invariant("waited for an OS that was never started")),
            Some(run) => match run.await {
                Ok(Some(out)) => {
                    self.run = None;
                    self.os.host.keep_trampolines();
                    return out;
                }
                // The supervisor panicked: the fault is recorded, and so is what the run left.
                Ok(None) => {
                    self.run = None;
                    None
                }
                Err(e) => {
                    self.run = None;
                    Some(join_bug("the supervisor", "OS supervisor task cancelled", e))
                }
            },
        };
        collect_run_output(&self.os, bug)
    }
}

impl Os {
    /// Ends the OS now (`docs/arch.md` §12.2, §12.3): every process is killed and the run ends
    /// with [`OsOutcome::Shutdown`], unless it has already ended with another outcome.
    /// [`OsHandle::wait`] returns once the OS is torn down. Killing an OS that has not started
    /// yet makes it end as soon as it starts. The last step of [`Os::shutdown`], and what cuts
    /// its grace period short.
    pub fn kill(&self) {
        self.record_event(crate::observability::OsEventKind::ShutdownRequested { grace: None });
        self.sched.end_with(OsOutcome::Shutdown);
        self.bump_epoch_for_shutdown();
    }
}

impl fmt::Debug for Os {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Os").field("state", &self.state()).finish_non_exhaustive()
    }
}

impl fmt::Debug for OsHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OsHandle").field("state", &self.os.state()).finish_non_exhaustive()
    }
}

impl Deref for OsHandle {
    type Target = Os;

    fn deref(&self) -> &Os {
        &self.os
    }
}

impl Drop for OsHandle {
    /// Ends the OS if it still runs and waits for its tasks to let go of it, so that the
    /// `Store`s, mappings and budget charges are released when this returns
    /// (`docs/arch.md` §12.2). After [`OsHandle::wait`] there is nothing left to do.
    fn drop(&mut self) {
        // Keep the Host's epoch ticker alive until every vCPU exits: aborting the supervisor
        // drops its `EpochRunGuard`, and a vCPU that armed a slice concurrently with shutdown
        // still needs epochs to advance so it leaves guest code promptly.
        let _epoch_run = self.run.is_some().then(|| self.os.host.enter_epoch_run());
        self.os.sched.shutdown_all();
        self.os.host_socket_tasks().abort_all();
        self.os.bump_epoch_for_shutdown();
        if let Some(run) = self.run.take() {
            run.abort();
        }
        // Wait for the supervisor first so its `JoinSet` has dropped (aborting child tasks and
        // ensuring no new tasks can enter `tracker`) before draining `tracker`.
        self.supervisor.wait_all_exited();
        if _epoch_run.is_some() {
            self.os.bump_epoch_for_shutdown();
        }
        self.os.sched.tracker().wait_all_exited_with(|| {
            self.os.bump_epoch_for_shutdown();
        });
        self.os.mark_ended();
    }
}

/// One run of an OS: the vCPU loops and event tasks until they finish, then the teardown.
async fn supervise(os: Arc<Os>, booted: bool, epoch_run: EpochRunGuard) -> RunOutput {
    let tracker = Arc::clone(os.sched.tracker());
    let ran = if booted { until_ended(&os, run_vcpu_loops(&os, &tracker)).await } else { Ok(()) };
    finish_os_teardown(&os, &tracker).await;
    let out = collect_run_output(&os, ran.err());
    os.mark_ended();
    drop(epoch_run);
    out
}
