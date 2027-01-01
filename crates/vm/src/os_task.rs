//! A task of an [`crate::Os`] on the Host's worker pool: the boundary a panic in the OS stops
//! at (`docs/arch.md` §13.3; `docs/arch-plan.md` M8-03).
//!
//! The vCPU loops, the event tasks and the supervisor of an OS are each an [`OsTask`]. A panic
//! in one, in kernel code, in the VM layer, or in a host function that a guest called on a
//! fiber, unwinds to the task's `poll` and no further: the OS's [`FaultLatch`] records it,
//! which ends the OS as `Faulted`, and the task finishes like one that returned. The worker
//! thread goes on to the next task, which may be another OS's.

#![forbid(unsafe_code)]

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use tokio::task::JoinError;
use wasmos_kernel::fault::{BoxedTask, FaultLatch, panic_reason};

use crate::error::KernelBug;

thread_local! {
    static HOST_WORKER_POLL_DEPTH: AtomicUsize = const { AtomicUsize::new(0) };
}

/// RAII scope marking the current thread as actively polling an [`OsTask`] on a [`crate::Host`]
/// worker thread, so synchronous `Drop` guards never self-deadlock on the worker pool.
pub(crate) struct HostWorkerScope;

impl HostWorkerScope {
    #[must_use]
    pub(crate) fn enter() -> Self {
        HOST_WORKER_POLL_DEPTH.with(|d| {
            d.store(d.load(Ordering::Relaxed).saturating_add(1), Ordering::Relaxed);
        });
        Self
    }
}

impl Drop for HostWorkerScope {
    fn drop(&mut self) {
        HOST_WORKER_POLL_DEPTH.with(|d| {
            d.store(d.load(Ordering::Relaxed).saturating_sub(1), Ordering::Relaxed);
        });
    }
}

/// Returns `true` when called from inside an active [`OsTask`] poll on a [`crate::Host`] worker
/// thread.
#[must_use]
pub(crate) fn is_in_host_worker() -> bool {
    HOST_WORKER_POLL_DEPTH.with(|d| d.load(Ordering::Relaxed) > 0)
}

/// A future of an OS behind the OS's [`FaultLatch`]. Its output is `None` when it panicked.
pub(crate) struct OsTask<T, G> {
    // Field drop order is load-bearing (RFC 1857): `inner` drops FIRST, releasing what the
    // task held (a checked-out `ProcessVm` and its `Store`, its `Arc<Os>`), and `guards` LAST:
    // they are what the OS's teardown waits for.
    inner: Option<BoxedTask<T>>,
    fault: FaultLatch,
    name: &'static str,
    guards: Option<G>,
}

impl<T, G> OsTask<T, G> {
    /// `future` as the task `name` ("a vCPU") of the OS whose latch is `fault`. `guards` are
    /// dropped once the future is gone, however the task ends.
    pub(crate) fn new<F>(name: &'static str, fault: &FaultLatch, future: F, guards: G) -> Self
    where
        F: Future<Output = T> + Send + 'static,
    {
        Self { inner: Some(Box::pin(future)), fault: fault.clone(), name, guards: Some(guards) }
    }
}

impl<T, G: Unpin> Future for OsTask<T, G> {
    type Output = Option<T>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let _worker_scope = HostWorkerScope::enter();
        let me = self.as_mut().get_mut();
        me.fault.poll(me.name, &mut me.inner, cx)
    }
}

impl<T, G> Drop for OsTask<T, G> {
    /// A task that is cancelled drops what it holds behind the latch as well: a panic in a
    /// destructor is the OS's fault, not the worker's.
    fn drop(&mut self) {
        self.fault.drop_for(self.name, self.inner.take());
        self.fault.drop_for(self.name, self.guards.take());
    }
}

/// The bug a worker-pool task that did not finish is: the panic it ended with, or `cancelled`
/// when it was aborted. For a task whose result its caller awaits, which is its boundary.
pub(crate) fn join_bug(task: &str, cancelled: &'static str, err: JoinError) -> KernelBug {
    match err.try_into_panic() {
        Ok(payload) => KernelBug::Panic(panic_reason(task, payload.as_ref())),
        Err(_) => KernelBug::Invariant(cancelled),
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    struct SetsOnDrop(Arc<AtomicBool>);

    impl Drop for SetsOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    #[tokio::test]
    async fn a_panicking_task_ends_with_none_records_the_fault_and_drops_its_guards() {
        let fault = FaultLatch::new();
        let released = Arc::new(AtomicBool::new(false));
        let task = OsTask::new(
            "a vCPU",
            &fault,
            async {
                tokio::task::yield_now().await;
                panic!("injected");
            },
            SetsOnDrop(Arc::clone(&released)),
        );
        // On a task of its own, as the worker pool runs it: the panic does not reach the join.
        let joined: Result<Option<()>, JoinError> = tokio::spawn(task).await;
        assert!(matches!(joined, Ok(None)), "{joined:?}");
        assert_eq!(fault.reason().as_deref(), Some("kernel panic in a vCPU: injected"));
        assert!(released.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn a_task_that_returns_gives_its_output() {
        let fault = FaultLatch::new();
        assert_eq!(OsTask::new("an event task", &fault, async { 5 }, ()).await, Some(5));
        assert!(!fault.is_faulted());
    }

    #[tokio::test]
    async fn a_join_error_names_the_panic_or_the_cancellation() {
        async fn boom() {
            panic!("boom");
        }
        let panicked = tokio::spawn(boom()).await;
        let Err(err) = panicked else { panic!("the task panicked") };
        let bug = join_bug("a blocking task", "cancelled", err);
        assert_eq!(bug.to_string(), "kernel panic in a blocking task: boom");

        let pending = tokio::spawn(std::future::pending::<()>());
        pending.abort();
        let Err(err) = pending.await else { panic!("the task was aborted") };
        assert!(matches!(join_bug("a task", "cancelled", err), KernelBug::Invariant("cancelled")));
    }
}
