//! Per-OS owned host socket task registry (`SocketTaskRegistry`, `SocketTaskHandle`) and
//! demand-driven readiness interest arming (`NotifierArm`) (`docs/arch-plan.md` M2-05).
//!
//! Every background Tokio task spawned for a host socket (TCP connect, TCP readiness notifier,
//! TCP listener accept loop, UDP readiness notifier) is registered in the OS's
//! [`SocketTaskRegistry`] and owned by an RAII [`SocketTaskHandle`]:
//! - Closing a socket drops its handle(s), immediately aborting the underlying Tokio task(s).
//! - Dropping [`super::NetSubsystem`] or tearing down an `Os` calls
//!   [`SocketTaskRegistry::abort_all`], stopping every remaining host socket task even if the
//!   guest never closed its descriptors.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};

use tokio::sync::Notify;
use tokio::task::AbortHandle;

use crate::fault::{Contained, FaultLatch};

/// Interest bit requesting host read/EOF readiness notification.
pub(super) const ARM_READ: u8 = 1 << 0;
/// Interest bit requesting host write readiness notification (only when send buffer was full).
pub(super) const ARM_WRITE: u8 = 1 << 1;
/// Interest bit requesting notification of an ICMP error a host datagram socket kept.
pub(super) const ARM_ERROR: u8 = 1 << 2;

/// Lock-free demand-driven interest mask shared between a host socket and its notifier task.
#[derive(Default)]
pub(super) struct NotifierArm {
    armed: AtomicU8,
    notify: Notify,
}

impl NotifierArm {
    #[must_use]
    pub(super) fn new(initial: u8) -> Self {
        Self {
            armed: AtomicU8::new(initial),
            notify: Notify::new(),
        }
    }

    /// Arms `bits` and wakes the notifier task if at least one requested bit was newly set.
    pub(super) fn arm(&self, bits: u8) {
        if bits == 0 {
            return;
        }
        let prev = self.armed.fetch_or(bits, Ordering::AcqRel);
        if (prev & bits) != bits {
            self.notify.notify_one();
        }
    }

    /// Clears `bits` once readiness for those directions has been observed and delivered.
    pub(super) fn disarm(&self, bits: u8) {
        if bits != 0 {
            self.armed.fetch_and(!bits, Ordering::AcqRel);
        }
    }

    #[must_use]
    pub(super) fn load(&self) -> u8 {
        self.armed.load(Ordering::Acquire)
    }

    pub(super) fn notify_handle(&self) -> &Notify {
        &self.notify
    }
}

struct TaskRegistryInner {
    closed: bool,
    next_id: u64,
    tasks: BTreeMap<u64, AbortHandle>,
}

struct TaskRegistryShared {
    inner: Mutex<TaskRegistryInner>,
    live: AtomicUsize,
    drained: Notify,
    /// The boundary every task runs behind: a panic in one is the OS's fault.
    fault: FaultLatch,
}

/// Per-OS owner of all active host socket Tokio tasks (`docs/arch-plan.md` M2-05).
///
/// Strictly a leaf lock: [`Self::inner`] is never held while acquiring another lock, invoking
/// `AbortHandle::abort`, or awaiting.
#[derive(Clone)]
pub struct SocketTaskRegistry {
    shared: Arc<TaskRegistryShared>,
}

impl Default for SocketTaskRegistry {
    fn default() -> Self {
        Self::new()
    }
}

struct LiveTaskGuard {
    registry: SocketTaskRegistry,
    id: u64,
}

impl Drop for LiveTaskGuard {
    fn drop(&mut self) {
        self.registry.unregister(self.id);
        let prev = self.registry.shared.live.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            self.registry.shared.drained.notify_waiters();
        }
    }
}

/// Runs a contained host socket future behind [`LiveTaskGuard`] with deterministic drop order.
///
/// An `async move { let _guard = guard; contained.await; }` block drops captured variables in
/// capture order when aborted before its first poll (`guard` before `contained`), which would
/// wake [`SocketTaskRegistry::wait_all_stopped`] while the task still holds its host socket.
struct GuardedSocketTask {
    // Field drop order is load-bearing (RFC 1857): `fut` drops first so every host socket
    // owned by the task is closed before `_guard` decrements `live` and wakes waiters.
    fut: Contained<()>,
    _guard: LiveTaskGuard,
}

impl Future for GuardedSocketTask {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        match Pin::new(&mut self.fut).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(_) => Poll::Ready(()),
        }
    }
}

impl SocketTaskRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self {
            shared: Arc::new(TaskRegistryShared {
                inner: Mutex::new(TaskRegistryInner {
                    closed: false,
                    next_id: 1,
                    tasks: BTreeMap::new(),
                }),
                live: AtomicUsize::new(0),
                drained: Notify::new(),
                fault: FaultLatch::new(),
            }),
        }
    }

    /// Spawns `fut` onto the current Tokio runtime and returns an owned [`SocketTaskHandle`].
    ///
    /// Returns `None` if this registry has already been shut down or no Tokio runtime is active.
    pub(super) fn spawn<F>(&self, fut: F) -> Option<SocketTaskHandle>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let rt = tokio::runtime::Handle::try_current().ok()?;
        let id = {
            let mut g = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if g.closed {
                return None;
            }
            let id = g.next_id;
            g.next_id = g.next_id.saturating_add(1);
            self.shared.live.fetch_add(1, Ordering::AcqRel);
            id
        };

        let guard = LiveTaskGuard {
            registry: self.clone(),
            id,
        };
        // A panic in the task would otherwise end it unseen, and leave the socket it served
        // silent for good (`docs/arch.md` §13.3).
        let contained = self.shared.fault.contain("a host socket task", fut);
        let join_handle = rt.spawn(GuardedSocketTask { fut: contained, _guard: guard });
        let abort_handle = join_handle.abort_handle();

        let abort_now = {
            let mut g = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if g.closed {
                true
            } else {
                g.tasks.insert(id, abort_handle.clone());
                false
            }
        };
        if abort_now {
            abort_handle.abort();
            return None;
        }
        Some(SocketTaskHandle {
            registry: self.clone(),
            id,
            abort_handle,
            disarmed: false,
        })
    }

    /// Where a panic in one of this OS's tasks is recorded (`docs/arch.md` §13.3). The OS has
    /// one latch, and this registry is where it is made.
    #[must_use]
    pub fn fault(&self) -> &FaultLatch {
        &self.shared.fault
    }

    pub(super) fn unregister(&self, id: u64) {
        let mut g = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        g.tasks.remove(&id);
    }

    /// Marks the registry closed and aborts every remaining host socket task immediately.
    pub fn abort_all(&self) {
        let handles: Vec<AbortHandle> = {
            let mut g = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            g.closed = true;
            std::mem::take(&mut g.tasks).into_values().collect()
        };
        for h in handles {
            h.abort();
        }
    }

    /// Returns the exact number of host socket tasks currently alive for this OS.
    #[must_use]
    pub fn active_tasks(&self) -> usize {
        self.shared.live.load(Ordering::Acquire)
    }

    /// Returns `true` after [`Self::abort_all`] has been invoked.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.shared
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .closed
    }

    /// Awaits completion (and drop) of every previously spawned host socket task.
    pub async fn wait_all_stopped(&self) {
        loop {
            let notified = self.shared.drained.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.active_tasks() == 0 {
                return;
            }
            notified.await;
        }
    }
}

/// RAII handle owning one background host socket Tokio task.
///
/// Aborts and unregisters the task on drop unless [`Self::finish_self`] was called by the task
/// itself right before returning cleanly.
pub(super) struct SocketTaskHandle {
    registry: SocketTaskRegistry,
    id: u64,
    abort_handle: AbortHandle,
    disarmed: bool,
}

impl SocketTaskHandle {
    /// Marks a self-completing task (e.g., outbound TCP connect) as finished so dropping the
    /// handle does not call `abort()` on the currently finishing task.
    pub(super) fn finish_self(mut self) {
        self.disarmed = true;
        self.registry.unregister(self.id);
    }
}

impl Drop for SocketTaskHandle {
    fn drop(&mut self) {
        if !self.disarmed {
            self.abort_handle.abort();
            self.registry.unregister(self.id);
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn socket_task_handle_aborts_on_drop_and_registry_aborts_all() {
        let reg = SocketTaskRegistry::new();
        assert_eq!(reg.active_tasks(), 0);

        let h1 = reg.spawn(std::future::pending::<()>());
        assert!(h1.is_some());
        assert_eq!(reg.active_tasks(), 1);
        drop(h1);
        reg.wait_all_stopped().await;
        assert_eq!(reg.active_tasks(), 0);

        let _h2 = reg.spawn(std::future::pending::<()>());
        let _h3 = reg.spawn(std::future::pending::<()>());
        assert_eq!(reg.active_tasks(), 2);
        reg.abort_all();
        assert!(reg.is_closed());
        reg.wait_all_stopped().await;
        assert_eq!(reg.active_tasks(), 0);
        assert!(reg.spawn(std::future::pending::<()>()).is_none());
    }

    #[tokio::test]
    async fn aborted_before_first_poll_drops_future_before_releasing_wait_all_stopped() {
        use std::sync::atomic::AtomicBool;

        struct DropOrderProbe {
            reg: SocketTaskRegistry,
            dropped_while_active: Arc<AtomicBool>,
        }

        impl Drop for DropOrderProbe {
            fn drop(&mut self) {
                if self.reg.active_tasks() > 0 {
                    self.dropped_while_active.store(true, Ordering::Release);
                }
            }
        }

        let reg = SocketTaskRegistry::new();
        let dropped_while_active = Arc::new(AtomicBool::new(false));
        let probe = DropOrderProbe {
            reg: reg.clone(),
            dropped_while_active: Arc::clone(&dropped_while_active),
        };
        // Abort immediately without yielding so the spawned task is dropped before its first poll.
        let handle = reg.spawn(async move {
            let _keep = probe;
            std::future::pending::<()>().await;
        });
        assert!(handle.is_some());
        reg.abort_all();
        reg.wait_all_stopped().await;
        assert_eq!(reg.active_tasks(), 0);
        assert!(
            dropped_while_active.load(Ordering::Acquire),
            "future resources must drop before LiveTaskGuard wakes wait_all_stopped"
        );
    }

    #[test]
    fn notifier_arm_tracks_read_and_write_independently() {
        let arm = NotifierArm::new(0);
        assert_eq!(arm.load(), 0);
        arm.arm(ARM_READ);
        assert_eq!(arm.load(), ARM_READ);
        arm.arm(ARM_WRITE);
        assert_eq!(arm.load(), ARM_READ | ARM_WRITE);
        arm.disarm(ARM_WRITE);
        assert_eq!(arm.load(), ARM_READ);
        arm.disarm(ARM_READ);
        assert_eq!(arm.load(), 0);
    }
}
