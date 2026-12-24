//! The fault of an OS: the panic that ended it, caught at the boundary of the task it happened
//! in (`docs/arch.md` §3.5, §13.3; `docs/arch-plan.md` M8-03).
//!
//! A panic is a kernel bug. It must end the OS it happened in, as `Faulted`, and nothing else:
//! not the host process, and not another OS on the same Host (Invariants I1 and I2). So every
//! task that runs for an OS, the kernel's own (`net/tasks.rs`, `syscall/fs_async.rs`) and the
//! embedder's (its vCPU loops, event tasks and supervisor), runs behind a [`FaultLatch`]:
//!
//! - [`FaultLatch::poll`], [`FaultLatch::contain`] and [`FaultLatch::run`] catch a panic of the
//!   task, drop what the task held, and record the panic as the OS's fault.
//! - The first fault recorded stays. Recording it raises the alarm the embedder set
//!   ([`FaultLatch::set_alarm`]), which ends the OS.
//!
//! The kernel lock is the one lock a panic poisons for the rest of its OS, so a guard of it
//! that is dropped by a panic notes the fault at once ([`FaultLatch::note_unwinding`]): the OS
//! ends even if the panic was on a thread that is not one of its tasks, and no task has to find
//! the poison first.

#![forbid(unsafe_code)]

use std::any::Any;
use std::fmt;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::task::{Context, Poll};

/// Most of a panic's message that a fault keeps, in bytes. A message can quote what the guest
/// passed in, so it is bounded like anything else a guest can make the host hold.
pub const FAULT_MESSAGE_CAP: usize = 1024;

/// What a fault says when the panic's payload is not a string.
const NO_MESSAGE: &str = "a panic that carries no message";

/// The reason of a fault noted by [`FaultLatch::note_unwinding`] until a task boundary records
/// the panic itself.
const UNWINDING: &str = "kernel panic under the kernel lock";

/// How many payloads in a row [`FaultLatch`] drops when each one's destructor panics.
const PAYLOAD_DROPS: usize = 4;

/// A boxed future, as a task holds it: [`FaultLatch::poll`] has to be able to drop it.
pub type BoxedTask<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// The message of a panic caught by `catch_unwind` or taken from a task's join error, at most
/// [`FAULT_MESSAGE_CAP`] bytes of it.
#[must_use]
pub fn panic_message(payload: &(dyn Any + Send)) -> String {
    let message = payload
        .downcast_ref::<&'static str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or(NO_MESSAGE);
    let mut end = message.len().min(FAULT_MESSAGE_CAP);
    while !message.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    message.get(..end).unwrap_or(NO_MESSAGE).to_string()
}

/// The reason of the fault a panic in `task` is: `kernel panic in a vCPU: <message>`.
#[must_use]
pub fn panic_reason(task: &str, payload: &(dyn Any + Send)) -> String {
    format!("kernel panic in {task}: {}", panic_message(payload))
}

#[derive(Default)]
struct Recorded {
    reason: Option<String>,
    /// The reason is [`UNWINDING`]: the boundary that catches the panic replaces it.
    provisional: bool,
}

#[derive(Default)]
struct Shared {
    recorded: Mutex<Recorded>,
    alarm: OnceLock<Box<dyn Fn() + Send + Sync>>,
}

/// Where the fault of one OS is recorded, and the boundary its tasks run behind. Clones share
/// the record.
#[derive(Clone, Default)]
pub struct FaultLatch {
    shared: Arc<Shared>,
}

impl fmt::Debug for FaultLatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FaultLatch").field("reason", &self.reason()).finish()
    }
}

impl FaultLatch {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets what ends the OS when a fault is recorded. The alarm runs on the thread that
    /// records the fault, possibly while that thread unwinds and holds the kernel lock, so it
    /// must not panic, block or take the kernel lock. Only the first alarm set is kept.
    pub fn set_alarm(&self, alarm: impl Fn() + Send + Sync + 'static) {
        let _ = self.shared.alarm.set(Box::new(alarm));
    }

    /// The fault recorded, if there is one: why the OS ended as `Faulted`.
    #[must_use]
    pub fn reason(&self) -> Option<String> {
        self.lock().reason.clone()
    }

    /// Whether a fault has been recorded.
    #[must_use]
    pub fn is_faulted(&self) -> bool {
        self.lock().reason.is_some()
    }

    /// Records the panic `payload`, caught at the boundary of `task`, and raises the alarm.
    /// The first panic recorded stays the OS's fault.
    pub fn record(&self, task: &str, payload: &(dyn Any + Send)) {
        self.record_reason(panic_reason(task, payload), false);
    }

    /// Notes that a panic is unwinding through the kernel lock and raises the alarm. The task
    /// boundary that catches the panic then records its message over this note.
    pub fn note_unwinding(&self) {
        self.record_reason(UNWINDING.to_string(), true);
    }

    fn record_reason(&self, reason: String, provisional: bool) {
        {
            let mut recorded = self.lock();
            if recorded.reason.is_some() && (provisional || !recorded.provisional) {
                return;
            }
            recorded.reason = Some(reason);
            recorded.provisional = provisional;
        }
        // Outside the lock: the alarm wakes tasks, and one of them may ask for the reason.
        if let Some(alarm) = self.shared.alarm.get() {
            alarm();
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Recorded> {
        self.shared.recorded.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `work` for `task`. A panic in it is recorded and `None` returned.
    pub fn run<T>(&self, task: &str, work: impl FnOnce() -> T) -> Option<T> {
        match catch_unwind(AssertUnwindSafe(work)) {
            Ok(out) => Some(out),
            Err(payload) => {
                self.record(task, payload.as_ref());
                self.discard(task, payload);
                None
            }
        }
    }

    /// Drops `value`, which `task` held. A panic in a destructor is recorded.
    pub fn drop_for<V>(&self, task: &str, value: V) {
        if let Err(payload) = catch_unwind(AssertUnwindSafe(move || drop(value))) {
            self.record(task, payload.as_ref());
            self.discard(task, payload);
        }
    }

    /// Drops the payload of a caught panic. It is whatever `panic_any` was given, so its own
    /// destructor may panic, with a payload that may do the same: after a few of those the
    /// last one is leaked instead.
    fn discard(&self, task: &str, mut payload: Box<dyn Any + Send>) {
        for _ in 0..PAYLOAD_DROPS {
            match catch_unwind(AssertUnwindSafe(move || drop(payload))) {
                Ok(()) => return,
                Err(next) => {
                    self.record(task, next.as_ref());
                    payload = next;
                }
            }
        }
        std::mem::forget(payload);
    }

    /// Polls the future in `slot` for `task`. `Ready(Some(_))` is its output. A panic in it is
    /// recorded, the future is dropped where a panic in a destructor is recorded as well, and
    /// the result is `Ready(None)`, as it is when `slot` is already empty.
    pub fn poll<T>(
        &self,
        task: &str,
        slot: &mut Option<BoxedTask<T>>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<T>> {
        let Some(future) = slot.as_mut() else {
            return Poll::Ready(None);
        };
        match self.run(task, || future.as_mut().poll(cx)) {
            Some(Poll::Pending) => Poll::Pending,
            Some(Poll::Ready(out)) => {
                *slot = None;
                Poll::Ready(Some(out))
            }
            None => {
                self.drop_for(task, slot.take());
                Poll::Ready(None)
            }
        }
    }

    /// `future` as a task behind this latch: its output, or `None` if it panicked.
    pub fn contain<T, F>(&self, task: &'static str, future: F) -> Contained<T>
    where
        F: Future<Output = T> + Send + 'static,
    {
        Contained { latch: self.clone(), task, inner: Some(Box::pin(future)) }
    }
}

/// A future behind a [`FaultLatch`] ([`FaultLatch::contain`]).
pub struct Contained<T> {
    latch: FaultLatch,
    task: &'static str,
    inner: Option<BoxedTask<T>>,
}

impl<T> Future for Contained<T> {
    type Output = Option<T>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let me = self.as_mut().get_mut();
        me.latch.poll(me.task, &mut me.inner, cx)
    }
}

impl<T> Drop for Contained<T> {
    /// A task that is cancelled drops what it holds behind the latch too.
    fn drop(&mut self) {
        self.latch.drop_for(self.task, self.inner.take());
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn counting_latch() -> (FaultLatch, Arc<AtomicUsize>) {
        let latch = FaultLatch::new();
        let alarms = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&alarms);
        latch.set_alarm(move || {
            counted.fetch_add(1, Ordering::AcqRel);
        });
        (latch, alarms)
    }

    #[test]
    fn a_panic_is_recorded_once_with_its_task_and_message() {
        let (latch, alarms) = counting_latch();
        assert_eq!(latch.run("a test", || 7), Some(7));
        assert!(!latch.is_faulted());

        assert_eq!(latch.run("a test", || -> u8 { panic!("first {}", 1) }), None);
        assert_eq!(latch.reason().as_deref(), Some("kernel panic in a test: first 1"));
        assert_eq!(alarms.load(Ordering::Acquire), 1);

        // A later panic neither replaces the fault nor raises the alarm again.
        assert_eq!(latch.run("another", || -> u8 { panic!("second") }), None);
        assert_eq!(latch.reason().as_deref(), Some("kernel panic in a test: first 1"));
        assert_eq!(alarms.load(Ordering::Acquire), 1);
    }

    #[test]
    fn the_boundary_replaces_the_note_of_the_kernel_lock() {
        let (latch, alarms) = counting_latch();
        latch.note_unwinding();
        latch.note_unwinding();
        assert_eq!(latch.reason().as_deref(), Some(UNWINDING));
        assert_eq!(alarms.load(Ordering::Acquire), 1);

        latch.run("a vCPU", || panic!("the real one"));
        assert_eq!(latch.reason().as_deref(), Some("kernel panic in a vCPU: the real one"));
        // A note after it changes nothing.
        latch.note_unwinding();
        assert_eq!(latch.reason().as_deref(), Some("kernel panic in a vCPU: the real one"));
    }

    #[test]
    fn a_message_is_bounded_and_a_payload_without_one_is_named() {
        let long = "é".repeat(FAULT_MESSAGE_CAP);
        let message = panic_message(&long);
        assert!(message.len() <= FAULT_MESSAGE_CAP);
        assert!(long.starts_with(&message));
        assert_eq!(panic_message(&42_u32), NO_MESSAGE);
    }

    struct PanicsOnDrop;

    impl Drop for PanicsOnDrop {
        fn drop(&mut self) {
            if !std::thread::panicking() {
                panic!("in a destructor");
            }
        }
    }

    #[test]
    fn a_contained_future_ends_with_none_and_drops_what_it_held() {
        let (latch, alarms) = counting_latch();
        let held = Arc::new(());
        let moved = Arc::clone(&held);
        let task = latch.contain("a task", async move {
            let _held = moved;
            std::future::ready(()).await;
            panic!("in a future");
        });
        assert_eq!(ready_now(task), None::<()>);
        assert_eq!(latch.reason().as_deref(), Some("kernel panic in a task: in a future"));
        assert_eq!(Arc::strong_count(&held), 1);
        assert_eq!(alarms.load(Ordering::Acquire), 1);

        // One that finishes gives its output.
        assert_eq!(ready_now(FaultLatch::new().contain("a task", async { 3 })), Some(3));
    }

    #[test]
    fn a_panic_in_a_destructor_of_a_cancelled_task_is_contained() {
        let latch = FaultLatch::new();
        let task = latch.contain("a task", async {
            let _bomb = PanicsOnDrop;
            std::future::pending::<()>().await;
        });
        let mut task = Box::pin(task);
        let waker = std::task::Waker::noop();
        assert!(task.as_mut().poll(&mut Context::from_waker(waker)).is_pending());
        drop(task);
        assert_eq!(latch.reason().as_deref(), Some("kernel panic in a task: in a destructor"));
    }

    /// Drives a future that never waits on anything.
    fn ready_now<F: Future>(future: F) -> F::Output {
        let mut future = std::pin::pin!(future);
        let waker = std::task::Waker::noop();
        match future.as_mut().poll(&mut Context::from_waker(waker)) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("the future waited"),
        }
    }
}
