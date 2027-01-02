//! A stack of the engine's own, and the switch onto it and off it
//! (`docs/wasm-engine.md` §6.2).
//!
//! A [`Coroutine`] is a stack and a function that runs on it. [`Coroutine::resume`] switches
//! to the stack and returns when the function on it calls [`Suspender::suspend`] or returns.
//! Nothing here knows what runs on the stack; `thread.rs` runs compiled code there.
//!
//! A thread also leaves frames of its stack without returning through them, when an
//! exception goes to a handler: that jump is here too (`jump.rs`).
//!
//! On Linux and macOS the stack is a mapping with a guard below it and the switch is a few
//! instructions that exchange the callee-saved registers (`unix.rs`, and one file per
//! architecture). On Windows a stack has to be known to the system, so the stack is a fiber
//! and the system switches (`windows.rs`).
//!
//! What runs on a coroutine can continue on another host thread than the one it was
//! suspended on. Rust cannot see that: a value that must stay on its host thread, or a
//! reference to a thread-local, that is alive across a `suspend` goes with the stack. What
//! the engine keeps on the stack is free of both; `docs/wasm-engine.md` §6.4 says what that
//! asks of a host function.

use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as imp;

#[cfg(all(unix, target_arch = "x86_64"))]
mod x86_64;
#[cfg(all(unix, target_arch = "x86_64"))]
use x86_64 as arch;

#[cfg(all(unix, target_arch = "aarch64"))]
mod aarch64;
#[cfg(all(unix, target_arch = "aarch64"))]
use aarch64 as arch;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as imp;

mod jump;
pub(crate) use imp::Spare;
pub(crate) use jump::jump;

thread_local! {
    /// A byte of each host thread, whose address tells the thread from every other.
    static HOST_THREAD: u8 = const { 0 };
}

/// A number no other live host thread has, or zero while the thread ends.
fn host_thread() -> usize {
    HOST_THREAD.try_with(|mark| std::ptr::from_ref(mark) as usize).unwrap_or(0)
}

/// What runs on a coroutine's stack.
pub(crate) type Body = Box<dyn FnOnce() + Send>;

/// What the two sides of a coroutine share.
struct Shared {
    /// The function, until the coroutine first runs.
    body: Mutex<Option<Body>>,
    /// Whether the coroutine's stack is the one that is running.
    running: AtomicBool,
    /// Whether the function returned.
    finished: AtomicBool,
    /// The lowest address of the stack that can be used.
    stack_low: AtomicUsize,
    /// The address one past the stack.
    stack_high: AtomicUsize,
    /// The host thread that is running the coroutine, by [`host_thread`], or zero.
    runner: AtomicUsize,
    /// What the host's way of switching keeps.
    switch: imp::Switch,
}

impl Shared {
    /// Runs the function. Called once, on the coroutine's stack, by the host's entry point.
    fn run(&self) {
        let body = self.body.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(body) = body {
            // Nothing can unwind off the base of a stack. A body that can panic catches it
            // itself and hands it over; one that got here is dropped.
            let _ = catch_unwind(AssertUnwindSafe(body));
        }
        self.finished.store(true, Ordering::Release);
    }
}

/// A stack with a function on it.
pub(crate) struct Coroutine {
    /// The stack, until it is given away ([`Coroutine::take_spare`]).
    stack: Option<imp::Stack>,
    shared: Arc<Shared>,
}

impl Coroutine {
    /// Makes a stack of `size` bytes for `body`, which starts at the first `resume`. The
    /// stack is `spare` if that is one of this size, and a new one otherwise; nothing may
    /// expect a stack to be zero.
    pub(crate) fn new(size: usize, body: Body, spare: Option<Spare>) -> io::Result<(Self, Suspender)> {
        let shared = Arc::new(Shared {
            body: Mutex::new(Some(body)),
            running: AtomicBool::new(false),
            finished: AtomicBool::new(false),
            stack_low: AtomicUsize::new(0),
            stack_high: AtomicUsize::new(0),
            runner: AtomicUsize::new(0),
            switch: imp::Switch::default(),
        });
        let stack = imp::Stack::new(size, &shared, spare)?;
        let suspender = Suspender { shared: Arc::clone(&shared) };
        Ok((Self { stack: Some(stack), shared }, suspender))
    }

    /// The stack of a coroutine that is over, for another coroutine: one whose function
    /// returned or never started, so that nothing is on the stack and nothing will run on
    /// it. `None` for one that is suspended, whose frames are there, and on a system that
    /// keeps nothing of a stack. The coroutine cannot be resumed afterwards.
    pub(crate) fn take_spare(&mut self) -> Option<Spare> {
        let never_ran = {
            let mut body = self.shared.body.lock().unwrap_or_else(PoisonError::into_inner);
            // A function that is still here has not started, and now never will.
            body.take().is_some()
        };
        if !never_ran && !self.shared.finished.load(Ordering::Acquire) {
            return None;
        }
        self.shared.finished.store(true, Ordering::Release);
        self.stack.take()?.into_spare()
    }

    /// Runs the coroutine until it suspends or its function returns. Returns whether the
    /// function has returned; after that, does nothing.
    pub(crate) fn resume(&mut self) -> io::Result<bool> {
        if self.shared.finished.load(Ordering::Acquire) {
            return Ok(true);
        }
        let Some(stack) = &mut self.stack else { return Ok(true) };
        self.shared.running.store(true, Ordering::Release);
        self.shared.runner.store(host_thread(), Ordering::Release);
        let switched = stack.switch_in(&self.shared);
        self.shared.runner.store(0, Ordering::Release);
        self.shared.running.store(false, Ordering::Release);
        switched?;
        Ok(self.shared.finished.load(Ordering::Acquire))
    }
}

impl Drop for Coroutine {
    fn drop(&mut self) {
        // A function that never started is dropped here. One that is suspended is not
        // unwound: its stack is freed as it is, so its owner ends it first (`Thread::drop`).
        let body = self.shared.body.lock().unwrap_or_else(PoisonError::into_inner).take();
        drop(body);
    }
}

/// The way out of a coroutine, for what runs on it.
#[derive(Clone)]
pub(crate) struct Suspender {
    shared: Arc<Shared>,
}

impl Suspender {
    /// Switches back to whoever resumed the coroutine, and returns when it is resumed
    /// again. Does nothing unless the coroutine is running, so a call from anywhere but its
    /// own stack cannot switch.
    #[inline(never)]
    pub(crate) fn suspend(&self) {
        if self.shared.running.load(Ordering::Acquire) {
            imp::switch_out(&self.shared);
        }
    }

    /// Whether the coroutine is the stack that is running.
    pub(crate) fn running(&self) -> bool {
        self.shared.running.load(Ordering::Acquire)
    }

    /// The word of the coroutine's stack at `address`, for the host thread that is running
    /// the coroutine: what runs on the stack, and the fault handler of what runs on it.
    /// `None` for any other caller, for an address outside the stack, and for one that is
    /// not a multiple of 8.
    ///
    /// The stack cannot go away under the read: the coroutine is inside `resume`, which
    /// borrows it, for as long as this host thread is its runner.
    pub(crate) fn peek(&self, address: usize) -> Option<u64> {
        let me = host_thread();
        if me == 0 || self.shared.runner.load(Ordering::Acquire) != me || !address.is_multiple_of(8) {
            return None;
        }
        imp::peek(&self.shared, address)
    }

    /// The lowest address of the stack that can be used. Known once the coroutine runs.
    pub(crate) fn stack_low(&self) -> usize {
        self.shared.stack_low.load(Ordering::Acquire)
    }
}
