//! Safepoints: what is asked of a thread, and what it does when compiled code gets to one
//! (`docs/wasm-engine.md` §3.7).
//!
//! Compiled code compares the engine's clock with the word of its thread context that says
//! when the thread looks next. The clock advances at every tick of the epoch and at every
//! request, and the word holds the clock's next value, or zero while something is asked of
//! the thread, so that one comparison finds a tick, a request of this thread, and nothing
//! else. Compiled code may keep the word in a register: whatever it last read there, the
//! clock has passed it once there is something to find. Whoever asks sets a flag, zeroes
//! the word and advances the clock; the thread, at a safepoint, writes the word for the
//! clock it read and then takes the flags. In any order of the two a request is seen: at
//! worst a safepoint finds nothing to do, and goes on.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::Weak;

use wasmos_wasm_compile::layout::{safepoint as answer, thread as ctx};
use wasmos_wasm_compile::TrapCode;

use crate::error::Error;
use crate::sys::{self, Mapping};
use crate::thread_state::{Pending, ThreadState};
use crate::trap::Trap;

/// Run the poll action.
const POLL: u8 = 1;
/// Stop with a trap.
const TRAP: u8 = 2;
/// Yield to the embedder.
const YIELD: u8 = 4;

/// What is asked of one thread.
pub(crate) struct Safepoint {
    /// The epoch at which the thread yields, all ones for never.
    deadline: AtomicU64,
    /// What was asked from outside and not yet done.
    requests: AtomicU8,
    /// Whether the thread's last switch off its stack was a yield at a safepoint.
    yielded: AtomicBool,
    /// The page that cannot be read while something is asked, if threads have one.
    page: Option<Mapping>,
}

impl Safepoint {
    pub(crate) fn new(page: bool) -> Result<Self, Error> {
        let page = if page {
            let page = Mapping::reserve(sys::page_size())?;
            page.set_readable(true)?;
            Some(page)
        } else {
            None
        };
        Ok(Self {
            deadline: AtomicU64::new(u64::MAX),
            requests: AtomicU8::new(0),
            yielded: AtomicBool::new(false),
            page,
        })
    }

    /// The address of the page, or zero.
    pub(crate) fn page_address(&self) -> usize {
        self.page.as_ref().map_or(0, Mapping::base)
    }

    fn set_page(&self, readable: bool) {
        if let Some(page) = &self.page {
            // A page that stays as it was costs a fault that finds nothing to do, or a
            // request that waits for the comparison of the next safepoint.
            let _ = page.set_readable(readable);
        }
    }
}

impl ThreadState {
    /// Asks something of the thread, from any host thread.
    fn request(&self, what: u8) {
        self.ask(what);
        // Code that kept the word in a register compares the clock with what it kept.
        self.store().engine().advance_clock();
    }

    /// Notes what is asked, for the thread's next safepoint that reads the word: all of
    /// them once the clock advances, and until then the ones at the start of a function.
    fn ask(&self, what: u8) {
        self.safepoint.requests.fetch_or(what, Ordering::AcqRel);
        self.set(ctx::DEADLINE, 0);
        self.safepoint.set_page(false);
    }

    /// See [`Thread::yield_after`](crate::Thread::yield_after).
    pub(crate) fn yield_after(&self, ticks: Option<u64>) {
        let epoch = self.store().engine().epoch();
        let deadline = ticks.map_or(u64::MAX, |ticks| epoch.saturating_add(ticks));
        self.safepoint.deadline.store(deadline, Ordering::Release);
        // A later deadline is found when the epoch, and with it the clock, gets there.
        if deadline <= epoch {
            self.set(ctx::DEADLINE, 0);
            self.store().engine().advance_clock();
        }
    }

    /// Whether the thread's last switch off its stack was a yield at a safepoint. Asked
    /// once for each switch.
    pub(crate) fn took_yield(&self) -> bool {
        self.safepoint.yielded.swap(false, Ordering::AcqRel)
    }

    /// The slow half of a safepoint, on the thread's stack: what compiled code calls when
    /// the clock has reached the thread's word. Answers one of `layout::safepoint`.
    pub(crate) fn at_safepoint(&self, can_poll: bool) -> i32 {
        match self.look(can_poll) {
            Ok(true) => answer::POLL,
            Ok(false) => answer::CONTINUE,
            Err(error) => {
                self.fail(Pending::Error(error));
                answer::TRAP
            }
        }
    }

    /// What a thread does at a safepoint: it says that it looked, stops if that was asked,
    /// yields if a yield is due or was asked, and returns whether a poll was asked that
    /// whoever called can run (`can_poll`); one that it cannot stays asked.
    pub(crate) fn look(&self, can_poll: bool) -> Result<bool, Error> {
        // The word and the page first, so that what is asked from here on is seen at the
        // next safepoint; then what was asked before. The word is for the clock as it is
        // read here: a tick or a request after this moves the clock past it.
        self.safepoint.set_page(true);
        let engine = self.store().engine();
        self.set(ctx::DEADLINE, engine.clock().saturating_add(1));
        let requests = self.safepoint.requests.swap(0, Ordering::AcqRel);
        if self.cancelled() {
            return Err(Error::Cancelled);
        }
        if requests & TRAP != 0 {
            return Err(Error::Trap(Trap::new(TrapCode::Interrupted)));
        }
        let due = engine.epoch() >= self.safepoint.deadline.load(Ordering::Acquire);
        if due {
            // A deadline is for once: the embedder sets the next before it resumes.
            self.safepoint.deadline.store(u64::MAX, Ordering::Release);
        }
        if due || requests & YIELD != 0 {
            self.safepoint.yielded.store(true, Ordering::Release);
            self.switch_away()?;
        }
        if requests & POLL != 0 {
            if can_poll {
                return Ok(true);
            }
            // Nothing here can run it: it waits for a safepoint that can. The clock
            // stays: every other thread would look for nothing, and the code that can
            // run it reads the word, or kept one from before the poll was asked for.
            self.ask(POLL);
        }
        Ok(false)
    }
}

/// A way to ask something of a thread from another host thread, while it runs
/// (`docs/wasm-engine.md` §3.7). It keeps nothing alive: asking a thread that is gone does
/// nothing. Without [`Config::safepoints`](crate::Config::safepoints) compiled code never
/// looks, and only a body that reads the thread's safepoint page notices.
#[derive(Clone)]
pub struct ThreadHandle {
    state: Weak<ThreadState>,
}

impl ThreadHandle {
    pub(crate) fn new(state: Weak<ThreadState>) -> Self {
        Self { state }
    }

    fn request(&self, what: u8) {
        if let Some(state) = self.state.upgrade() {
            state.request(what);
        }
    }

    /// At its next safepoint that can, the thread runs the poll action of the code it is
    /// in: it calls the module's poll function, or goes to the block a body gave.
    pub fn request_poll(&self) {
        self.request(POLL);
    }

    /// At its next safepoint the thread yields: the call that runs it returns
    /// [`Progress::Yielded`](crate::Progress::Yielded), and it can be resumed.
    pub fn request_yield(&self) {
        self.request(YIELD);
    }

    /// At its next safepoint the thread stops with the trap
    /// [`TrapCode::Interrupted`](crate::TrapCode::Interrupted).
    pub fn request_trap(&self) {
        self.request(TRAP);
    }
}
