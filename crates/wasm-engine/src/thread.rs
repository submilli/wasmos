//! Threads: a stack and a thread context, on which compiled code runs
//! (`docs/wasm-engine.md` §6).

use std::any::Any;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use wasmos_wasm_compile::layout::thread as ctx;

use crate::entry;
use crate::error::Error;
use crate::func::{Func, FuncData};
use crate::global::Global;
use crate::provider::Allocation;
use crate::safepoint::ThreadHandle;
use crate::stack::Coroutine;
use crate::store::Store;
use crate::thread_state::ThreadState;
use crate::traphandler;
use crate::val::{Slot, Val};

/// Calls a function on the thread's stack, which the caller is running on.
pub(crate) fn call(thread: &ThreadState, func: &FuncData, args: &[Val]) -> Result<Vec<Val>, Error> {
    let ty = &func.ty.ty;
    if args.len() != ty.params().len() || args.iter().zip(ty.params()).any(|(arg, ty)| arg.ty() != *ty)
    {
        return Err(Error::Arguments(format!("arguments that do not match {ty}")));
    }
    let store = thread.store();
    let mut slots =
        args.iter().map(|arg| Slot::of_in(store, arg)).collect::<Result<Vec<_>, _>>()?;
    slots.resize(ty.params().len().max(ty.results().len()).max(1), Slot::default());
    entry::invoke(thread, func, &mut slots)?;
    ty.results().iter().zip(&slots).map(|(ty, slot)| slot.get_in(store, *ty)).collect()
}

/// What a thread runs next.
type Job = Box<dyn FnOnce(&ThreadState) -> Result<Vec<Val>, Error> + Send>;

enum Outcome {
    Done(Result<Vec<Val>, Error>),
    Panicked(Box<dyn Any + Send>),
}

/// What a `Thread` and the loop on its stack pass to each other.
#[derive(Default)]
struct Jobs {
    next: Mutex<Option<Job>>,
    outcome: Mutex<Option<Outcome>>,
    /// Whether a call has started and not ended.
    busy: AtomicBool,
}

/// How far a call got.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Progress {
    /// The function returned these.
    Returned(Vec<Val>),
    /// A host function suspended the thread. [`Thread::resume`] continues it.
    Suspended,
    /// The thread yielded at a safepoint: its deadline passed, or a yield was asked of it
    /// (`docs/wasm-engine.md` §3.7). [`Thread::resume`] continues it, on any host thread.
    Yielded,
}

/// A thread of a store: a stack of its own and a thread context.
///
/// Compiled code runs only on a thread. Entering it is a switch to the thread's stack and
/// leaving it a switch back, so a thread that is suspended keeps its frames and can be
/// resumed by any host thread. Threads of one store may run at the same time on different
/// host threads; whether they do is the embedder's choice.
pub struct Thread {
    state: Arc<ThreadState>,
    coroutine: Coroutine,
    jobs: Arc<Jobs>,
    started: bool,
}

impl Thread {
    /// A thread of `store`, with a stack of the size the engine is configured with.
    pub fn new(store: &Store) -> Result<Self, Error> {
        let config = *store.engine().config();
        let stack = config.stack_size as u64;
        store.ledger().allow(Allocation::Stack, stack)?;
        let made = ThreadState::new(store).and_then(|state| {
            let state = Arc::new(state);
            state.shared();
            let jobs = Arc::new(Jobs::default());
            let body = {
                let (state, jobs) = (Arc::clone(&state), Arc::clone(&jobs));
                Box::new(move || run_jobs(&state, &jobs, config.host_stack))
            };
            let (coroutine, suspender) = Coroutine::new(config.stack_size, body)?;
            let _ = state.suspender.set(suspender);
            Ok(Self { state, coroutine, jobs, started: false })
        });
        if made.is_err() {
            store.ledger().release(Allocation::Stack, stack);
        }
        made
    }

    /// How many exceptions the thread keeps for its code: the ones a frame that is still
    /// there has caught a reference to (`docs/wasm-engine.md` §7.6). None once the call
    /// has returned.
    pub fn exceptions_kept(&self) -> usize {
        self.state.exceptions().len()
    }

    /// The store of the thread.
    pub fn store(&self) -> &Store {
        self.state.store()
    }

    /// Makes the thread yield at its first safepoint once the engine's epoch has advanced
    /// `ticks` times from now, or never for `None`. The call that is running it then
    /// returns [`Progress::Yielded`]. A deadline is for once: after a yield the thread has
    /// none until this is called again. Needs [`Config::safepoints`](crate::Config).
    pub fn yield_after(&self, ticks: Option<u64>) {
        self.state.yield_after(ticks);
    }

    /// A way to ask something of the thread from another host thread while it runs.
    pub fn handle(&self) -> ThreadHandle {
        self.state.handle()
    }

    /// This thread's value of a thread-scoped global (`docs/wasm-engine.md` §3.8).
    pub fn global(&self, global: Global) -> Result<Val, Error> {
        self.state.global(global)
    }

    /// Changes this thread's value of a thread-scoped global: what the embedder does
    /// before a new thread first runs.
    pub fn set_global(&self, global: Global, value: Val) -> Result<(), Error> {
        self.state.set_global(global, value)
    }

    /// Gives this thread the value `other` has of every thread-scoped global of their
    /// store.
    pub fn copy_globals_from(&self, other: &Thread) -> Result<(), Error> {
        self.state.copy_globals_from(&other.state)
    }

    /// Whether a call is suspended on the thread.
    pub fn is_suspended(&self) -> bool {
        self.jobs.busy.load(Ordering::Acquire)
    }

    /// Switches to the thread's stack until it switches back.
    fn step(&mut self) -> Result<(), Error> {
        self.started = true;
        let entered = traphandler::enter(&self.state);
        let resumed = self.coroutine.resume();
        drop(entered);
        resumed?;
        Ok(())
    }

    fn progress(&mut self) -> Result<Progress, Error> {
        self.step()?;
        if self.is_suspended() {
            let yielded = self.state.took_yield();
            return Ok(if yielded { Progress::Yielded } else { Progress::Suspended });
        }
        let outcome = self.jobs.outcome.lock().unwrap_or_else(PoisonError::into_inner).take();
        match outcome {
            Some(Outcome::Done(result)) => result.map(Progress::Returned),
            // A panic of a host function, carried here past the compiled code.
            Some(Outcome::Panicked(panic)) => resume_unwind(panic),
            None => Err(Error::Internal("a thread that stopped without an outcome")),
        }
    }

    pub(crate) fn start_job(&mut self, job: Job) -> Result<Progress, Error> {
        if self.is_suspended() {
            return Err(Error::Busy);
        }
        *self.jobs.next.lock().unwrap_or_else(PoisonError::into_inner) = Some(job);
        self.jobs.busy.store(true, Ordering::Release);
        self.progress()
    }

    /// Runs a job to its end, resuming at once whenever the thread suspends or yields.
    pub(crate) fn run_job(&mut self, job: Job) -> Result<Vec<Val>, Error> {
        let mut progress = self.start_job(job)?;
        loop {
            match progress {
                Progress::Returned(values) => return Ok(values),
                Progress::Suspended | Progress::Yielded => progress = self.progress()?,
            }
        }
    }

    pub(crate) fn job(&self, func: Func, args: &[Val]) -> Result<Job, Error> {
        let func = self.state.store().func(func.0)?;
        let args = args.to_vec();
        Ok(Box::new(move |thread| call(thread, &func, &args)))
    }

    /// Starts a call of `func` on the thread and runs it until it returns, traps, a host
    /// function suspends the thread, or the thread yields at a safepoint.
    pub fn start(&mut self, func: Func, args: &[Val]) -> Result<Progress, Error> {
        let job = self.job(func, args)?;
        self.start_job(job)
    }

    /// Continues a call that is suspended or has yielded, on whichever host thread calls
    /// this.
    pub fn resume(&mut self) -> Result<Progress, Error> {
        if !self.is_suspended() {
            return Err(Error::Busy);
        }
        self.progress()
    }

    /// Calls `func` and returns its results. A thread that suspends or yields during the
    /// call is resumed at once.
    pub fn call(&mut self, func: Func, args: &[Val]) -> Result<Vec<Val>, Error> {
        let job = self.job(func, args)?;
        self.run_job(job)
    }
}

/// The loop at the base of a thread's stack: runs one call after another.
fn run_jobs(state: &ThreadState, jobs: &Jobs, host_stack: usize) {
    let Some(suspender) = state.suspender.get() else { return };
    // Compiled code stops here, which leaves a host function `host_stack` bytes below.
    let limit = suspender.stack_low().saturating_add(host_stack);
    state.set(ctx::STACK_LIMIT, limit as u64);
    loop {
        let job = jobs.next.lock().unwrap_or_else(PoisonError::into_inner).take();
        // No job: the thread is being dropped.
        let Some(job) = job else { return };
        let outcome = match catch_unwind(AssertUnwindSafe(|| job(state))) {
            Ok(result) => Outcome::Done(result),
            Err(panic) => Outcome::Panicked(panic),
        };
        *jobs.outcome.lock().unwrap_or_else(PoisonError::into_inner) = Some(outcome);
        jobs.busy.store(false, Ordering::Release);
        suspender.suspend();
    }
}

impl Drop for Thread {
    fn drop(&mut self) {
        let stack = self.state.store().engine().config().stack_size as u64;
        self.state.store().ledger().release(Allocation::Stack, stack);
        if !self.started {
            return;
        }
        // A suspended call is told to end: its `suspend` returns `Cancelled`, every host
        // function it calls from now on does too, and its frames unwind by returning.
        self.state.cancel();
        while self.is_suspended() {
            if self.step().is_err() {
                return;
            }
        }
        // Whatever the call ended with, a panic included, goes nowhere.
        drop(self.jobs.outcome.lock().unwrap_or_else(PoisonError::into_inner).take());
        // The loop finds no job and returns, which leaves the stack empty.
        let _ = self.step();
    }
}
