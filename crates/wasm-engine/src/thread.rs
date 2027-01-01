//! Threads: a stack and a thread context, on which compiled code runs
//! (`docs/wasm-engine.md` §6).

use std::any::Any;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use wasmos_wasm_compile::layout::thread as ctx;
use wasmos_wasm_compile::TrapCode;

use crate::entry;
use crate::error::Error;
use crate::func::{Func, FuncData};
use crate::stack::{Coroutine, Suspender};
use crate::store::Store;
use crate::trap::Trap;
use crate::traphandler::{self, Registers};
use crate::val::{Slot, Val};

/// What a host function raised, on its way past the compiled code that called it.
pub(crate) enum Pending {
    Error(Error),
    Panic(Box<dyn Any + Send>),
}

/// The state of a thread. It starts with the thread context, so its address is what
/// compiled code is given (`layout::thread`).
#[repr(C)]
pub(crate) struct ThreadState {
    /// The thread context: the stack limit, a word for fuel, and where the innermost entry
    /// from the host continues after a trap.
    context: [AtomicU64; ctx::WORDS],
    /// The trap the fault handler recorded: a `TrapCode`, or 0.
    trap: AtomicU8,
    /// Whether that trap has a fault address, and the address.
    fault_known: AtomicBool,
    fault_address: AtomicU64,
    /// Set when the thread is being dropped.
    cancelled: AtomicBool,
    pending: Mutex<Option<Pending>>,
    /// The way off the thread's stack, known once the stack exists.
    suspender: OnceLock<Suspender>,
    store: Store,
}

impl ThreadState {
    fn word(&self, offset: i32) -> Option<&AtomicU64> {
        self.context.get(usize::try_from(offset).ok()? / 8)
    }

    fn load(&self, offset: i32) -> u64 {
        self.word(offset).map_or(0, |word| word.load(Ordering::Acquire))
    }

    fn set(&self, offset: i32, value: u64) {
        if let Some(word) = self.word(offset) {
            word.store(value, Ordering::Release);
        }
    }

    /// The address of the thread context.
    pub(crate) fn address(&self) -> usize {
        self.context.as_ptr() as usize
    }

    pub(crate) fn store(&self) -> &Store {
        &self.store
    }

    pub(crate) fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Whether the thread's stack is the one that is running.
    pub(crate) fn running(&self) -> bool {
        self.suspender.get().is_some_and(Suspender::running)
    }

    /// Where the innermost entry continues after a trap: stack pointer, frame pointer,
    /// program counter.
    pub(crate) fn entry(&self) -> [u64; 3] {
        [self.load(ctx::ENTRY_SP), self.load(ctx::ENTRY_FP), self.load(ctx::ENTRY_PC)]
    }

    pub(crate) fn set_entry(&self, [sp, fp, pc]: [u64; 3]) {
        self.set(ctx::ENTRY_SP, sp);
        self.set(ctx::ENTRY_FP, fp);
        self.set(ctx::ENTRY_PC, pc);
    }

    /// Records a trap and returns where the thread continues. Called by the fault handler,
    /// so it touches nothing but atomics.
    pub(crate) fn trapped(&self, code: TrapCode, fault_address: Option<u64>) -> Option<Registers> {
        let [sp, fp, pc] = self.entry();
        if pc == 0 {
            return None;
        }
        self.fault_address.store(fault_address.unwrap_or(0), Ordering::Release);
        self.fault_known.store(fault_address.is_some(), Ordering::Release);
        self.trap.store(code as u8, Ordering::Release);
        Some(Registers {
            pc: usize::try_from(pc).ok()?,
            sp: usize::try_from(sp).ok()?,
            fp: usize::try_from(fp).ok()?,
        })
    }

    /// Keeps what a host function raised until the entry trampoline has returned.
    pub(crate) fn fail(&self, pending: Pending) {
        *self.pending.lock().unwrap_or_else(PoisonError::into_inner) = Some(pending);
    }

    /// What ended the call an entry trampoline just reported as trapped. A panic of a host
    /// function continues from here.
    pub(crate) fn take_trap(&self) -> Error {
        let code = TrapCode::from_u8(self.trap.swap(0, Ordering::AcqRel));
        let fault = self.fault_known.swap(false, Ordering::AcqRel);
        let address = self.fault_address.load(Ordering::Acquire);
        match code {
            Some(TrapCode::Host) => {
                let pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner).take();
                match pending {
                    Some(Pending::Error(error)) => error,
                    Some(Pending::Panic(panic)) => resume_unwind(panic),
                    None => Error::Internal("a host function failed and left no error"),
                }
            }
            Some(code) => Error::Trap(Trap::at(code, fault.then_some(address))),
            None => Error::Internal("a trap the fault handler did not record"),
        }
    }

    /// See [`Caller::suspend`](crate::Caller::suspend).
    pub(crate) fn suspend(&self) -> Result<(), Error> {
        if self.cancelled() {
            return Err(Error::Cancelled);
        }
        let suspender = self.suspender.get().ok_or(Error::Internal("a thread without a stack"))?;
        suspender.suspend();
        // From here on the host thread may be another one.
        if self.cancelled() {
            return Err(Error::Cancelled);
        }
        Ok(())
    }
}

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
        let state = Arc::new(ThreadState {
            context: Default::default(),
            trap: AtomicU8::new(0),
            fault_known: AtomicBool::new(false),
            fault_address: AtomicU64::new(0),
            cancelled: AtomicBool::new(false),
            pending: Mutex::new(None),
            suspender: OnceLock::new(),
            store: store.clone(),
        });
        let jobs = Arc::new(Jobs::default());
        let body = {
            let (state, jobs) = (Arc::clone(&state), Arc::clone(&jobs));
            Box::new(move || run_jobs(&state, &jobs, config.host_stack))
        };
        let (coroutine, suspender) = Coroutine::new(config.stack_size, body)?;
        let _ = state.suspender.set(suspender);
        Ok(Self { state, coroutine, jobs, started: false })
    }

    /// The store of the thread.
    pub fn store(&self) -> &Store {
        &self.state.store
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
            return Ok(Progress::Suspended);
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

    /// Runs a job to its end, resuming at once whenever a host function suspends.
    pub(crate) fn run_job(&mut self, job: Job) -> Result<Vec<Val>, Error> {
        let mut progress = self.start_job(job)?;
        loop {
            match progress {
                Progress::Returned(values) => return Ok(values),
                Progress::Suspended => progress = self.progress()?,
            }
        }
    }

    pub(crate) fn job(&self, func: Func, args: &[Val]) -> Result<Job, Error> {
        let func = self.state.store.func(func.0)?;
        let args = args.to_vec();
        Ok(Box::new(move |thread| call(thread, &func, &args)))
    }

    /// Starts a call of `func` on the thread and runs it until it returns, traps, or a
    /// host function suspends the thread.
    pub fn start(&mut self, func: Func, args: &[Val]) -> Result<Progress, Error> {
        let job = self.job(func, args)?;
        self.start_job(job)
    }

    /// Continues a suspended call, on whichever host thread calls this.
    pub fn resume(&mut self) -> Result<Progress, Error> {
        if !self.is_suspended() {
            return Err(Error::Busy);
        }
        self.progress()
    }

    /// Calls `func` and returns its results. A host function that suspends the thread
    /// during the call is resumed at once.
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
        if !self.started {
            return;
        }
        // A suspended call is told to end: its `suspend` returns `Cancelled`, every host
        // function it calls from now on does too, and its frames unwind by returning.
        self.state.cancelled.store(true, Ordering::Release);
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
