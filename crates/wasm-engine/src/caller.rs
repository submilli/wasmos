//! The calling thread, as a host function is given it (`docs/wasm-engine.md` §4.5).

use std::any::Any;

use crate::capture::{self, Frame};
use crate::error::Error;
use crate::func::Func;
use crate::global::{Global, ThreadCell};
use crate::instance::{Extern, Instance};
use crate::instantiate;
use crate::module::Module;
use crate::safepoint::ThreadHandle;
use crate::store::Store;
use crate::thread;
use crate::thread_state::ThreadState;
use crate::val::Val;

/// The thread that called a host function.
///
/// The function runs on that thread's stack, below the compiled code that called it, and
/// has what the engine's configuration leaves it of that stack (`Config::host_stack`).
pub struct Caller<'a> {
    thread: &'a ThreadState,
    /// The frame pointer of the trampoline that called the host function.
    fp: usize,
}

impl<'a> Caller<'a> {
    pub(crate) fn new(thread: &'a ThreadState, fp: usize) -> Self {
        Self { thread, fp }
    }

    /// What the embedder gave the thread when it made it ([`Thread::with_data`](crate::Thread::with_data)).
    ///
    /// It is borrowed from the thread, not from this `Caller`, so it can be kept while the
    /// `Caller` is used for something else.
    pub fn data(&self) -> Option<&'a (dyn Any + Send + Sync)> {
        self.thread.data()
    }

    /// The frames of compiled code that are on the thread's stack above the host function,
    /// innermost first: the function that called it, that function's caller, and so on, at
    /// most `frames` of them with at most `stack_words` words of their stack between them.
    /// Each is where its call returns to. They end at the host, as the frames of a trap do
    /// ([`Trap::frames`](crate::Trap::frames)).
    pub fn frames(&self, frames: usize, stack_words: usize) -> Vec<Frame> {
        let [_, entry_fp, _] = self.thread.entry();
        let entry_fp = usize::try_from(entry_fp).unwrap_or(0);
        let peek = |address: usize| self.thread.suspender.get()?.peek(address);
        capture::callers(self.fp, entry_fp, &peek, frames, stack_words)
    }

    /// The store of the thread. Borrowed from the thread, as [`Caller::data`] is.
    pub fn store(&self) -> &'a Store {
        self.thread.store()
    }

    /// Calls a function of the store on this thread, from inside the host function. The
    /// frames of the call are on the same stack and count against the same limit.
    pub fn call(&mut self, func: Func, args: &[Val]) -> Result<Vec<Val>, Error> {
        let func = self.thread.store().func(func.0)?;
        thread::call(self.thread, &func, args)
    }

    /// [`Self::call`] with the results written to `results`, which has a place for each:
    /// for a host function that calls back so often that a list of results for each call
    /// is what the call costs.
    pub fn call_into(&mut self, func: Func, args: &[Val], results: &mut [Val]) -> Result<(), Error> {
        let func = self.thread.store().func(func.0)?;
        thread::call_into(self.thread, &func, args, results)
    }

    /// Gives the thread's host thread back to whoever resumed the thread, and returns when
    /// the thread is resumed, which can be on another host thread.
    ///
    /// The host function must hold nothing across this call that has to stay on one host
    /// thread: no lock guard of the standard library, no reference to a thread-local
    /// (`docs/wasm-engine.md` §6.4).
    ///
    /// Returns [`Error::Cancelled`] when the thread is being dropped; the host function
    /// then has to return that error, so that the stack unwinds.
    pub fn suspend(&mut self) -> Result<(), Error> {
        self.thread.suspend()
    }

    /// A safepoint of the host function's own (`docs/wasm-engine.md` §3.7): what compiled
    /// code does at one, for a host function that runs for long, or that runs code which
    /// compares the engine's clock with the thread's word and comes back when the clock
    /// has reached it. The thread has looked afterwards, so that code goes on. It yields
    /// here if a yield is due or was asked, as [`Self::suspend`] does and under the same
    /// rule for what may be alive across it, and an error is a trap that was asked for or
    /// [`Error::Cancelled`], which the host function has to return. `true` says that a
    /// poll was asked for: it is no longer asked, and what the poll function would have
    /// done is the host function's to do.
    pub fn safepoint(&mut self) -> Result<bool, Error> {
        self.thread.look(true)
    }

    /// Instantiates `module` in the thread's store, from inside the host function, and
    /// runs its start function on this thread. This is how code that was compiled while
    /// the store runs is added to it (`docs/wasm-engine.md` §5.5).
    pub fn instantiate(&mut self, module: &Module, imports: &[Extern]) -> Result<Instance, Error> {
        let (handle, start) = instantiate::instantiate(self.thread.store(), module, imports)?;
        if let Some(start) = start {
            thread::call(self.thread, &start, &[])?;
        }
        Ok(Instance(handle))
    }

    /// The calling thread's value of a thread-scoped global.
    pub fn global(&self, global: Global) -> Result<Val, Error> {
        self.thread.global(global)
    }

    /// Changes the calling thread's value of a thread-scoped global.
    pub fn set_global(&mut self, global: Global, value: Val) -> Result<(), Error> {
        self.thread.set_global(global, value)
    }

    /// As [`Thread::cell`](crate::Thread::cell), for the calling thread.
    pub fn cell(&self, cell: ThreadCell) -> Result<[u64; 2], Error> {
        self.thread.cell(cell)
    }

    /// As [`Thread::set_cell`](crate::Thread::set_cell), for the calling thread.
    pub fn set_cell(&mut self, cell: ThreadCell, value: [u64; 2]) -> Result<(), Error> {
        self.thread.set_cell(cell, value)
    }

    /// As [`Thread::yield_after`](crate::Thread::yield_after), for the calling thread.
    pub fn yield_after(&mut self, ticks: Option<u64>) {
        self.thread.yield_after(ticks);
    }

    /// As [`Thread::exceptions_kept`](crate::Thread::exceptions_kept), for the calling
    /// thread.
    pub fn exceptions_kept(&self) -> usize {
        self.thread.exceptions().len()
    }

    /// A way to ask something of the calling thread from another host thread.
    pub fn handle(&self) -> ThreadHandle {
        self.thread.handle()
    }
}
