//! The calling thread, as a host function is given it (`docs/wasm-engine.md` §4.5).

use crate::error::Error;
use crate::func::Func;
use crate::global::Global;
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
}

impl<'a> Caller<'a> {
    pub(crate) fn new(thread: &'a ThreadState) -> Self {
        Self { thread }
    }

    /// The store of the thread.
    pub fn store(&self) -> &Store {
        self.thread.store()
    }

    /// Calls a function of the store on this thread, from inside the host function. The
    /// frames of the call are on the same stack and count against the same limit.
    pub fn call(&mut self, func: Func, args: &[Val]) -> Result<Vec<Val>, Error> {
        let func = self.thread.store().func(func.0)?;
        thread::call(self.thread, &func, args)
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
