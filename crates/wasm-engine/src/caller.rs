//! The calling thread, as a host function is given it (`docs/wasm-engine.md` §4.5).

use crate::error::Error;
use crate::func::Func;
use crate::store::Store;
use crate::thread::{self, ThreadState};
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
}
