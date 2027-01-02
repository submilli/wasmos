//! Where a thread continues when an exception leaves a frame (`docs/wasm-engine.md` §7.6).
//!
//! Compiled code matches an exception against the clauses of a `try_table` itself. What it
//! asks of the runtime is the way out of a function: the nearest call above that has a
//! handler. Frames of compiled code are linked by frame pointer, each with its return
//! address next to the caller's frame pointer, and the code's tables say which return
//! addresses have a handler and how large the frame is there. So the walk is a loop over
//! two words a frame, and it is safe code: the words are read through the thread's stack,
//! which checks the address.
//!
//! The walk ends at the entry trampoline the thread was last entered through. Past it is
//! the host: the exception becomes an [`Exception`] there, and what called in gets it as an
//! error. If that was a host function and it returns the error, the exception is thrown
//! again above the host function ([`ThreadState::raise`]). No frame of the host is ever
//! skipped.

use std::sync::atomic::Ordering;

use wasmos_wasm_compile::TrapCode;

use crate::error::Error;
use crate::exception::Exception;
use crate::registry;
use crate::thread_state::{Pending, ThreadState};

/// Where a thread continues with an exception: the registers the jump sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Landing {
    pub(crate) pc: usize,
    pub(crate) sp: usize,
    pub(crate) fp: usize,
    /// What the handler is given: the address of the exception, or zero in an entry
    /// trampoline, which takes nothing.
    pub(crate) payload: usize,
}

const BROKEN: Error = Error::Internal("a frame of compiled code that cannot be walked");

impl ThreadState {
    /// `throw`, up to where the exception exists (`layout::builtin::EXCEPTION_NEW`): the
    /// address of a new exception of the tag with this identity, or zero.
    pub(crate) fn exception_new(&self, tag: u64, fp: usize) -> usize {
        let made = match self.store().tag_by_identity(tag) {
            Some((_, data)) => {
                let mut exceptions = self.exceptions();
                exceptions.forget_below(fp, 0);
                exceptions.create(tag, data.ty.params().len())
            }
            None => Err(Error::Internal("an exception of a tag the store does not have")),
        };
        made.unwrap_or_else(|error| {
            self.fail(Pending::Error(error));
            0
        })
    }

    /// A clause gave the frame at `fp` a reference to the exception at `address`
    /// (`layout::builtin::EXCEPTION_HOLD`).
    pub(crate) fn exception_hold(&self, address: usize, fp: usize, roots: usize, count: i32) {
        // The roots are words of the frame, read as the frames are.
        let listed = usize::try_from(count).ok().and_then(|count| {
            let peek = |index: usize| {
                let at = roots.checked_add(index.checked_mul(8)?)?;
                self.suspender.get()?.peek(at)
            };
            (0..count).map(peek).collect::<Option<Vec<u64>>>()
        });
        self.exceptions().hold(address, fp, listed.as_deref());
    }

    /// The exception at `address` leaves the frame at `fp`
    /// (`layout::builtin::EXCEPTION_UNWIND`). Says where the thread continues, or leaves
    /// what is wrong in the thread.
    pub(crate) fn unwind(&self, address: usize, fp: usize) -> Option<Landing> {
        self.exceptions().forget_below(fp, address);
        self.way_out(address, fp).map_err(|error| self.fail(Pending::Error(error))).ok()
    }

    /// A host function returned `exception`: it is thrown above the host function's
    /// trampoline, whose frame is at `fp`.
    pub(crate) fn raise(&self, exception: &Exception, fp: usize) -> Result<Landing, Error> {
        let address = {
            let mut exceptions = self.exceptions();
            exceptions.forget_below(fp, 0);
            exceptions.throw(self.store(), exception)?
        };
        self.way_out(address, fp)
    }

    /// The entry trampoline the thread was last entered through has returned, and with it
    /// every frame of the call: the exceptions they held are freed. The entry words are
    /// still that trampoline's, which is the bound: what a frame above it holds, under a
    /// host function that called back, stays.
    pub(crate) fn returned(&self) {
        let [_, fp, _] = self.entry();
        self.exceptions().forget_below(usize::try_from(fp).unwrap_or(usize::MAX), 0);
    }

    /// The handler of the nearest call above the frame at `from` that has one, or the
    /// entry trampoline.
    fn way_out(&self, address: usize, from: usize) -> Result<Landing, Error> {
        let suspender = self.suspender.get().ok_or(BROKEN)?;
        let word = |at: usize| suspender.peek(at).and_then(|word| usize::try_from(word).ok());
        let [entry_sp, entry_fp, entry_pc] = self.entry().map(|word| usize::try_from(word).ok());
        let (Some(entry_sp), Some(entry_fp), Some(entry_pc)) = (entry_sp, entry_fp, entry_pc)
        else {
            return Err(BROKEN);
        };
        let mut fp = from;
        loop {
            let caller = word(fp).ok_or(BROKEN)?;
            let ret = word(fp.checked_add(8).ok_or(BROKEN)?).ok_or(BROKEN)?;
            // A caller is above its callee, so the walk ends.
            if caller <= fp {
                return Err(BROKEN);
            }
            if caller == entry_fp {
                return self.uncaught(address, [entry_pc, entry_sp, entry_fp]);
            }
            if let Some((pc, frame)) = registry::handler_at(ret) {
                // Every frame below the handler's is gone with what it held.
                self.exceptions().forget_below(caller, address);
                let sp = caller.checked_sub(frame).ok_or(BROKEN)?;
                return Ok(Landing { pc, sp, fp: caller, payload: address });
            }
            fp = caller;
        }
    }

    /// A host function failed with `pending`, which is not a trap: the entry trampoline the
    /// thread was entered through returns as for a trap and reports it. `None` when there
    /// is no such trampoline to continue in; nothing is recorded then.
    ///
    /// A trap is not taken this way: it is raised by a fault in the host function's
    /// trampoline, which is what gives it the registers and frames of where it happened.
    pub(crate) fn failed(&self, pending: Pending) -> Result<Landing, Pending> {
        if matches!(pending, Pending::Error(Error::Trap(_))) {
            return Err(pending);
        }
        let [sp, fp, pc] = self.entry().map(|word| usize::try_from(word).ok());
        let (Some(sp), Some(fp), Some(pc)) = (sp, fp, pc) else { return Err(pending) };
        if pc == 0 {
            return Err(pending);
        }
        self.fail(pending);
        self.trap.store(TrapCode::Host as u8, Ordering::Release);
        Ok(Landing { pc, sp, fp, payload: 0 })
    }

    /// Nothing caught the exception before the host: the entry trampoline returns as for
    /// a trap, and what it reports is the exception.
    fn uncaught(&self, address: usize, [pc, sp, fp]: [usize; 3]) -> Result<Landing, Error> {
        if pc == 0 {
            return Err(BROKEN);
        }
        let exception = {
            let mut exceptions = self.exceptions();
            let exception = exceptions.take(self.store(), address)?;
            exceptions.forget_below(fp, 0);
            exception
        };
        self.fail(Pending::Error(Error::Exception(exception)));
        self.trap.store(TrapCode::Host as u8, Ordering::Release);
        Ok(Landing { pc, sp, fp, payload: 0 })
    }
}
