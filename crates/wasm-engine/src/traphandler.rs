//! Deciding whether a fault of the host is a trap of compiled code, and where the thread
//! continues if it is (`docs/wasm-engine.md` §7.2).
//!
//! This is the part of the fault handler that is the same on every host, and it is safe
//! code: it reads two tables and the state of the thread that is running. What reads the
//! fault out of a signal or an exception, and writes the registers back, is in `sys/`.

use std::cell::RefCell;
use std::sync::Arc;

use wasmos_wasm_compile::TrapCode;

use crate::capture::Machine;
use crate::registry::{self, Site};
use crate::thread_state::ThreadState;

/// The registers that are set for a thread to continue after a trap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Registers {
    pub(crate) pc: usize,
    pub(crate) sp: usize,
    pub(crate) fp: usize,
}

/// How a thread continues after a fault that was the engine's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Resume {
    /// In its entry trampoline, with that frame: a trap.
    Unwind(Registers),
    /// At another instruction of the same function, with every other register as it is: a
    /// redirection.
    Jump(usize),
}

/// A fault as a host reports it.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Fault {
    /// An access to memory that is not accessible.
    Access {
        /// The address that was accessed.
        address: usize,
    },
    /// An instruction that is not one: how compiled code traps on purpose.
    Illegal,
    /// A division the processor refused (x86-64).
    Arithmetic,
}

thread_local! {
    /// The engine thread whose compiled code this host thread is running, if any. It is
    /// set before a thread's stack is switched to and put back after, so a host thread
    /// that runs one engine thread from inside another's host function sees the inner one.
    static CURRENT: RefCell<Option<Arc<ThreadState>>> = const { RefCell::new(None) };
}

/// Puts back what [`enter`] replaced.
pub(crate) struct Entered {
    previous: Option<Arc<ThreadState>>,
}

/// Says that this host thread now runs `thread`, until the result is dropped.
pub(crate) fn enter(thread: &Arc<ThreadState>) -> Entered {
    let previous = CURRENT.with(|current| current.replace(Some(Arc::clone(thread))));
    Entered { previous }
}

impl Drop for Entered {
    fn drop(&mut self) {
        let previous = self.previous.take();
        // The thread-local is gone only while the host thread ends, when nothing runs.
        let _ = CURRENT.try_with(|current| current.replace(previous));
    }
}

/// Called by the host's fault handler with the thread a fault interrupted. If the fault is
/// the engine's, says where the thread continues: for a trap of compiled code, which is
/// recorded in the thread, in the entry trampoline it was last called through; for a
/// redirection, where the code said. Otherwise `None`, and the fault is not the engine's.
pub(crate) fn on_fault(machine: &dyn Machine, fault: Fault) -> Option<Resume> {
    let [pc, ..] = machine.position();
    // Only an instruction the compiler or the embedder listed can fault. A fault anywhere
    // else, in the host's code or in compiled code where none was expected, is a bug to be
    // seen.
    let code = match registry::site_at(pc)? {
        Site::Redirect(to) => return Some(Resume::Jump(to)),
        Site::Trap(code) => code,
    };
    let fault_address = match fault {
        Fault::Access { address } => {
            if code != TrapCode::MemoryOutOfBounds {
                return None;
            }
            Some(registry::memory_offset(address)?)
        }
        Fault::Illegal | Fault::Arithmetic => None,
    };
    CURRENT
        .try_with(|current| {
            let current = current.try_borrow().ok()?;
            current.as_ref()?.trapped(code, fault_address, machine)
        })
        .ok()
        .flatten()
        .map(Resume::Unwind)
}
