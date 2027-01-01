//! The fault handler on Linux and macOS: signals (`docs/wasm-engine.md` §7.2).
//!
//! Compiled code traps by faulting: a `ud2` or `udf` for a trap it checks itself, an access
//! to a page that is not accessible for an access out of bounds, a division on x86-64. The
//! handler asks [`crate::traphandler`] whether the fault is such a trap. If it is, the thread
//! continues in the entry trampoline it was called from; if not, the signal goes to whoever
//! handled it before.

use std::ffi::c_void;
use std::io;
use std::sync::OnceLock;

use super::ucontext;
use crate::traphandler::{self, Fault};

/// The signals a trap can arrive as. macOS reports an access to a protected page as
/// `SIGBUS`; x86-64 reports a failed division as `SIGFPE`.
const SIGNALS: [libc::c_int; 4] = [libc::SIGSEGV, libc::SIGBUS, libc::SIGILL, libc::SIGFPE];

/// What handled each of [`SIGNALS`] before the engine did.
static PREVIOUS: OnceLock<[libc::sigaction; 4]> = OnceLock::new();

/// The result of installing, kept so that every engine reports the same failure.
static INSTALLED: OnceLock<Result<(), i32>> = OnceLock::new();

pub(crate) fn install() -> io::Result<()> {
    INSTALLED.get_or_init(install_once).map_err(io::Error::from_raw_os_error)
}

fn install_once() -> Result<(), i32> {
    // SAFETY: `sigaction` is plain data for which all-zero is a valid value.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = handler as *const () as usize;
    // `SA_NODEFER`: the handler leaves by rewriting the context, and a fault inside it
    // should be seen, not blocked. `SA_ONSTACK`: use an alternate stack where the thread
    // has one, as the handler this one may replace did.
    action.sa_flags = libc::SA_SIGINFO | libc::SA_NODEFER | libc::SA_ONSTACK;
    // SAFETY: `sa_mask` is a valid place for a signal set.
    unsafe { libc::sigemptyset(&mut action.sa_mask) };

    let mut previous = [action; 4];
    for (signal, previous) in SIGNALS.iter().zip(previous.iter_mut()) {
        // SAFETY: both pointers are to valid `sigaction`s; the handler installed is
        // `handler`, which is written to run as a signal handler.
        let result = unsafe { libc::sigaction(*signal, &action, previous) };
        if result != 0 {
            return Err(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EINVAL));
        }
    }
    // A fault between the calls above and this line finds no previous handler and ends the
    // process the default way, which is what it would have done before.
    let _ = PREVIOUS.set(previous);
    Ok(())
}

extern "C" fn handler(signal: libc::c_int, info: *mut libc::siginfo_t, context: *mut c_void) {
    let fault = match signal {
        libc::SIGSEGV | libc::SIGBUS => {
            // SAFETY: the kernel passes a valid `siginfo_t` to a handler installed with
            // `SA_SIGINFO`, for as long as the handler runs.
            let info = unsafe { &*info };
            // SAFETY: for these two signals the address is the field of the union that
            // the kernel set.
            let address = unsafe { info.si_addr() };
            Fault::Access { address: address as usize }
        }
        libc::SIGFPE => Fault::Arithmetic,
        _ => Fault::Illegal,
    };
    // SAFETY: `context` is the handler's third argument, and `machine` is dropped before
    // the handler returns.
    let mut machine = unsafe { ucontext::interrupted(context) };
    match traphandler::on_fault(&machine, fault) {
        // For a trap `to` is the entry trampoline's own record of where and with which
        // frame it continues; for a redirection an instruction its code named.
        Some(to) => machine.resume(to),
        None => forward(signal, info, context),
    }
}

/// Hands a fault that is not a trap to the handler that was installed before.
fn forward(signal: libc::c_int, info: *mut libc::siginfo_t, context: *mut c_void) {
    let previous = PREVIOUS.get().and_then(|previous| {
        SIGNALS.iter().zip(previous.iter()).find(|(s, _)| **s == signal).map(|(_, action)| *action)
    });
    let Some(previous) = previous.filter(|previous| previous.sa_sigaction != libc::SIG_DFL) else {
        // Nobody handled it before: put the default back and return. The instruction
        // faults again and the process ends as it would have without the engine.
        // SAFETY: `sigaction` is plain data for which all-zero is a valid value.
        let mut default: libc::sigaction = unsafe { std::mem::zeroed() };
        default.sa_sigaction = libc::SIG_DFL;
        // SAFETY: `default` is a valid `sigaction`; a null pointer is allowed for the old one.
        let _ = unsafe { libc::sigaction(signal, &default, std::ptr::null_mut()) };
        return;
    };
    if previous.sa_sigaction == libc::SIG_IGN {
        return;
    }
    if previous.sa_flags & libc::SA_SIGINFO != 0 {
        type Action = extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut c_void);
        // SAFETY: a handler registered with `SA_SIGINFO` has this signature, and the
        // address was read from the `sigaction` the kernel returned for it.
        let action = unsafe { std::mem::transmute::<usize, Action>(previous.sa_sigaction) };
        action(signal, info, context);
    } else {
        type Handler = extern "C" fn(libc::c_int);
        // SAFETY: a handler registered without `SA_SIGINFO` has this signature, and the
        // address was read from the `sigaction` the kernel returned for it.
        let handler = unsafe { std::mem::transmute::<usize, Handler>(previous.sa_sigaction) };
        handler(signal);
    }
}
