//! The fault handler on Windows: a vectored exception handler
//! (`docs/wasm-engine.md` §7.2).
//!
//! It does what `signals.rs` does on Unix: asks [`crate::traphandler`] whether the exception
//! is a trap of compiled code, and if so rewrites the context so that the thread continues
//! in the entry trampoline.

use std::io;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{
    EXCEPTION_ACCESS_VIOLATION, EXCEPTION_ILLEGAL_INSTRUCTION, EXCEPTION_INT_DIVIDE_BY_ZERO,
    EXCEPTION_INT_OVERFLOW, EXCEPTION_IN_PAGE_ERROR,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    AddVectoredExceptionHandler, CONTEXT, EXCEPTION_POINTERS,
};

use crate::traphandler::{self, Fault, Registers};

const CONTINUE_EXECUTION: i32 = -1;
const CONTINUE_SEARCH: i32 = 0;

static INSTALLED: OnceLock<bool> = OnceLock::new();

pub(crate) fn install() -> io::Result<()> {
    let installed = *INSTALLED.get_or_init(|| {
        // SAFETY: `handler` is written to run as a vectored exception handler, and stays
        // valid for the life of the process.
        let handle = unsafe { AddVectoredExceptionHandler(1, Some(handler)) };
        !handle.is_null()
    });
    if installed {
        Ok(())
    } else {
        Err(io::Error::other("the exception handler could not be added"))
    }
}

#[cfg(target_arch = "x86_64")]
fn pc(context: &CONTEXT) -> usize {
    context.Rip as usize
}

#[cfg(target_arch = "x86_64")]
fn redirect(context: &mut CONTEXT, to: Registers) {
    context.Rip = to.pc as u64;
    context.Rsp = to.sp as u64;
    context.Rbp = to.fp as u64;
}

#[cfg(target_arch = "aarch64")]
fn pc(context: &CONTEXT) -> usize {
    context.Pc as usize
}

#[cfg(target_arch = "aarch64")]
fn redirect(context: &mut CONTEXT, to: Registers) {
    context.Pc = to.pc as u64;
    context.Sp = to.sp as u64;
    // SAFETY: the register file is a union of two views of the same 31 words; writing the
    // named view's frame pointer is writing word 29.
    let named = unsafe { &mut context.Anonymous.Anonymous };
    named.Fp = to.fp as u64;
}

unsafe extern "system" fn handler(info: *mut EXCEPTION_POINTERS) -> i32 {
    // SAFETY: the system passes valid pointers to a vectored handler, for its duration.
    let pointers = unsafe { &*info };
    // SAFETY: as above; the record describes the exception being dispatched.
    let record = unsafe { &*pointers.ExceptionRecord };
    let fault = match record.ExceptionCode {
        EXCEPTION_ACCESS_VIOLATION | EXCEPTION_IN_PAGE_ERROR => {
            // The second word is the address that was accessed.
            let address = record.ExceptionInformation.get(1).copied().unwrap_or(0);
            Fault::Access { address }
        }
        EXCEPTION_ILLEGAL_INSTRUCTION => Fault::Illegal,
        EXCEPTION_INT_DIVIDE_BY_ZERO | EXCEPTION_INT_OVERFLOW => Fault::Arithmetic,
        _ => return CONTINUE_SEARCH,
    };
    // SAFETY: as above; the context is the faulting thread's, and the system resumes from
    // whatever the handler leaves in it.
    let context = unsafe { &mut *pointers.ContextRecord };
    match traphandler::on_fault(pc(context), fault) {
        Some(to) => {
            redirect(context, to);
            CONTINUE_EXECUTION
        }
        None => CONTINUE_SEARCH,
    }
}
