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

use crate::capture::Machine;
use crate::traphandler::{self, Fault, Resume};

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

/// The thread an exception interrupted.
struct Interrupted<'a>(&'a mut CONTEXT);

impl Interrupted<'_> {
    fn resume(&mut self, to: Resume) {
        match to {
            Resume::Unwind(to) => write(self.0, to.pc, Some((to.sp, to.fp))),
            Resume::Jump(pc) => write(self.0, pc, None),
        }
    }
}

#[cfg(target_arch = "x86_64")]
impl Machine for Interrupted<'_> {
    fn position(&self) -> [usize; 3] {
        [self.0.Rip as usize, self.0.Rsp as usize, self.0.Rbp as usize]
    }

    fn flags(&self) -> u64 {
        u64::from(self.0.EFlags)
    }

    fn gpr(&self, at: usize) -> u64 {
        let c = &*self.0;
        match at {
            0 => c.Rax,
            1 => c.Rcx,
            2 => c.Rdx,
            3 => c.Rbx,
            4 => c.Rsp,
            5 => c.Rbp,
            6 => c.Rsi,
            7 => c.Rdi,
            8 => c.R8,
            9 => c.R9,
            10 => c.R10,
            11 => c.R11,
            12 => c.R12,
            13 => c.R13,
            14 => c.R14,
            15 => c.R15,
            _ => 0,
        }
    }

    fn vector(&self, at: usize) -> [u64; 2] {
        // SAFETY: the floating-point area is a union of two views of the same 512 bytes,
        // and every bit pattern is a value of the one read here.
        let saved = unsafe { &self.0.Anonymous.FltSave };
        saved.XmmRegisters.get(at).map_or([0; 2], |r| [r.Low, r.High.cast_unsigned()])
    }
}

#[cfg(target_arch = "x86_64")]
fn write(context: &mut CONTEXT, pc: usize, frame: Option<(usize, usize)>) {
    context.Rip = pc as u64;
    if let Some((sp, fp)) = frame {
        context.Rsp = sp as u64;
        context.Rbp = fp as u64;
    }
}

#[cfg(target_arch = "aarch64")]
impl Machine for Interrupted<'_> {
    fn position(&self) -> [usize; 3] {
        [self.0.Pc as usize, self.0.Sp as usize, self.gpr(29) as usize]
    }

    fn flags(&self) -> u64 {
        u64::from(self.0.Cpsr)
    }

    fn gpr(&self, at: usize) -> u64 {
        // SAFETY: the register file is a union of two views of the same 31 words, and
        // every bit pattern is a value of either.
        let x = unsafe { &self.0.Anonymous.X };
        x.get(at).copied().unwrap_or(0)
    }

    fn vector(&self, at: usize) -> [u64; 2] {
        let Some(register) = self.0.V.get(at) else { return [0; 2] };
        // SAFETY: a vector register is a union of views of the same 16 bytes, and every
        // bit pattern is a value of the one read here.
        let halves = unsafe { register.Anonymous };
        [halves.Low, halves.High.cast_unsigned()]
    }
}

#[cfg(target_arch = "aarch64")]
fn write(context: &mut CONTEXT, pc: usize, frame: Option<(usize, usize)>) {
    context.Pc = pc as u64;
    if let Some((sp, fp)) = frame {
        context.Sp = sp as u64;
        // SAFETY: the register file is a union of two views of the same 31 words; writing
        // the named view's frame pointer is writing word 29.
        let named = unsafe { &mut context.Anonymous.Anonymous };
        named.Fp = fp as u64;
    }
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
    let mut machine = Interrupted(unsafe { &mut *pointers.ContextRecord });
    match traphandler::on_fault(&machine, fault) {
        Some(to) => {
            machine.resume(to);
            CONTINUE_EXECUTION
        }
        None => CONTINUE_SEARCH,
    }
}
