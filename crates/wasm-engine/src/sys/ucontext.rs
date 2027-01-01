//! The registers a signal handler was given, on each Unix host.
//!
//! The handler reads the program counter of the fault, and to turn a fault into a trap it
//! rewrites three registers so that the thread continues somewhere else.

use std::ffi::c_void;

use crate::traphandler::Registers;

/// The program counter the signal interrupted.
///
/// # Safety
///
/// `context` is the third argument of a handler installed with `SA_SIGINFO`.
pub(super) unsafe fn pc(context: *mut c_void) -> usize {
    // SAFETY: by this function's contract the pointer is the kernel's `ucontext_t` for this
    // signal, valid and unaliased for as long as the handler runs.
    let context = unsafe { &mut *context.cast::<libc::ucontext_t>() };
    read_pc(context)
}

/// Makes the interrupted thread continue at `to` when the handler returns.
///
/// # Safety
///
/// `context` is the third argument of a handler installed with `SA_SIGINFO`, and `to` is a
/// place at which the thread can continue with that stack and frame pointer.
pub(super) unsafe fn redirect(context: *mut c_void, to: Registers) {
    // SAFETY: as for `pc`.
    let context = unsafe { &mut *context.cast::<libc::ucontext_t>() };
    write(context, to);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn read_pc(context: &mut libc::ucontext_t) -> usize {
    let rip = usize::try_from(libc::REG_RIP).ok();
    rip.and_then(|rip| context.uc_mcontext.gregs.get(rip)).map_or(0, |rip| rip.cast_unsigned() as usize)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn write(context: &mut libc::ucontext_t, to: Registers) {
    let mut set = |register: libc::c_int, value: usize| {
        let slot = usize::try_from(register).ok().and_then(|r| context.uc_mcontext.gregs.get_mut(r));
        if let Some(slot) = slot {
            *slot = (value as u64).cast_signed();
        }
    };
    set(libc::REG_RIP, to.pc);
    set(libc::REG_RSP, to.sp);
    set(libc::REG_RBP, to.fp);
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn read_pc(context: &mut libc::ucontext_t) -> usize {
    context.uc_mcontext.pc as usize
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn write(context: &mut libc::ucontext_t, to: Registers) {
    context.uc_mcontext.pc = to.pc as u64;
    context.uc_mcontext.sp = to.sp as u64;
    if let Some(fp) = context.uc_mcontext.regs.get_mut(29) {
        *fp = to.fp as u64;
    }
}

#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
fn read_pc(context: &mut libc::ucontext_t) -> usize {
    // SAFETY: the kernel points `uc_mcontext` at the saved machine state, which lives as
    // long as the `ucontext_t` that `context` borrows.
    let machine = unsafe { &*context.uc_mcontext };
    machine.__ss.__rip as usize
}

#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
fn write(context: &mut libc::ucontext_t, to: Registers) {
    // SAFETY: as for `read_pc`; `context` is borrowed mutably, so nothing else reads it.
    let machine = unsafe { &mut *context.uc_mcontext };
    machine.__ss.__rip = to.pc as u64;
    machine.__ss.__rsp = to.sp as u64;
    machine.__ss.__rbp = to.fp as u64;
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn read_pc(context: &mut libc::ucontext_t) -> usize {
    // SAFETY: the kernel points `uc_mcontext` at the saved machine state, which lives as
    // long as the `ucontext_t` that `context` borrows.
    let machine = unsafe { &*context.uc_mcontext };
    machine.__ss.__pc as usize
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn write(context: &mut libc::ucontext_t, to: Registers) {
    // SAFETY: as for `read_pc`; `context` is borrowed mutably, so nothing else reads it.
    let machine = unsafe { &mut *context.uc_mcontext };
    machine.__ss.__pc = to.pc as u64;
    machine.__ss.__sp = to.sp as u64;
    machine.__ss.__fp = to.fp as u64;
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
compile_error!("wasmos-wasm-engine knows the signal context of Linux and macOS only");
