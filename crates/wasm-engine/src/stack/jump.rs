//! The jump to a handler: how a thread continues in a frame above the one that is running,
//! with everything between abandoned (`docs/wasm-engine.md` §7.6).
//!
//! A handler of compiled code expects the stack pointer and the frame pointer of its
//! function and one word in the register the compiler reads an exception from, and nothing
//! else: the call it is the handler of is compiled as one that loses every register.

use std::arch::naked_asm;

/// Continues at `pc` with the stack pointer `sp`, the frame pointer `fp`, and `payload`
/// where compiled code reads an exception (`rax`). The convention is the same on every
/// system, so that the instructions are.
///
/// # Safety
///
/// `pc` is a handler of code that is mapped, `sp` and `fp` are the stack and frame
/// pointers of the frame of that handler's function, which is on the stack that is
/// running and above the caller, and no frame between the caller and it holds anything
/// that has to be dropped or unlocked.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
pub(crate) unsafe extern "sysv64" fn jump(pc: usize, sp: usize, fp: usize, payload: usize) -> ! {
    naked_asm!("mov rax, rcx", "mov rsp, rsi", "mov rbp, rdx", "jmp rdi")
}

/// Continues at `pc` with the stack pointer `sp`, the frame pointer `fp`, and `payload`
/// where compiled code reads an exception (`x0`).
///
/// # Safety
///
/// `pc` is a handler of code that is mapped, `sp` and `fp` are the stack and frame
/// pointers of the frame of that handler's function, which is on the stack that is
/// running and above the caller, and no frame between the caller and it holds anything
/// that has to be dropped or unlocked.
#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn jump(pc: usize, sp: usize, fp: usize, payload: usize) -> ! {
    naked_asm!("mov x16, x0", "mov sp, x1", "mov x29, x2", "mov x0, x3", "br x16")
}
