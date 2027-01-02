//! The switch of stacks on x86-64 (System V).

use std::arch::naked_asm;

/// The control words of floating point, as `switch` stores them in one word (`MXCSR` in
/// its low half, the x87 control word above it); then the registers a function must
/// preserve, as it pushes them, and the address it returns to: eight words.
pub(super) const FRAME_WORDS: usize = 8;

/// The control words a stack starts with, which are the ones a host thread starts with:
/// round to nearest, every exception masked, no mode set (`MXCSR` 0x1f80, x87 0x037f). It
/// is what compiled code assumes, whatever the host thread that first runs the stack has.
const INITIAL_CONTROL: usize = 0x1f80 | (0x037f << 32);

/// Saves the callee-saved registers on the current stack, stores the stack pointer in
/// `*save`, continues on the stack `to` by restoring the registers saved there, and returns
/// `payload` to it.
///
/// The control words of floating point go with the stack, as the convention has a function
/// preserve them: each side keeps its own modes, so what the code on one stack sets neither
/// reaches the other nor is lost when the stack is resumed, on whatever host thread.
///
/// # Safety
///
/// `save` is valid for a write, and `to` is a stack pointer this function stored earlier, or
/// a frame made by [`initial_frame`], on a stack that is mapped and that nothing else runs
/// on.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn switch(save: *mut usize, to: usize, payload: usize) -> usize {
    naked_asm!(
        "push rbp",
        "push rbx",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "sub rsp, 8",
        "stmxcsr [rsp]",
        "fnstcw [rsp + 4]",
        "mov [rdi], rsp",
        "mov rsp, rsi",
        "ldmxcsr [rsp]",
        "fldcw [rsp + 4]",
        "add rsp, 8",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbx",
        "pop rbp",
        "mov rax, rdx",
        "ret",
    )
}

/// Where the first switch to a new stack returns to: calls the function in `rbx` with the
/// payload of that switch and the word in `r12`.
#[unsafe(naked)]
unsafe extern "C" fn start() -> ! {
    naked_asm!("mov rdi, rax", "mov rsi, r12", "call rbx", "ud2")
}

/// The frame a new stack starts with, lowest address first: `switch` pops it and returns
/// into `start`, which calls `main(payload, data)`. The frame ends at a multiple of 16, so
/// the stack is aligned as a call expects when `start` makes its own.
pub(super) fn initial_frame(main: usize, data: usize) -> [usize; FRAME_WORDS] {
    type Start = unsafe extern "C" fn() -> !;
    // The control words, r15, r14, r13, r12, rbx, rbp, return address.
    [INITIAL_CONTROL, 0, 0, 0, data, main, 0, start as Start as usize]
}
