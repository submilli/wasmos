//! The switch of stacks on arm64 (AAPCS64, Linux and macOS).

use std::arch::naked_asm;

/// The registers a function must preserve, as `switch` stores them: `x19` to `x30` and
/// `d8` to `d15`, twenty words.
pub(super) const FRAME_WORDS: usize = 20;

/// Saves the callee-saved registers on the current stack, stores the stack pointer in
/// `*save`, continues on the stack `to` by restoring the registers saved there, and returns
/// `payload` to it.
///
/// # Safety
///
/// `save` is valid for a write, and `to` is a stack pointer this function stored earlier, or
/// a frame made by [`initial_frame`], on a stack that is mapped and that nothing else runs
/// on.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn switch(save: *mut usize, to: usize, payload: usize) -> usize {
    naked_asm!(
        "sub sp, sp, #160",
        "stp x19, x20, [sp, #0]",
        "stp x21, x22, [sp, #16]",
        "stp x23, x24, [sp, #32]",
        "stp x25, x26, [sp, #48]",
        "stp x27, x28, [sp, #64]",
        "stp x29, x30, [sp, #80]",
        "stp d8, d9, [sp, #96]",
        "stp d10, d11, [sp, #112]",
        "stp d12, d13, [sp, #128]",
        "stp d14, d15, [sp, #144]",
        "mov x9, sp",
        "str x9, [x0]",
        "mov sp, x1",
        "ldp x19, x20, [sp, #0]",
        "ldp x21, x22, [sp, #16]",
        "ldp x23, x24, [sp, #32]",
        "ldp x25, x26, [sp, #48]",
        "ldp x27, x28, [sp, #64]",
        "ldp x29, x30, [sp, #80]",
        "ldp d8, d9, [sp, #96]",
        "ldp d10, d11, [sp, #112]",
        "ldp d12, d13, [sp, #128]",
        "ldp d14, d15, [sp, #144]",
        "add sp, sp, #160",
        "mov x0, x2",
        "ret",
    )
}

/// Where the first switch to a new stack returns to: calls the function in `x19` with the
/// payload of that switch and the word in `x20`.
#[unsafe(naked)]
unsafe extern "C" fn start() -> ! {
    naked_asm!("mov x1, x20", "blr x19", "brk #1")
}

/// The frame a new stack starts with, lowest address first: `switch` loads it and returns
/// into `start`, which calls `main(payload, data)`.
pub(super) fn initial_frame(main: usize, data: usize) -> [usize; FRAME_WORDS] {
    type Start = unsafe extern "C" fn() -> !;
    let mut frame = [0; FRAME_WORDS];
    // x19, x20, then x21 to x28, then x29 and x30, then d8 to d15.
    let [x19, x20, _, _, _, _, _, _, _, _, _, x30, ..] = &mut frame;
    *x19 = main;
    *x20 = data;
    *x30 = start as Start as usize;
    frame
}
