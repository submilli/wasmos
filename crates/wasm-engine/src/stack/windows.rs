//! A coroutine on Windows: a fiber.
//!
//! Windows keeps the bounds of the running stack in the thread's block and checks them (to
//! grow a stack, to unwind, to dispatch an exception), so a stack it was not told of cannot
//! be run on. A fiber is the system's own stack switch, and it keeps that block right.

use std::ffi::c_void;
use std::io;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::Arc;

use windows_sys::Win32::System::Threading::{
    ConvertFiberToThread, ConvertThreadToFiber, CreateFiberEx, DeleteFiber,
    GetCurrentThreadStackLimits, IsThreadAFiber, SwitchToFiber,
};

use super::Shared;

/// Save and restore the floating-point state with the fiber.
const FIBER_FLAG_FLOAT_SWITCH: u32 = 1;

/// The fiber that resumed the coroutine.
#[derive(Default)]
pub(super) struct Switch {
    parent: AtomicPtr<c_void>,
}

pub(super) struct Stack {
    fiber: NonNull<c_void>,
}

// SAFETY: a fiber is not bound to the thread that made it; any thread that is itself a
// fiber can switch to it while it is not running, which `Coroutine::resume(&mut self)`
// ensures.
unsafe impl Send for Stack {}

// SAFETY: a shared reference to a `Stack` does nothing with its fiber: `switch_in` takes
// `&mut self`, and what else there is consumes the stack or drops it. So a thread of the
// engine can be shared between host threads here as it can where a stack is a mapping.
unsafe impl Sync for Stack {}

/// The fiber this thread is running, which the SDK reads from the thread's block with a
/// macro (`GetCurrentFiber`: the `FiberData` field of `NT_TIB`, at offset 0x20).
#[cfg(target_arch = "x86_64")]
fn current_fiber() -> *mut c_void {
    let fiber: *mut c_void;
    // SAFETY: reads one word of the thread's own block through `gs`; changes nothing.
    unsafe {
        std::arch::asm!(
            "mov {fiber}, gs:[0x20]",
            fiber = out(reg) fiber,
            options(nostack, readonly, preserves_flags),
        );
    }
    fiber
}

/// As above; on arm64 the thread's block is what `x18` points at.
#[cfg(target_arch = "aarch64")]
fn current_fiber() -> *mut c_void {
    let fiber: *mut c_void;
    // SAFETY: reads one word of the thread's own block through `x18`; changes nothing.
    unsafe {
        std::arch::asm!(
            "ldr {fiber}, [x18, #0x20]",
            fiber = out(reg) fiber,
            options(nostack, readonly, preserves_flags),
        );
    }
    fiber
}

/// What is kept of a stack nothing runs on any more: nothing, on this system, where a stack
/// is the fiber made for its function. There is no value of this type.
pub(crate) enum Spare {}

impl Stack {
    pub(super) fn new(size: usize, shared: &Arc<Shared>, _spare: Option<Spare>) -> io::Result<Self> {
        let data = Arc::as_ptr(shared).cast::<c_void>();
        // SAFETY: `main` is a fiber's start routine, and `data` stays valid for as long as
        // the fiber can run: the `Coroutine` that owns it holds the `Arc`.
        let fiber = unsafe { CreateFiberEx(0, size, FIBER_FLAG_FLOAT_SWITCH, Some(main), data) };
        NonNull::new(fiber).map(|fiber| Self { fiber }).ok_or_else(io::Error::last_os_error)
    }

    /// Nothing of a fiber is for another: it is deleted.
    pub(super) fn into_spare(self) -> Option<Spare> {
        None
    }

    /// Runs the coroutine until it switches back.
    pub(super) fn switch_in(&mut self, shared: &Shared) -> io::Result<()> {
        // SAFETY: asks about the calling thread; changes nothing.
        let was_fiber = unsafe { IsThreadAFiber() } != 0;
        let parent = if was_fiber {
            current_fiber()
        } else {
            // SAFETY: the thread is not a fiber, which is the one thing the call requires.
            unsafe { ConvertThreadToFiber(std::ptr::null()) }
        };
        if parent.is_null() {
            return Err(io::Error::last_os_error());
        }
        shared.switch.parent.store(parent, Ordering::Release);
        // SAFETY: the thread is a fiber now, and `self.fiber` is one that is not running:
        // it was just made, or it switched away in `switch_out`.
        unsafe { SwitchToFiber(self.fiber.as_ptr()) };
        if !was_fiber {
            // SAFETY: this thread was made a fiber above, by this function.
            let _ = unsafe { ConvertFiberToThread() };
        }
        Ok(())
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        // SAFETY: the fiber was made by `new` and is not running, since `drop` has the only
        // reference to it.
        unsafe { DeleteFiber(self.fiber.as_ptr()) };
    }
}

/// Switches from the coroutine back to whoever resumed it.
pub(super) fn switch_out(shared: &Shared) {
    let parent = shared.switch.parent.load(Ordering::Acquire);
    // SAFETY: the caller is on the coroutine's fiber (`Suspender::suspend` checks that it
    // is running, and `main` runs nowhere else), so `parent` is the fiber that `switch_in`
    // stored and that is waiting in its `SwitchToFiber`.
    unsafe { SwitchToFiber(parent) };
}

/// The word at `address`, a multiple of 8, if it is in the part of the stack that is in
/// use.
pub(super) fn peek(shared: &Shared, address: usize) -> Option<u64> {
    // An exception handler runs on the stack of the code that faulted, below it. So
    // everything from here up to the top of the stack is memory the stack has used, which
    // is committed; below here it may not be.
    let here = 0u64;
    let low = std::ptr::from_ref(&here) as usize;
    let high = shared.stack_high.load(Ordering::Acquire);
    if address < low || address.checked_add(8)? > high {
        return None;
    }
    // SAFETY: the word is in the fiber's stack between this frame and its top, which is
    // committed, and the caller is the host thread that runs the fiber
    // (`Suspender::peek`), inside the `resume` that borrows it. The address is aligned.
    Some(unsafe { (address as *const u64).read_volatile() })
}

/// The first function on a coroutine's stack.
unsafe extern "system" fn main(data: *mut c_void) {
    // SAFETY: `data` is the `Arc::as_ptr` given to `CreateFiberEx`. The `Coroutine` that
    // owns this fiber holds that `Arc`, and the fiber runs only inside its `resume`.
    let shared = unsafe { &*data.cast::<Shared>() };
    let (mut low, mut high) = (0usize, 0usize);
    // SAFETY: both are valid places for a word. On a fiber this gives the fiber's stack.
    unsafe { GetCurrentThreadStackLimits(&mut low, &mut high) };
    shared.stack_low.store(low, Ordering::Release);
    shared.stack_high.store(high, Ordering::Release);
    shared.run();
    switch_out(shared);
    // A finished coroutine is never resumed, and a fiber's routine must not return: that
    // would end the thread.
    std::process::abort()
}
