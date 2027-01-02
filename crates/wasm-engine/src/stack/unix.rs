//! A coroutine on Linux and macOS: a mapping and a switch of registers.

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use super::{arch, Shared};
use crate::sys::{self, Mapping};

/// The pages below a stack that are never accessible. Compiled code stops at its stack
/// limit long before them; they catch a host function that runs out.
const GUARD: usize = 64 * 1024;

/// Where each side was when it switched away.
#[derive(Default)]
pub(super) struct Switch {
    /// The stack pointer of whoever resumed the coroutine.
    parent_sp: AtomicUsize,
    /// The stack pointer of the coroutine while it is not running.
    child_sp: AtomicUsize,
}

pub(super) struct Stack {
    /// Owns the memory; nothing reads it but what runs on it.
    mapping: Mapping,
}

/// The memory of a stack that nothing runs on any more, for the next one of its size. It
/// holds whatever the last coroutine left there.
pub(crate) struct Spare(Mapping);

impl Stack {
    pub(super) fn new(size: usize, shared: &Arc<Shared>, spare: Option<Spare>) -> io::Result<Self> {
        let too_large = || io::Error::new(io::ErrorKind::InvalidInput, "stack too large");
        let guard = sys::round_to_pages(GUARD).ok_or_else(too_large)?;
        let len = sys::round_to_pages(size)
            .and_then(|size| size.checked_add(guard))
            .ok_or_else(too_large)?;
        let mapping = match spare {
            // The same size has the same guard, which is the only other thing a stack's
            // mapping has.
            Some(Spare(mapping)) if mapping.len() == len => mapping,
            _ => Mapping::accessible_above(len, guard)?,
        };

        // The frame `arch::switch` pops when it first switches here: it "returns" into
        // `arch::start`, which calls `main` with the address of `shared`.
        let frame = arch::initial_frame(main as Main as usize, Arc::as_ptr(shared) as usize);
        let mut bytes = Vec::with_capacity(size_of_val(&frame));
        for word in frame {
            bytes.extend_from_slice(&word.to_ne_bytes());
        }
        // Two zero words are above the frame, so a walk of frame pointers ends there. They
        // are written, since a stack that was another coroutine's is not zero.
        let top = len.checked_sub(16).ok_or_else(too_large)?;
        let offset = top.checked_sub(bytes.len()).ok_or_else(too_large)?;
        mapping.write(top, &[0; 16]).ok_or_else(too_large)?;
        mapping.write(offset, &bytes).ok_or_else(too_large)?;
        let sp = mapping.base().checked_add(offset).ok_or_else(too_large)?;
        let low = mapping.base().checked_add(guard).ok_or_else(too_large)?;
        let high = mapping.base().checked_add(len).ok_or_else(too_large)?;
        shared.switch.child_sp.store(sp, Ordering::Release);
        shared.stack_low.store(low, Ordering::Release);
        shared.stack_high.store(high, Ordering::Release);
        Ok(Self { mapping })
    }

    /// The stack's memory, for another coroutine. The caller knows that nothing runs on it
    /// or will: its function returned, or never started.
    pub(super) fn into_spare(self) -> Option<Spare> {
        Some(Spare(self.mapping))
    }

    /// Runs the coroutine until it switches back.
    pub(super) fn switch_in(&mut self, shared: &Shared) -> io::Result<()> {
        let to = shared.switch.child_sp.load(Ordering::Acquire);
        // SAFETY: `to` is where the coroutine last switched away, or the frame `new` wrote:
        // a frame of `arch::switch`'s shape on a stack this `Stack` keeps mapped. The
        // coroutine is not running (`Coroutine::resume` takes `&mut self`), so nothing else
        // uses that frame, and `parent_sp` is a valid place for this side's stack pointer.
        unsafe { arch::switch(shared.switch.parent_sp.as_ptr(), to, 0) };
        Ok(())
    }
}

/// Switches from the coroutine back to whoever resumed it.
pub(super) fn switch_out(shared: &Shared) {
    let to = shared.switch.parent_sp.load(Ordering::Acquire);
    // SAFETY: the caller is on the coroutine's stack (`Suspender::suspend` checks that it is
    // running, and `main` runs nowhere else), so `to` is where `switch_in` saved the
    // resumer's registers, in a frame that is waiting for exactly this switch.
    unsafe { arch::switch(shared.switch.child_sp.as_ptr(), to, 0) };
}

/// The word at `address`, a multiple of 8, if it is in the stack.
pub(super) fn peek(shared: &Shared, address: usize) -> Option<u64> {
    let low = shared.stack_low.load(Ordering::Acquire);
    let high = shared.stack_high.load(Ordering::Acquire);
    if address < low || address.checked_add(8)? > high {
        return None;
    }
    // SAFETY: the word is inside the stack's mapping above its guard, all of which is
    // readable for as long as the mapping is there, and the caller is the host thread
    // that runs the coroutine (`Suspender::peek`), inside the `resume` that borrows it.
    // The address is aligned, and what is read is plain words.
    Some(unsafe { (address as *const u64).read_volatile() })
}

type Main = extern "C" fn(usize, usize) -> !;

/// The first function on a coroutine's stack.
extern "C" fn main(_payload: usize, data: usize) -> ! {
    // SAFETY: `data` is the `Arc::as_ptr` that `Stack::new` put into the first frame. The
    // `Coroutine` that owns this stack holds that `Arc`, and the stack runs only inside its
    // `resume`.
    let shared = unsafe { &*(data as *const Shared) };
    shared.run();
    switch_out(shared);
    // A finished coroutine is never resumed (`Coroutine::resume`), so nothing returns here.
    std::process::abort()
}
