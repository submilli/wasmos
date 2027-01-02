//! What a trap keeps of the thread at its fault: the registers, and the frames of compiled
//! code with their stack (`docs/wasm-engine.md` §7.4).
//!
//! It is taken inside the fault handler, before the thread continues in its entry
//! trampoline and the frames are gone. Nothing can be allocated there, so a thread that
//! captures has the room from the start ([`Buffers`]), as words the handler stores into;
//! the trap is made from them afterwards, in ordinary code. The room is a mapping of its
//! own, which the host gives a page of when the page is first written: a thread that never
//! faults has the addresses and none of the memory.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::config::Capture;
use crate::error::Error;
use crate::registry;
use crate::sys::{self, Mapping};

/// How many general registers [`Registers`] has on this host.
#[cfg(target_arch = "aarch64")]
pub const GPRS: usize = 31;
/// How many general registers [`Registers`] has on this host.
#[cfg(target_arch = "x86_64")]
pub const GPRS: usize = 16;

/// How many vector registers [`Registers`] has on this host.
#[cfg(target_arch = "aarch64")]
pub const VECTORS: usize = 32;
/// How many vector registers [`Registers`] has on this host.
#[cfg(target_arch = "x86_64")]
pub const VECTORS: usize = 16;

/// The registers of a thread at a fault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registers {
    /// The program counter: the instruction that faulted.
    pub pc: u64,
    /// The stack pointer.
    pub sp: u64,
    /// `pstate` on arm64, `rflags` on x86-64.
    pub flags: u64,
    /// arm64: `x0` to `x30`. x86-64: `rax`, `rcx`, `rdx`, `rbx`, `rsp`, `rbp`, `rsi`,
    /// `rdi`, `r8` to `r15`, which is the order of their numbers.
    pub gprs: [u64; GPRS],
    /// arm64: `v0` to `v31`. x86-64: `xmm0` to `xmm15`.
    pub vectors: [u128; VECTORS],
}

impl Default for Registers {
    fn default() -> Self {
        Self { pc: 0, sp: 0, flags: 0, gprs: [0; GPRS], vectors: [0; VECTORS] }
    }
}

/// The thread a fault interrupted, as the host's handler has it. It answers one register
/// at a time: the handler's stack can be a few kilobytes, so nothing passes a register
/// file by value.
pub(crate) trait Machine {
    /// The program counter, the stack pointer and the frame pointer.
    fn position(&self) -> [usize; 3];
    /// `pstate` or `rflags`.
    fn flags(&self) -> u64;
    /// General register `at` of [`GPRS`].
    fn gpr(&self, at: usize) -> u64;
    /// Vector register `at` of [`VECTORS`], low half first.
    fn vector(&self, at: usize) -> [u64; 2];
}

/// One frame of compiled code that was on a thread's stack when it trapped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// Where the frame was: the faulting instruction for the innermost, the return
    /// address for every other.
    pub pc: u64,
    /// The lowest address of the frame.
    pub sp: u64,
    /// The frame pointer: the caller's is the word there, the return address the next.
    pub fp: u64,
    /// The module whose code the frame ran, by [`Module::id`](crate::Module::id). `None`
    /// for code of the engine's own, such as the trampoline of a host function.
    pub module: Option<u64>,
    /// The function, by its index in the module.
    pub func: Option<u32>,
    /// How far `pc` is into the function's code.
    pub offset: Option<u32>,
    /// The source location the body recorded for the instruction: for a Wasm body
    /// compiled with [`Config::locations`](crate::Config::locations), its offset in the
    /// binary.
    pub location: Option<u32>,
    /// The words of the frame from `sp` up, as many as the thread had room for.
    pub words: Vec<u64>,
}

/// Where an address of code is: what [`code_at`] answers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CodePlace {
    /// The module, by [`Module::id`](crate::Module::id). `None` for code of the engine's
    /// own.
    pub module: Option<u64>,
    /// The function, by its index in the module.
    pub func: Option<u32>,
    /// How far the address is into the function's code.
    pub offset: Option<u32>,
    /// The source location the body recorded for the instruction there.
    pub location: Option<u32>,
}

/// The module, function and source location of the code at `address`, or `None` if no
/// engine of the process has code there. For an address a call returns to, ask for the
/// byte before it: the call is the instruction the frame is at.
pub fn code_at(address: u64) -> Option<CodePlace> {
    let place = usize::try_from(address).ok().and_then(registry::describe)?;
    Some(CodePlace {
        module: place.module,
        func: place.func,
        offset: place.offset,
        location: place.location,
    })
}

/// The frames of compiled code above a host function whose trampoline has the frame
/// pointer `fp`, innermost first, up to the entry trampoline at `entry_fp`. Every frame is
/// where a call returns to. `peek` reads a word of the thread's stack.
pub(crate) fn callers(
    fp: usize,
    entry_fp: usize,
    peek: &dyn Fn(usize) -> Option<u64>,
    max_frames: usize,
    max_words: usize,
) -> Vec<Frame> {
    let word = |address: Option<usize>| address.and_then(peek).and_then(|word| usize::try_from(word).ok());
    let mut frames = Vec::new();
    let mut used = 0usize;
    // The trampoline's frame: the two words at its frame pointer are its caller's frame
    // pointer and where it returns to, and its caller's frame starts above them.
    let mut below = fp;
    while frames.len() < max_frames {
        let (Some(frame), Some(pc)) = (word(Some(below)), word(below.checked_add(8))) else { break };
        // A frame pointer that does not go up is no chain, and the entry trampoline's is
        // where compiled code ends.
        if frame <= below || frame >= entry_fp {
            break;
        }
        let sp = below.saturating_add(16);
        let mut words = Vec::new();
        let mut at = sp;
        while used < max_words && at.is_multiple_of(8) && frame.checked_add(16).is_some_and(|top| at < top) {
            let Some(word) = peek(at) else { break };
            words.push(word);
            used = used.saturating_add(1);
            at = at.saturating_add(8);
        }
        let place = pc.checked_sub(1).and_then(registry::describe);
        frames.push(Frame {
            pc: pc as u64,
            sp: sp as u64,
            fp: frame as u64,
            module: place.as_ref().and_then(|place| place.module),
            func: place.as_ref().and_then(|place| place.func),
            offset: place.as_ref().and_then(|place| place.offset),
            location: place.as_ref().and_then(|place| place.location),
            words,
        });
        below = frame;
    }
    frames
}

/// What a trap has beyond its code.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Details {
    pub(crate) pc: Option<u64>,
    pub(crate) registers: Option<Box<Registers>>,
    pub(crate) frames: Vec<Frame>,
    pub(crate) top: Vec<u64>,
}

/// The words of a frame record: program counter, stack pointer, frame pointer, and how
/// many words of stack were kept for it.
const FRAME: usize = 4;

/// Some words of the room: where they start, in words, and how many they are.
#[derive(Clone, Copy)]
struct Part {
    at: usize,
    len: usize,
}

/// The room a thread has for what a fault captures.
pub(crate) struct Buffers {
    what: Capture,
    /// All of it. Nothing of it is the process's memory until a fault is recorded there.
    room: Mapping,
    registers: Part,
    has_registers: AtomicBool,
    frames: Part,
    frame_count: AtomicUsize,
    words: Part,
    /// The words below the innermost frame's frame pointer, nearest first, and how many.
    top: Part,
    top_count: AtomicUsize,
}

impl Buffers {
    /// Room for what `what` asks for, or `None` if it asks for nothing.
    pub(crate) fn new(what: Capture) -> Result<Option<Self>, Error> {
        if !what.registers && what.frames == 0 {
            return Ok(None);
        }
        let too_large = || Error::Internal("more of a fault to keep than the host can address");
        let count = |words: u32| usize::try_from(words).map_err(|_| too_large());
        let registers = if what.registers { 3usize.saturating_add(GPRS).saturating_add(VECTORS.saturating_mul(2)) } else { 0 };
        let frames = count(what.frames)?.saturating_mul(FRAME);
        let top = if frames == 0 { 0 } else { count(what.top_words)? };
        let mut end = 0usize;
        let mut part = |len: usize| {
            let at = end;
            end = end.saturating_add(len);
            Part { at, len }
        };
        let (registers, frames, words, top) = (part(registers), part(frames), part(count(what.stack_words)?), part(top));
        let bytes = end.checked_mul(8).and_then(|bytes| sys::round_to_pages(bytes.max(1))).ok_or_else(too_large)?;
        Ok(Some(Self {
            what,
            room: Mapping::accessible_above(bytes, 0)?,
            registers,
            has_registers: AtomicBool::new(false),
            frames,
            frame_count: AtomicUsize::new(0),
            words,
            top,
            top_count: AtomicUsize::new(0),
        }))
    }

    fn place(part: Part, at: usize) -> Option<usize> {
        (at < part.len).then_some(())?;
        part.at.checked_add(at)?.checked_mul(8)
    }

    /// Stores word `at` of `part`. The fault handler's one way to write: a store into the
    /// room, which takes no lock and allocates nothing.
    fn put(&self, part: Part, at: usize, value: u64) {
        let _ = Self::place(part, at).and_then(|offset| self.room.store_u64(offset, value));
    }

    fn get(&self, part: Part, at: usize) -> u64 {
        Self::place(part, at).and_then(|offset| self.room.load_u64(offset)).unwrap_or(0)
    }

    /// Takes what `machine` has. Called by the fault handler: it stores into atomics and
    /// does nothing else. `entry_fp` is the frame pointer of the entry trampoline the
    /// thread will continue in, where the frames of compiled code end; `peek` reads a word
    /// of the thread's stack.
    pub(crate) fn record(
        &self,
        machine: &dyn Machine,
        entry_fp: usize,
        peek: &dyn Fn(usize) -> Option<u64>,
    ) {
        if self.what.registers {
            let [pc, sp, _] = machine.position();
            self.put(self.registers, 0, pc as u64);
            self.put(self.registers, 1, sp as u64);
            self.put(self.registers, 2, machine.flags());
            for at in 0..GPRS {
                self.put(self.registers, at.saturating_add(3), machine.gpr(at));
            }
            for at in 0..VECTORS {
                let [low, high] = machine.vector(at);
                let place = at.saturating_mul(2).saturating_add(3).saturating_add(GPRS);
                self.put(self.registers, place, low);
                self.put(self.registers, place.saturating_add(1), high);
            }
            self.has_registers.store(true, Ordering::Release);
        }
        let [mut pc, mut sp, mut fp] = machine.position();
        // The top of the innermost frame: down from its frame pointer, and not past its
        // stack pointer, below which nothing is the frame's.
        let mut top = 0usize;
        while top < self.top.len {
            let below = top.saturating_add(1).saturating_mul(8);
            let Some(word) = fp.checked_sub(below).filter(|at| *at >= sp && at % 8 == 0).and_then(peek) else { break };
            self.put(self.top, top, word);
            top = top.saturating_add(1);
        }
        self.top_count.store(top, Ordering::Release);
        let (mut count, mut used) = (0usize, 0usize);
        while count < self.frames.len / FRAME {
            // The frame's own words: from its lowest address to the two its callee's
            // prologue pushed, the caller's frame pointer and the return address.
            let mut kept = 0u64;
            let mut at = sp;
            while at % 8 == 0 && fp.checked_add(16).is_some_and(|top| at < top) {
                let Some(word) = peek(at).filter(|_| used < self.words.len) else { break };
                self.put(self.words, used, word);
                used = used.saturating_add(1);
                kept = kept.saturating_add(1);
                at = at.saturating_add(8);
            }
            let record = count.saturating_mul(FRAME);
            for (field, value) in [pc as u64, sp as u64, fp as u64, kept].into_iter().enumerate() {
                self.put(self.frames, record.saturating_add(field), value);
            }
            count = count.saturating_add(1);
            let caller = peek(fp).and_then(|fp| usize::try_from(fp).ok());
            let link = fp.checked_add(8).and_then(peek).and_then(|pc| usize::try_from(pc).ok());
            let (Some(caller), Some(link)) = (caller, link) else { break };
            // A frame pointer that does not go up is no chain, and the entry trampoline's
            // is where compiled code ends.
            if caller <= fp || caller >= entry_fp {
                break;
            }
            (pc, sp, fp) = (link, fp.saturating_add(16), caller);
        }
        self.frame_count.store(count, Ordering::Release);
    }

    /// What the last fault left, as a trap carries it. Leaves the buffers empty.
    pub(crate) fn take(&self) -> (Option<Box<Registers>>, Vec<Frame>, Vec<u64>) {
        let registers = self.has_registers.swap(false, Ordering::AcqRel).then(|| {
            let mut all = Box::new(Registers::default());
            (all.pc, all.sp, all.flags) =
                (self.get(self.registers, 0), self.get(self.registers, 1), self.get(self.registers, 2));
            for (at, gpr) in all.gprs.iter_mut().enumerate() {
                *gpr = self.get(self.registers, at.saturating_add(3));
            }
            for (at, vector) in all.vectors.iter_mut().enumerate() {
                let low = at.saturating_mul(2).saturating_add(3).saturating_add(GPRS);
                let high = self.get(self.registers, low.saturating_add(1));
                *vector = u128::from(self.get(self.registers, low)) | (u128::from(high) << 64);
            }
            all
        });
        let count = self.frame_count.swap(0, Ordering::AcqRel);
        let mut frames = Vec::with_capacity(count);
        let mut used = 0usize;
        for frame in 0..count {
            let record = frame.saturating_mul(FRAME);
            let field = |field: usize| self.get(self.frames, record.saturating_add(field));
            let kept = usize::try_from(field(3)).unwrap_or(0);
            let words = (used..used.saturating_add(kept)).map(|at| self.get(self.words, at)).collect();
            used = used.saturating_add(kept);
            // Every frame but the innermost is at the instruction after its call.
            let lookup = field(0).saturating_sub(u64::from(frame > 0));
            let place = usize::try_from(lookup).ok().and_then(registry::describe);
            frames.push(Frame {
                pc: field(0),
                sp: field(1),
                fp: field(2),
                module: place.as_ref().and_then(|place| place.module),
                func: place.as_ref().and_then(|place| place.func),
                offset: place.as_ref().and_then(|place| place.offset),
                location: place.as_ref().and_then(|place| place.location),
                words,
            });
        }
        let top = self.top_count.swap(0, Ordering::AcqRel);
        let top = (0..top).map(|at| self.get(self.top, at)).collect();
        (registers, frames, top)
    }
}
