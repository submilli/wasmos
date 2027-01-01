//! What a trap keeps of the thread at its fault: the registers, and the frames of compiled
//! code with their stack (`docs/wasm-engine.md` §7.4).
//!
//! It is taken inside the fault handler, before the thread continues in its entry
//! trampoline and the frames are gone. Nothing can be allocated there, so a thread that
//! captures has the room from the start ([`Buffers`]), as atomics the handler stores into;
//! the trap is made from them afterwards, in ordinary code.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::config::Capture;
use crate::registry;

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

/// What a trap has beyond its code.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Details {
    pub(crate) pc: Option<u64>,
    pub(crate) registers: Option<Box<Registers>>,
    pub(crate) frames: Vec<Frame>,
}

/// The words of a frame record: program counter, stack pointer, frame pointer, and how
/// many words of stack were kept for it.
const FRAME: usize = 4;

/// The room a thread has for what a fault captures.
pub(crate) struct Buffers {
    what: Capture,
    registers: Box<[AtomicU64]>,
    has_registers: AtomicBool,
    frames: Box<[AtomicU64]>,
    frame_count: AtomicUsize,
    words: Box<[AtomicU64]>,
}

fn zeroed(len: usize) -> Box<[AtomicU64]> {
    (0..len).map(|_| AtomicU64::new(0)).collect()
}

fn put(buffer: &[AtomicU64], at: usize, value: u64) {
    if let Some(word) = buffer.get(at) {
        word.store(value, Ordering::Release);
    }
}

fn get(buffer: &[AtomicU64], at: usize) -> u64 {
    buffer.get(at).map_or(0, |word| word.load(Ordering::Acquire))
}

impl Buffers {
    /// Room for what `what` asks for, or `None` if it asks for nothing.
    pub(crate) fn new(what: Capture) -> Option<Self> {
        if !what.registers && what.frames == 0 {
            return None;
        }
        let registers = if what.registers { 3usize.saturating_add(GPRS).saturating_add(VECTORS.saturating_mul(2)) } else { 0 };
        let frames = usize::try_from(what.frames).ok()?.saturating_mul(FRAME);
        Some(Self {
            what,
            registers: zeroed(registers),
            has_registers: AtomicBool::new(false),
            frames: zeroed(frames),
            frame_count: AtomicUsize::new(0),
            words: zeroed(usize::try_from(what.stack_words).ok()?),
        })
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
            put(&self.registers, 0, pc as u64);
            put(&self.registers, 1, sp as u64);
            put(&self.registers, 2, machine.flags());
            for at in 0..GPRS {
                put(&self.registers, at.saturating_add(3), machine.gpr(at));
            }
            for at in 0..VECTORS {
                let [low, high] = machine.vector(at);
                let place = at.saturating_mul(2).saturating_add(3).saturating_add(GPRS);
                put(&self.registers, place, low);
                put(&self.registers, place.saturating_add(1), high);
            }
            self.has_registers.store(true, Ordering::Release);
        }
        let [mut pc, mut sp, mut fp] = machine.position();
        let (mut count, mut used) = (0usize, 0usize);
        while count < self.frames.len() / FRAME {
            // The frame's own words: from its lowest address to the two its callee's
            // prologue pushed, the caller's frame pointer and the return address.
            let mut kept = 0u64;
            let mut at = sp;
            while at % 8 == 0 && fp.checked_add(16).is_some_and(|top| at < top) {
                let Some(word) = peek(at).filter(|_| used < self.words.len()) else { break };
                put(&self.words, used, word);
                used = used.saturating_add(1);
                kept = kept.saturating_add(1);
                at = at.saturating_add(8);
            }
            let record = count.saturating_mul(FRAME);
            for (field, value) in [pc as u64, sp as u64, fp as u64, kept].into_iter().enumerate() {
                put(&self.frames, record.saturating_add(field), value);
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
    pub(crate) fn take(&self) -> (Option<Box<Registers>>, Vec<Frame>) {
        let registers = self.has_registers.swap(false, Ordering::AcqRel).then(|| {
            let mut all = Box::new(Registers::default());
            (all.pc, all.sp, all.flags) =
                (get(&self.registers, 0), get(&self.registers, 1), get(&self.registers, 2));
            for (at, gpr) in all.gprs.iter_mut().enumerate() {
                *gpr = get(&self.registers, at.saturating_add(3));
            }
            for (at, vector) in all.vectors.iter_mut().enumerate() {
                let low = at.saturating_mul(2).saturating_add(3).saturating_add(GPRS);
                let high = get(&self.registers, low.saturating_add(1));
                *vector = u128::from(get(&self.registers, low)) | (u128::from(high) << 64);
            }
            all
        });
        let count = self.frame_count.swap(0, Ordering::AcqRel);
        let mut frames = Vec::with_capacity(count);
        let mut used = 0usize;
        for frame in 0..count {
            let record = frame.saturating_mul(FRAME);
            let field = |field: usize| get(&self.frames, record.saturating_add(field));
            let kept = usize::try_from(field(3)).unwrap_or(0);
            let words = (used..used.saturating_add(kept)).map(|at| get(&self.words, at)).collect();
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
        (registers, frames)
    }
}
