//! What an engine is made with.

use wasmos_wasm_compile::layout::MemoryPlan;

/// The least a thread's stack keeps for the host: a host function, the fault handler and the
/// frames of the runtime between them.
pub const MIN_HOST_STACK: usize = 64 * 1024;

/// The configuration of an [`Engine`](crate::Engine).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// The bytes after a memory's reservation that every memory keeps inaccessible
    /// (`docs/wasm-engine.md` §3.4). With the default no access to a memory indexed by
    /// `i32` needs a comparison with its length. With less, an access whose offset reaches
    /// past the guard is compared with the memory's length first, and a memory takes less
    /// address space.
    pub memory_guard: u64,
    /// The address space of every memory indexed by `i64`, before its guard: the most such
    /// a memory can grow to, whatever maximum it declares. A power of two, and at least
    /// 64 KiB. (A memory indexed by `i32` has the 4 GiB its index can name.)
    pub memory64_reservation: u64,
    /// The size of a thread's stack in bytes.
    pub stack_size: usize,
    /// How much of a thread's stack compiled code leaves free: what a host function, called
    /// at the deepest point compiled code can reach, has to run in.
    pub host_stack: usize,
    /// Compile for the least processor of the host's architecture instead of the one the
    /// engine runs on. Tests use it to reach code that only an old processor gets.
    pub baseline: bool,
    /// Compiled code checks a deadline and the embedder's requests at every function entry
    /// and loop header (`docs/wasm-engine.md` §3.7). Off, which is the default, it checks
    /// nothing: a thread runs until its function returns, and cannot be made to yield,
    /// poll or stop from outside.
    pub safepoints: bool,
    /// Every thread has a page that is made inaccessible while something is asked of the
    /// thread, so that a body given as machine code can reach a safepoint by a fault
    /// instead of a comparison (`docs/wasm-engine.md` §3.7). Its address is in the thread
    /// context.
    pub safepoint_page: bool,
    /// How many thread-scoped globals a store can have (`docs/wasm-engine.md` §3.8). Every
    /// thread reserves 16 bytes of address space for each.
    pub thread_globals: u32,
    /// How many calls from a host function back into compiled code can be inside one
    /// another on a thread (`docs/wasm-engine.md` §6.6). One more is a trap, as a stack
    /// that is exhausted is.
    pub entry_depth: u32,
    /// A Wasm body records where in the binary each instruction came from, for the frames
    /// of a trap. Costs memory for every module.
    pub locations: bool,
    /// On arm64, every call between two functions of a module goes through a veneer, as one
    /// of more than 128 MiB has to (`docs/wasm-engine.md` §5.2). Tests use it to reach that
    /// path with a small module. On x86-64 it changes nothing.
    pub force_veneers: bool,
    /// What a trap keeps of the thread at its fault (`docs/wasm-engine.md` §7.4).
    pub capture: Capture,
}

/// What a trap keeps of the thread at its fault, beyond the program counter. The room for
/// it is made with each thread, so nothing is allocated when a fault happens.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Capture {
    /// The registers at the fault.
    pub registers: bool,
    /// The most frames of compiled code a trap records, innermost first. Zero for none.
    pub frames: u32,
    /// The most words of stack a trap records, over all of its frames. Zero for none.
    pub stack_words: u32,
    /// The most words a trap records from just below the frame pointer of its innermost
    /// frame, nearest first ([`Trap::frame_top`](crate::Trap::frame_top)): where a body
    /// of machine code keeps what it has at fixed places from its frame pointer, however
    /// much it has put on the stack below them. Zero for none. Needs `frames`.
    pub top_words: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            memory_guard: MemoryPlan::FULL_GUARD,
            memory64_reservation: MemoryPlan::RESERVATION64,
            stack_size: 2 * 1024 * 1024,
            host_stack: 512 * 1024,
            baseline: false,
            safepoints: false,
            safepoint_page: false,
            thread_globals: 4096,
            entry_depth: 128,
            locations: false,
            force_veneers: false,
            capture: Capture::default(),
        }
    }
}
