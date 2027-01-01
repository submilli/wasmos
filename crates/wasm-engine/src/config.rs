//! What an engine is made with.

use wasmos_wasm_compile::layout::MemoryPlan;

/// The least a thread's stack keeps for the host: a host function, the fault handler and the
/// frames of the runtime between them.
pub const MIN_HOST_STACK: usize = 64 * 1024;

/// The configuration of an [`Engine`](crate::Engine).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// The bytes after the 4 GiB an index can name that every memory keeps inaccessible
    /// (`docs/wasm-engine.md` §3.4). With the default no access needs a comparison. With
    /// less, an access whose offset reaches past the guard is compared with the memory's
    /// length first, and a memory takes less address space.
    pub memory_guard: u64,
    /// The size of a thread's stack in bytes.
    pub stack_size: usize,
    /// How much of a thread's stack compiled code leaves free: what a host function, called
    /// at the deepest point compiled code can reach, has to run in.
    pub host_stack: usize,
    /// Compile for the least processor of the host's architecture instead of the one the
    /// engine runs on. Tests use it to reach code that only an old processor gets.
    pub baseline: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            memory_guard: MemoryPlan::FULL_GUARD,
            stack_size: 2 * 1024 * 1024,
            host_stack: 512 * 1024,
            baseline: false,
        }
    }
}
