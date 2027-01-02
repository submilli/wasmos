//! The contract between compiled code and the runtime: where things are
//! (`docs/wasm-engine.md` §3).
//!
//! Compiled code is given two pointers, an instance context and a thread context. This module
//! says what is at which offset of each. The compiler reads the offsets from here when it
//! writes a load, and the runtime reads them from here when it fills a context in, so the two
//! cannot disagree.
//!
//! Every field is 8 bytes and little-endian. A context is an array of such words.

mod memory;

pub use memory::MemoryPlan;

use crate::error::CompileError;
use crate::module::ModuleDesc;

/// The size of one word of a context, in bytes.
pub const WORD: u32 = 8;

/// Offsets into the thread context (`docs/wasm-engine.md` §3.2).
pub mod thread {
    /// The lowest address compiled code may move the stack pointer to. Every function
    /// compares against it on entry.
    pub const STACK_LIMIT: i32 = 0;
    /// A counter for fuel. Nothing reads it yet; the checks will be where the safepoints are.
    pub const FUEL: i32 = 8;
    /// The stack pointer of the innermost entry from the host into compiled code.
    pub const ENTRY_SP: i32 = 16;
    /// The frame pointer of that entry.
    pub const ENTRY_FP: i32 = 24;
    /// Where that entry continues when the code it called traps.
    pub const ENTRY_PC: i32 = 32;
    /// The address of the engine's clock of safepoints: a 64-bit counter that advances at
    /// every tick of the epoch and whenever something is asked of a thread. The same for
    /// as long as the thread lives.
    pub const EPOCH: i32 = 40;
    /// The value of that clock at which the thread leaves the fast path of a safepoint:
    /// one more than the clock was when the thread last looked, so every advance is found,
    /// or zero while something is asked of this thread. Compiled code may keep what it
    /// read here for as long as it runs without looking (`docs/wasm-engine.md` §3.7).
    pub const DEADLINE: i32 = 48;
    /// The address of the thread's cells for thread-scoped globals. The same for as long
    /// as the thread lives (`docs/wasm-engine.md` §3.8).
    pub const GLOBALS: i32 = 56;
    /// The address of the thread's safepoint page, or zero if threads have none: a page
    /// that can be read unless something is asked of the thread. A body given as machine
    /// code reads it to reach a safepoint by a fault (`docs/wasm-engine.md` §3.7).
    pub const SAFEPOINT_PAGE: i32 = 64;
    /// The address of the slow half of a safepoint as compiled code calls it, or zero with
    /// safepoints off: code of the engine's, `fn(instance context, thread context, can
    /// poll, poll function)` in the convention whose callee preserves every register. It
    /// leaves one of [`safepoint`](super::safepoint) in [`SAFEPOINT_ANSWER`], and when
    /// that is a poll and the last argument is the address of a function's record, not
    /// zero, it has called that function. The same for as long as the thread lives
    /// (`docs/wasm-engine.md` §3.7).
    pub const SAFEPOINT_CALL: i32 = 72;
    /// What the slow half of a safepoint last answered, in 32 bits.
    pub const SAFEPOINT_ANSWER: i32 = 80;
    /// How many words compiled code knows of. The runtime may keep more after them.
    pub const WORDS: usize = 11;
}

/// What the safepoint builtin answers ([`builtin::SAFEPOINT`]).
pub mod safepoint {
    /// Go on.
    pub const CONTINUE: i32 = 0;
    /// The embedder asked for a poll, and the caller said it can run one: run it, then go
    /// on. It has been run already if the caller said which function it is.
    pub const POLL: i32 = 1;
    /// Stop: the caller executes a trap of code `Host`, and what ends the call is in the
    /// thread.
    pub const TRAP: i32 = 2;
}

/// Offsets into the context of a host function, which a host function's record has where an
/// instance's record has its instance context.
pub mod host {
    /// The address of the function the trampoline calls, in the host's C convention:
    /// `fn(host context, thread context, values, frame pointer) -> status`. The frame
    /// pointer is the trampoline's own: where an exception the host function raised goes
    /// on from (`docs/wasm-engine.md` §7.6).
    pub const SHIM: i32 = 0;
}

/// An exception: what a reference to one points at (`docs/wasm-engine.md` §7.6). The
/// thread that threw it keeps it; compiled code writes its values when it throws and reads
/// them when it catches.
pub mod exception {
    /// The identity of the exception's tag: what an instance context has for each of its
    /// module's tags ([`super::InstanceLayout::tag`]). Two tags are the same tag exactly
    /// when the words are equal.
    pub const TAG: i32 = 0;
    /// The bytes before the first value. The values follow, [`super::VALUE_SLOT`] bytes
    /// each, in the order of the tag's parameters.
    pub const HEADER: u32 = 16;
}

/// A function record: what a function reference points at (`docs/wasm-engine.md` §3.3).
pub mod func_ref {
    /// The address of the function's code, in the convention of compiled code.
    pub const CODE: i32 = 0;
    /// The context the code is called with: an instance context, or a host function's.
    pub const CONTEXT: i32 = 8;
    /// The engine-wide identifier of the function's type.
    pub const TYPE_ID: i32 = 16;
    /// The size of a record, in bytes.
    pub const SIZE: u32 = 32;
}

/// The size in bytes of one value passed in an array between the host and compiled code: 16,
/// so that a 128-bit value will fit without the array changing shape.
pub const VALUE_SLOT: u32 = 16;

/// The functions of the runtime that compiled code calls, by their place in the table that
/// the instance context points at. They take the host's C convention.
pub mod builtin {
    /// `memory.grow`: `fn(instance context, thread context, memory: i32, delta: i64) -> i64`,
    /// the old size in pages or -1. The delta of a memory indexed by `i32` is extended with
    /// zeros, and its result is the low half.
    pub const MEMORY_GROW: u32 = 0;
    /// `memory.copy`: `fn(instance, thread, dst_mem: u32, src_mem: u32, dst: u64, src: u64, len: u64) -> i32`.
    /// Non-zero means `MemoryOutOfBounds`.
    pub const MEMORY_COPY: u32 = 1;
    /// `memory.fill`: `fn(instance, thread, mem: u32, dst: u64, val: u32, len: u64) -> i32`.
    /// Non-zero means `MemoryOutOfBounds`.
    pub const MEMORY_FILL: u32 = 2;
    /// `memory.init`: `fn(instance, thread, mem: u32, seg: u32, dst: u64, src: u32, len: u32) -> i32`.
    /// Non-zero means `MemoryOutOfBounds`.
    pub const MEMORY_INIT: u32 = 3;
    /// `data.drop`: `fn(instance, thread, seg: u32)`.
    pub const DATA_DROP: u32 = 4;
    /// `table.grow`: `fn(instance, thread, table: u32, delta: u64, init: u64) -> u64`,
    /// the old size in elements or all ones (-1).
    pub const TABLE_GROW: u32 = 5;
    /// `table.fill`: `fn(instance, thread, table: u32, dst: u64, val: u64, len: u64) -> i32`.
    /// Non-zero means `TableOutOfBounds`.
    pub const TABLE_FILL: u32 = 6;
    /// `table.copy`: `fn(instance, thread, dst_table: u32, src_table: u32, dst: u64, src: u64, len: u64) -> i32`.
    /// Non-zero means `TableOutOfBounds`.
    pub const TABLE_COPY: u32 = 7;
    /// `table.init`: `fn(instance, thread, table: u32, seg: u32, dst: u64, src: u32, len: u32) -> i32`.
    /// Non-zero means `TableOutOfBounds`.
    pub const TABLE_INIT: u32 = 8;
    /// `elem.drop`: `fn(instance, thread, seg: u32)`.
    pub const ELEM_DROP: u32 = 9;
    /// The slow half of a safepoint: `fn(instance, thread, can_poll: i32) -> i32`, called
    /// when the epoch has reached the thread's deadline word. It yields to the embedder if
    /// the deadline passed, and answers one of [`super::safepoint`]: go on, run the poll
    /// action (only when `can_poll` is not zero), or trap.
    pub const SAFEPOINT: u32 = 10;
    /// `throw`, first half: `fn(instance, thread, tag: u64, frame pointer) -> address`. A
    /// new exception of the tag with this identity, whose values the caller then writes.
    /// Zero if there is none, and then the caller executes a trap of code `Host`. The
    /// frame pointer is the caller's: exceptions of frames below it are freed.
    pub const EXCEPTION_NEW: u32 = 11;
    /// A `catch_ref` or `catch_all_ref` caught:
    /// `fn(instance, thread, exception, frame pointer, roots, count: i32)`. The frame now
    /// holds the exception, which lives until the frame is gone. `roots` is the address of
    /// `count` words: every reference to an exception the frame has besides this one, so
    /// the others it held are freed. A `count` below zero says the frame may have more
    /// than the caller can list, and nothing of the frame's is freed.
    pub const EXCEPTION_HOLD: u32 = 12;
    /// An exception leaves the frame: `fn(instance, thread, exception, frame pointer)`.
    /// Does not return: the thread continues in the handler of the nearest call that has
    /// one, or in its entry trampoline. If it does return, the caller executes a trap of
    /// code `Host`.
    pub const EXCEPTION_UNWIND: u32 = 13;
    /// An indirect call found a null element in a table that is filled lazily:
    /// `fn(instance, thread, table: u32, index: u64) -> u64`. The element after the module's
    /// segments are applied to it, which the runtime has written; zero if it is null.
    pub const TABLE_ELEMENT: u32 = 14;
    /// How many builtins there are.
    pub const COUNT: usize = 15;
}

/// Offsets within one entry of the imported-functions array of an instance context.
pub mod imported_func {
    /// The code address.
    pub const CODE: i32 = 0;
    /// The context the code is called with.
    pub const CONTEXT: i32 = 8;
    /// The address of the function's record (for `ref.func`).
    pub const RECORD: i32 = 16;
    /// The size of an entry, in bytes.
    pub const SIZE: u32 = 24;
}

/// The fixed fields at the start of an instance context.
pub mod instance {
    /// The address of the runtime's table of builtin functions.
    pub const BUILTINS: i32 = 0;
    /// A word the runtime keeps for itself. Compiled code does not read it.
    pub const RESERVED: i32 = 8;
    /// The bytes the fixed fields take.
    pub const HEADER: u32 = 16;
}

/// Where the parts of one module's instance context are.
///
/// After the header come, each as an array:
///
/// | Part | Entry | Holds |
/// |---|---|---|
/// | type identifiers | 8 bytes | the engine-wide identifier of each type of the module |
/// | imported functions | 24 bytes | the code address, context, and function record address |
/// | tables | 16 bytes | the address of the first element, the address of the length word |
/// | memories | 16 bytes | the address of byte 0, the address of the length word (bytes) |
/// | imported globals | 8 bytes | the address of the global's cell; for a thread-scoped one, the offset of its cell in a thread's block |
/// | defined globals | 16 bytes | the cell itself; for a thread-scoped one, that offset in the first word |
/// | function records | 32 bytes | one per function of [`ModuleDesc::escaping_funcs`] |
/// | tags | 8 bytes | the identity of each tag of the module, imported ones first |
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstanceLayout {
    type_ids: u32,
    imported_funcs: u32,
    tables: u32,
    memories: u32,
    imported_globals: u32,
    defined_globals: u32,
    func_refs: u32,
    tags: u32,
    size: u32,
    counts: Counts,
    escaping: Vec<u32>,
    /// For each function up to the last one with a record, the offset of its record, or
    /// zero, which is no record's: an element segment can name the same few functions
    /// tens of thousands of times, and the runtime asks for each.
    record_of: Vec<u32>,
    /// The thread-scoped globals, sorted.
    thread_globals: Vec<u32>,
    /// The imported ones whose cells are one after the other ([`Extensions::thread_run`]).
    thread_run: Option<(u32, u32)>,
    /// The global whose cell is known, and the cell ([`Extensions::thread_cell`]).
    thread_cell: Option<(u32, u32)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Counts {
    types: u32,
    imported_funcs: u32,
    tables: u32,
    memories: u32,
    imported_globals: u32,
    globals: u32,
    tags: u32,
}

fn count(len: usize) -> Result<u32, CompileError> {
    u32::try_from(len).map_err(|_| CompileError::TooLarge("module"))
}

fn array(start: u32, entries: u32, entry_size: u32) -> Result<u32, CompileError> {
    entries
        .checked_mul(entry_size)
        .and_then(|bytes| start.checked_add(bytes))
        .filter(|end| *end <= i32::MAX.unsigned_abs())
        .ok_or(CompileError::TooLarge("instance context"))
}

impl InstanceLayout {
    /// Lays out the instance context of a module.
    pub fn new(desc: &ModuleDesc) -> Result<Self, CompileError> {
        let counts = Counts {
            types: count(desc.types.len())?,
            imported_funcs: desc.imported_funcs,
            tables: count(desc.tables.len())?,
            memories: count(desc.memories.len())?,
            imported_globals: desc.imported_globals,
            globals: count(desc.globals.len())?,
            tags: count(desc.tags.len())?,
        };
        let escaping = desc.escaping_funcs();
        let defined_globals = counts
            .globals
            .checked_sub(counts.imported_globals)
            .ok_or(CompileError::Internal("more imported globals than globals"))?;

        let type_ids = instance::HEADER;
        let imported_funcs = array(type_ids, counts.types, 8)?;
        let tables = array(imported_funcs, counts.imported_funcs, imported_func::SIZE)?;
        let memories = array(tables, counts.tables, 16)?;
        let imported_globals = array(memories, counts.memories, 16)?;
        let defined = array(imported_globals, counts.imported_globals, 8)?;
        // A cell is 16 bytes and starts on a multiple of 16.
        let defined = defined.checked_next_multiple_of(16).ok_or(CompileError::TooLarge("instance context"))?;
        let func_refs = array(defined, defined_globals, 16)?;
        let tags = array(func_refs, count(escaping.len())?, func_ref::SIZE)?;
        let size = array(tags, counts.tags, 8)?;
        let size = size.checked_next_multiple_of(16).ok_or(CompileError::TooLarge("instance context"))?;
        let functions = escaping.last().and_then(|last| usize::try_from(*last).ok()?.checked_add(1));
        let mut record_of = vec![0u32; functions.unwrap_or(0)];
        for (slot, func) in escaping.iter().enumerate() {
            let offset = Self::entry(func_refs, count(slot)?, count(escaping.len())?, func_ref::SIZE);
            let place = usize::try_from(*func).ok().and_then(|func| record_of.get_mut(func));
            if let (Some(offset), Some(place)) = (offset, place) {
                *place = offset.cast_unsigned();
            }
        }
        Ok(Self {
            type_ids,
            imported_funcs,
            tables,
            memories,
            imported_globals,
            defined_globals: defined,
            func_refs,
            tags,
            size,
            counts,
            escaping,
            record_of,
            thread_globals: desc.extensions.thread_globals.clone(),
            thread_run: desc.extensions.thread_run,
            thread_cell: desc.extensions.thread_cell,
        })
    }

    /// The size of the context in bytes, a multiple of 16.
    pub fn size(&self) -> u32 {
        self.size
    }

    #[inline]
    fn entry(start: u32, index: u32, limit: u32, entry_size: u32) -> Option<i32> {
        if index >= limit {
            return None;
        }
        let offset = index.checked_mul(entry_size)?.checked_add(start)?;
        i32::try_from(offset).ok()
    }

    /// Where the engine-wide identifier of the module's type `ty` is.
    pub fn type_id(&self, ty: u32) -> Option<i32> {
        Self::entry(self.type_ids, ty, self.counts.types, 8)
    }

    /// Where the code address of imported function `func` is; its context is 8 bytes after
    /// and its function record address is 16 bytes after.
    pub fn imported_func(&self, func: u32) -> Option<i32> {
        Self::entry(self.imported_funcs, func, self.counts.imported_funcs, imported_func::SIZE)
    }

    /// Where the address of table `table`'s first element is; the address of its length word
    /// is 8 bytes after.
    pub fn table(&self, table: u32) -> Option<i32> {
        Self::entry(self.tables, table, self.counts.tables, 16)
    }

    /// Where the address of memory `memory`'s byte 0 is; the address of its length word is 8
    /// bytes after.
    pub fn memory(&self, memory: u32) -> Option<i32> {
        Self::entry(self.memories, memory, self.counts.memories, 16)
    }

    /// Where global `global` is reached from.
    pub fn global(&self, global: u32) -> Option<GlobalPlace> {
        let scoped = self.thread_globals.binary_search(&global).is_ok();
        if global < self.counts.imported_globals {
            let offset = Self::entry(self.imported_globals, global, self.counts.imported_globals, 8)?;
            let place = if scoped { GlobalPlace::Thread(offset) } else { GlobalPlace::Indirect(offset) };
            return Some(place);
        }
        let defined = global.checked_sub(self.counts.imported_globals)?;
        let limit = self.counts.globals.checked_sub(self.counts.imported_globals)?;
        let offset = Self::entry(self.defined_globals, defined, limit, 16)?;
        Some(if scoped { GlobalPlace::Thread(offset) } else { GlobalPlace::Inline(offset) })
    }

    /// For a thread-scoped global whose cell is at a known distance from another's: where
    /// the place of that other one is, and how many bytes after its cell this one's is.
    /// Compiled code then reads one place for all of them.
    ///
    /// The thread-scoped globals a module defines have cells one after the other in the
    /// order of their indices, which is how the runtime gives them out, and so have the
    /// imported ones of [`Extensions::thread_run`], which the runtime checks.
    pub fn thread_run(&self, global: u32) -> Option<(i32, i32)> {
        let (first, ahead) = self.run_of(global)?;
        let GlobalPlace::Thread(place) = self.global(first)? else { return None };
        Some((place, i32::try_from(ahead.checked_mul(VALUE_SLOT)?).ok()?))
    }

    /// The first global of the run thread-scoped global `global` is in, and how many cells
    /// after that one's its cell is.
    fn run_of(&self, global: u32) -> Option<(u32, u32)> {
        let imported = self.counts.imported_globals;
        if global < imported {
            let (first, end) = self.thread_run?;
            return Some(((first..end).contains(&global).then_some(first)?, global.checked_sub(first)?));
        }
        // The defined ones are the end of the sorted list.
        let defined = self.thread_globals.partition_point(|scoped| *scoped < imported);
        let defined = self.thread_globals.get(defined..)?;
        let rank = defined.binary_search(&global).ok()?;
        Some((*defined.first()?, u32::try_from(rank).ok()?))
    }

    /// The cell of thread-scoped global `global`, if the module says which it is
    /// ([`Extensions::thread_cell`]): that of the global it names, and of each one in the
    /// same run, which is as many cells from it in a block as in the run.
    fn thread_cell_of(&self, global: u32) -> Option<u32> {
        let (known, cell) = self.thread_cell?;
        let run = |global: u32| self.run_of(global).unwrap_or((global, 0));
        let ((first, ahead), (known_first, known_ahead)) = (run(global), run(known));
        if first != known_first || self.thread_globals.binary_search(&global).is_err() {
            return None;
        }
        cell.checked_sub(known_ahead)?.checked_add(ahead)
    }

    /// How far the cell of thread-scoped global `global` is from the start of a thread's
    /// block, if that is known when the module is compiled. The runtime makes it true or
    /// refuses the instance ([`InstanceLayout::imported_thread_cell`],
    /// [`InstanceLayout::defined_thread_cell`]).
    pub fn thread_fixed(&self, global: u32) -> Option<i32> {
        i32::try_from(self.thread_cell_of(global)?.checked_mul(VALUE_SLOT)?).ok()
    }

    /// The imported global whose cell the module states, and the cell, for the runtime to
    /// check.
    pub fn imported_thread_cell(&self) -> Option<(u32, u32)> {
        self.thread_cell.filter(|(global, _)| *global < self.counts.imported_globals)
    }

    /// The cell the first thread-scoped global the module defines has to get, if the module
    /// states the cell of one of them: `Some(None)` is a cell no block has.
    pub fn defined_thread_cell(&self) -> Option<Option<u32>> {
        let (known, cell) = self.thread_cell.filter(|(global, _)| *global >= self.counts.imported_globals)?;
        Some(self.run_of(known).and_then(|(_, ahead)| cell.checked_sub(ahead)))
    }

    /// The imported thread-scoped globals whose cells have to be one after the other, for
    /// the runtime to check.
    pub fn imported_thread_run(&self) -> Option<(u32, u32)> {
        self.thread_run
    }

    /// Where the record of function `func` is, if the module keeps one for it. Inlined
    /// into the runtime's loop over an element segment, which asks it once an element.
    #[inline]
    pub fn func_ref(&self, func: u32) -> Option<i32> {
        let offset = *self.record_of.get(usize::try_from(func).ok()?)?;
        // No record is at offset zero, where the context's header is.
        i32::try_from(offset).ok().filter(|offset| *offset != 0)
    }

    /// The function whose record is at `offset`: the inverse of [`InstanceLayout::func_ref`].
    pub fn func_of_record(&self, offset: i32) -> Option<u32> {
        let within = u32::try_from(offset).ok()?.checked_sub(self.func_refs)?;
        if !within.is_multiple_of(func_ref::SIZE) {
            return None;
        }
        let slot = usize::try_from(within.checked_div(func_ref::SIZE)?).ok()?;
        self.escaping.get(slot).copied()
    }

    /// Where the identity of tag `tag` is.
    pub fn tag(&self, tag: u32) -> Option<i32> {
        Self::entry(self.tags, tag, self.counts.tags, 8)
    }

    /// The functions that have a record, in the order of their records.
    pub fn escaping_funcs(&self) -> &[u32] {
        &self.escaping
    }
}

/// How compiled code reaches a global.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GlobalPlace {
    /// The cell is in the instance context at this offset.
    Inline(i32),
    /// The address of the cell is in the instance context at this offset.
    Indirect(i32),
    /// The global is thread-scoped: the instance context has, at this offset, how far the
    /// cell is from the start of a thread's block of cells ([`thread::GLOBALS`]).
    Thread(i32),
}
