//! Machine code for an arm64 host, built from the guest's own instructions
//! (`docs/arch.md` §8.17).
//!
//! The guest's code becomes one body of machine code for the whole module, with a calling
//! convention of its own: a guest register is in a host register or in the frame
//! ([`Regs`]), a call is the host's `bl` and a return its `ret`. Nothing in it knows the
//! engine. What does is in [`thunk`]: the function the engine calls to enter the code, and
//! the ones the code calls to reach what was compiled by Cranelift.
//!
//! Everything here turns bytes into bytes, on any host.

mod bounded;
mod branch;
mod buffer;
mod call_plan;
mod checked;
mod checked_dispatch;
mod checked_ind;
#[cfg(test)]
mod checked_tests;
mod cold;
mod emit;
mod far;
pub mod frames;
mod funcs;
mod inst;
mod lend;
mod memory;
pub mod meta;
mod plan;
mod polls;
mod range;
mod region;
mod region_emit;
mod region_mem;
mod region_plan;
#[cfg(test)]
mod region_tests;
mod stats;
mod table;
mod table_plan;
pub mod thunk;
mod value;
pub mod verify;
mod weigh;
mod window;

pub use buffer::{Blob, Callee, Helper, Trap};
pub use funcs::{Funcs, Role};
pub use plan::{Home, Loan, Regs};
pub use region_plan::RegionNotBuilt;
pub use stats::{EmitError, Skip, SkipCounts, Stats};
pub use verify::Refused;

use std::collections::BTreeSet;
use std::fmt;

use crate::elf::Kind;
use crate::program::Program;

/// What the code is built for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Host {
    /// log2 of the bytes of a process's address space, which is the engine's reservation
    /// for a linear memory.
    pub address_bits: u32,
    /// Whether the host processor has the atomic instructions of Armv8.1 (`FEAT_LSE`).
    /// Without them, blocks with LSE instructions are left to compiled code and regions
    /// leave LSE instructions out of own code.
    pub lse: bool,
}

impl Host {
    /// The addresses of an address space, as a mask.
    #[must_use]
    pub fn space(self) -> u64 {
        1_u64.checked_shl(self.address_bits).map_or(u64::MAX, |size| size.wrapping_sub(1))
    }
}

/// Why own code was not built for a module (`docs/arch.md` §8.17).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotBuilt {
    /// The host's address space size (`address_bits`) is outside 32..=47.
    AddressSpace { bits: u32 },
    /// The module has no executable instructions.
    NoCode,
    /// Total table bytes across all code spans exceed 256 MiB (`MAX_TABLE_WORDS`).
    TableTooLarge { bytes: u64 },
    /// Executable code is split across more disjoint table spans than `MAX_SPANS`.
    TooManySpans { count: usize },
    /// The executable text extends past the process's address space.
    OutsideAddressSpace { end: u64, bits: u32 },
    /// The emitter could not build the code (for example, a branch out of range).
    Emit(EmitError),
    /// The verifier refused the emitted code.
    Verifier(verify::Refused),
}

impl fmt::Display for NotBuilt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AddressSpace { bits } => write!(f, "address space is {bits} bits (must be 32..=47)"),
            Self::NoCode => f.write_str("module has no executable code"),
            Self::TableTooLarge { bytes } => write!(f, "table size {bytes} bytes exceeds 256 MiB"),
            Self::TooManySpans { count } => write!(f, "code split across {count} spans exceeds limit"),
            Self::OutsideAddressSpace { end, bits } => write!(f, "code end {end:#x} exceeds {bits}-bit address space"),
            Self::Emit(err) => write!(f, "emitter failed: {err}"),
            Self::Verifier(refused) => write!(f, "verifier refused at {refused}"),
        }
    }
}

/// Outcome of native own-code generation for one translated module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeOutcome {
    /// Own code was built and accepted by the verifier.
    Built,
    /// Translation was requested without own code (`Options { native: false }`).
    Disabled,
    /// A shared object was translated without a fixed load address.
    ObjectWithoutAddress,
    /// Own code was requested, but the engine has not built it yet.
    NotAttempted,
    /// Own code was attempted and fell back to compiled code.
    Fallback(NotBuilt),
}

/// Per-module report of own-code generation: whether own code was built, why not if not,
/// blocks built and left, per-reason skip counts, and functions still compiled by Cranelift.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeReport {
    pub outcome: NativeOutcome,
    /// Total guest functions in the module.
    pub functions: u32,
    /// Guest functions compiled by Cranelift (all of them if own code was not built).
    pub compiled_functions: u32,
    /// Blocks built as own code.
    pub blocks_built: u32,
    /// Blocks left to compiled code.
    pub blocks_left: u32,
    /// Per-reason counts of blocks left to compiled code.
    pub skip_reasons: SkipCounts,
    /// Functions that keep a record on the host stack.
    pub framed: u32,
    /// Loops that borrow frame-resident registers.
    pub borrowing: u32,
}

impl NativeReport {
    /// Whether own code was built and accepted by the verifier.
    #[must_use]
    pub const fn is_built(&self) -> bool {
        matches!(self.outcome, NativeOutcome::Built)
    }

    /// Why own code was not built, if `outcome` is [`NativeOutcome::Fallback`].
    #[must_use]
    pub const fn not_built(&self) -> Option<NotBuilt> {
        match self.outcome {
            NativeOutcome::Fallback(reason) => Some(reason),
            _ => None,
        }
    }

    /// Returns the verifier refusal if the verifier rejected the emitted code.
    #[must_use]
    pub const fn verifier_refusal(&self) -> Option<verify::Refused> {
        match self.outcome {
            NativeOutcome::Fallback(NotBuilt::Verifier(refused)) => Some(refused),
            _ => None,
        }
    }
}

/// The guest's code as machine code, and where its registers are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Native {
    pub regs: Regs,
    pub blob: Blob,
    pub host: Host,
    pub stats: Stats,
    /// The guest functions compiled code runs part of, by their place in the program.
    /// `None`: nothing was built, and it runs all of them.
    pub compiled: Option<BTreeSet<usize>>,
    /// Why own code was not built when `compiled` is `None`.
    pub not_built: Option<NotBuilt>,
}

impl Native {
    /// Whether there is code of the program: without, compiled code runs all of it, and is
    /// compiled as for a module that has no native code (`compile`).
    #[must_use]
    pub fn is_built(&self) -> bool {
        self.compiled.is_some()
    }

    /// Why own code was not built, when [`Self::is_built`] is `false`.
    #[must_use]
    pub const fn not_built(&self) -> Option<NotBuilt> {
        self.not_built
    }

    /// Whether compiled code runs any of guest function `index`. One it runs nothing of
    /// needs no compiled body: no address of it is ever passed to that.
    #[must_use]
    pub fn runs_compiled(&self, index: usize) -> bool {
        self.compiled.as_ref().is_none_or(|compiled| compiled.contains(&index))
    }

    /// Summarizes the build outcome and counts for a program with `total_functions` guest
    /// functions.
    #[must_use]
    pub fn report(&self, total_functions: u32) -> NativeReport {
        match &self.compiled {
            Some(compiled) => NativeReport {
                outcome: NativeOutcome::Built,
                functions: self.stats.functions,
                compiled_functions: u32::try_from(compiled.len()).unwrap_or(u32::MAX),
                blocks_built: self.stats.blocks.saturating_sub(self.stats.skipped),
                blocks_left: self.stats.skipped,
                skip_reasons: self.stats.skip_reasons,
                framed: self.stats.framed,
                borrowing: self.stats.borrowing,
            },
            None => NativeReport {
                outcome: match self.not_built {
                    Some(reason) => NativeOutcome::Fallback(reason),
                    None => NativeOutcome::NotAttempted,
                },
                functions: total_functions,
                compiled_functions: total_functions,
                blocks_built: 0,
                blocks_left: 0,
                skip_reasons: SkipCounts::default(),
                framed: 0,
                borrowing: 0,
            },
        }
    }
}

pub mod header {
    //! The first words of a module's code: where it is entered from outside it.
    //!
    //! Each is a branch, so that where it leads can be anywhere in the code:
    //!
    //! - its entry thunk calls the first word, with a guest address in `t0`;
    //! - code of another module of the process jumps to one of the next three with an address
    //!   its own table has no entry for (`far`): what that code was is the word's;
    //! - the frame says where the next six are (`slot::HELPERS`), one for each helper, so
    //!   that whatever module's code runs in the frame calls the thunks of the module that
    //!   made it.

    /// Byte offsets from the start of the code.
    pub const ENTRY: u32 = 0;
    /// From code without a frame, as a jump goes on in a function that has none.
    pub const JUMP: u32 = 4;
    /// From code with a frame, whose record is on top of the host stack.
    pub const FRAMED_JUMP: u32 = 8;
    /// A call: the host's link register is the way back to the caller, and the guest's
    /// link register is set.
    pub const CALL: u32 = 12;
    /// The first of the helpers' stubs, one word each.
    pub const HELPERS: u32 = 16;
    pub const STUBS: u32 = 6;
    /// Words of the header.
    pub const WORDS: u32 = HELPERS / 4 + STUBS;
}

/// Where a function's record has the address of its code, which the engine calls it at
/// (`layout::func_ref::CODE`); `machine::host` checks that it is so.
pub const FUNC_REF_CODE: u8 = 0;

/// Where the engine keeps what a native own-code region reads: offsets in bytes into the
/// context of its instance, the context of the thread it runs on, and a function record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegionVm {
    /// In the instance context: the word that holds the address of element 0 of the imported
    /// `regions` table. An element is the address of a function record, or zero.
    pub table: u32,
    /// Number of slots in `regions` (power of two).
    pub table_slots: u32,
    /// In the instance context: the word that holds the address of byte 0 of the imported
    /// linear memory.
    pub memory: u32,
    /// In the thread context: the address of the engine's epoch counter.
    pub epoch: u32,
    /// In the thread context: the epoch at which the thread stops at a safepoint.
    pub deadline: u32,
    /// In the thread context: the lowest address the host stack pointer may go to.
    pub stack_limit: u32,
    /// In a function record: the address of the function's code.
    pub func_ref_code: u32,
    /// In a function record: the context the code is called with.
    pub func_ref_context: u32,
}

/// Frame slots below `x29` used by a native own-code region (`native::region`).
pub mod region_slot {
    /// The context of the region's instance.
    pub const VMCTX: u8 = 0;
    /// Pointer to the engine's epoch counter.
    pub const EPOCH: u8 = 1;
    /// The epoch deadline cached at region entry.
    pub const DEADLINE: u8 = 2;
    /// Saved host `FPCR` (when the region executes floating-point instructions).
    pub const HOST_FPCR: u8 = 3;
    /// The context of the thread the region runs on, which the next region is called with.
    pub const THREAD: u8 = 4;
    /// One slot is spare: the slots end on a multiple of 16 bytes.
    pub const COUNT: u8 = 6;
    /// Fixed bytes below `x29` reserved for these slots (multiple of 16).
    pub const HEADER: u16 = COUNT as u16 * 8;

    #[must_use]
    pub const fn offset(slot: u8) -> i16 {
        (slot as i16).saturating_add(1).saturating_mul(-8)
    }

    const _: () = assert!(HEADER.is_multiple_of(16));
}

/// The null page: no address in it is ever mapped (`docs/abi.md` §18.6).
pub const NULL_PAGE: u64 = wasmos_abi::PAGE_SIZE;
/// The same in units of 4 KiB, which is what an instruction adds and subtracts it in.
/// What the code starts at a multiple of: the largest page a host has, so that the code
/// knows where its own pages may end (`window`), and its table is found by a page address.
pub(crate) const CODE_ALIGNMENT: u32 = 1 << 16;
pub(crate) const NULL_PAGES: u16 = (NULL_PAGE >> 12) as u16;

/// The frame: 8-byte slots below the host's frame pointer, which the function that enters
/// the code sets up and every function of the code shares.
pub mod slot {
    use super::plan::IN_FRAME;

    /// The engine's context of the instance.
    pub const VMCTX: u8 = 0;
    /// Where the thread has the register file: the address of its first global, in the
    /// thread's block of globals. The same for as long as the frame is there.
    pub const GLOBALS: u8 = 1;
    /// The engine's context of the thread, which the frame is on the stack of.
    pub const THREAD: u8 = 2;
    /// The lowest the code's records may take the host stack (`thunk::enter`).
    pub const LIMIT: u8 = 3;
    /// The guest's `TPIDR_EL0`, `FPCR` and `FPSR`.
    pub const TPIDR: u8 = 4;
    pub const FPCR: u8 = 5;
    pub const FPSR: u8 = 6;
    /// What a thunk was called with, and what it returns.
    pub const ARG: u8 = 7;
    /// The address of a fault.
    pub const ADDR: u8 = 8;
    /// The value of [`Regs::mem`](super::Regs).
    pub const MEM: u8 = 9;
    /// The host's `FPCR`, to put back.
    pub const HOST_FPCR: u8 = 10;
    /// Where the code returns to in the function that entered it, which goes on at the
    /// address the code gives back (`thunk::go_on`).
    pub const RETURN: u8 = 11;
    /// Where the helper stubs of the module whose entry thunk made the frame are
    /// (`header::HELPERS`): every module's code calls a helper through it, so that the
    /// thunk and the context it runs with are one module's (`docs/arch.md` §8.17).
    pub const HELPERS: u8 = 12;
    /// In a process of several modules: where the code directory's slots are and the index
    /// of its last, `u64::MAX` for none (`far`). The thunks write them, and again after every
    /// helper, which is where the directory can grow.
    pub const CODE_DIRECTORY: u8 = 13;
    pub const CODE_DIRECTORY_LAST: u8 = 14;
    /// Where the code or a helper thunk returns to in the function that entered the code
    /// when the guest stack pointer leaves the process's address space: the exact 64-bit
    /// guest stack pointer is in `ADDR` and the next guest address in `t0`.
    pub const BAIL: u8 = 15;
    /// The first of the guest registers that live in the frame.
    pub const GUEST: u8 = 16;
    /// As many again for the registers that lend theirs to a function (`Regs::lend`).
    pub const COUNT: u8 = GUEST + IN_FRAME * 2;
    /// The bytes of the registers the engine's convention has a callee keep, which the
    /// function that enters the code keeps below the slots: `x19`..`x28` and the low halves
    /// of `v8`..`v15`.
    pub const SAVED: u16 = 10 * 8 + 8 * 8;
    /// How far below the frame pointer the host stack is while the code runs with no record
    /// on it: the slots, and the registers kept.
    pub const FRAME: u16 = COUNT as u16 * 8 + SAVED;

    /// The offset of a slot from the frame pointer.
    #[must_use]
    pub const fn offset(slot: u8) -> i16 {
        (slot as i16).saturating_add(1).saturating_mul(-8)
    }

    const _: () = assert!(offset(COUNT - 1) >= -256);
    const _: () = assert!(FRAME.is_multiple_of(16));
}

/// Whether `program` is one of the modules of a process of several: an executable that
/// names a dynamic linker or is one, or what a linker maps. Code of such a module goes to
/// the others' through the code directory, and has the registers where all of them do
/// (`plan::LINKED`).
#[must_use]
pub fn linked(program: &Program) -> bool {
    let image = &program.image;
    image.kind == Kind::Object || image.interp.is_some() || image.linker
}

/// Builds the code for `program`. For a program it cannot be built for, the code is
/// nothing but the way to compiled code, which then runs everything, and [`Native::not_built`]
/// records why.
#[must_use]
pub fn build(program: &Program, host: Host) -> Native {
    built(program, host).unwrap_or_else(|reason| {
        let (regs, blob) = if linked(program) {
            let regs = Regs::linked();
            let blob = far::nothing(&regs);
            (regs, blob)
        } else {
            (Regs::assign(&[0; 31]), table::nothing())
        };
        Native { regs, blob, host, stats: Stats::default(), compiled: None, not_built: Some(reason) }
    })
}

fn built(program: &Program, host: Host) -> Result<Native, NotBuilt> {
    if !(32..=47).contains(&host.address_bits) {
        return Err(NotBuilt::AddressSpace { bits: host.address_bits });
    }
    let (_, end) = program.image.text_span();
    if end >= 1_u64 << host.address_bits {
        return Err(NotBuilt::OutsideAddressSpace { end, bits: host.address_bits });
    }
    let spans = table::plan_spans(&program.image.exec_ranges)?;
    let native = emit::Emit::run(program, host, &spans).map_err(NotBuilt::Emit)?;
    // What is not accepted does not run: compiled code does.
    let owned = verify::Owned {
        mem: native.regs.mem,
        stack: native.regs.stack(),
        base: native.regs.base().map(|(_, host)| host),
        t0: native.regs.t0,
        t1: native.regs.t1,
    };
    verify::verify(&native.blob, owned, host).map_err(NotBuilt::Verifier)?;
    Ok(native)
}

/// Builds and verifies native arm64 own code for a generated-code [`crate::region::Region`]
/// (`docs/arch.md` §8.16, §8.17).
///
/// # Errors
///
/// Returns [`RegionNotBuilt`] if the region cannot be emitted or if the independent verifier
/// refuses the finished machine code.
pub fn build_region(
    region: &crate::region::Region,
    hart: wasmos_aarch64::HartLayout,
    vm: RegionVm,
    host: Host,
) -> Result<Blob, RegionNotBuilt> {
    let blob = region::emit_region(region, hart, vm, host)?;
    verify::verify_region(&blob, vm, hart, host).map_err(RegionNotBuilt::Verifier)?;
    Ok(blob)
}

#[cfg(test)]
mod far_tests {
    use super::{far, verify, Host, Regs};

    /// What a module of a process of several has when nothing of it is built is code that
    /// other modules' code can come into, and that is accepted.
    #[test]
    fn nothing_of_a_linked_program_is_accepted() {
        let regs = Regs::linked();
        let owned = verify::Owned { mem: regs.mem, stack: regs.stack(), base: None, t0: regs.t0, t1: regs.t1 };
        assert_eq!(verify::verify(&far::nothing(&regs), owned, Host { address_bits: 38, lse: true }), Ok(()));
        assert_eq!(verify::verify(&far::nothing(&regs), owned, Host { address_bits: 38, lse: false }), Ok(()));
    }
}
