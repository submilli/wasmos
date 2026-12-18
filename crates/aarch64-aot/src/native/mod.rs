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

mod branch;
mod buffer;
mod cold;
mod emit;
mod far;
pub mod frames;
mod funcs;
mod inst;
mod lend;
mod memory;
mod plan;
mod polls;
mod table;
pub mod thunk;
mod value;
pub mod verify;
mod weigh;
mod window;

pub use buffer::{Blob, Callee, Helper, Trap};
pub use funcs::{Funcs, Role};
pub use plan::{Home, Loan, Regs};

use std::collections::BTreeSet;

use crate::elf::Kind;
use crate::program::Program;

/// What the code is built for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Host {
    /// log2 of the bytes of a process's address space, which is the engine's reservation
    /// for a linear memory.
    pub address_bits: u32,
}

impl Host {
    /// The addresses of an address space, as a mask.
    #[must_use]
    pub fn space(self) -> u64 {
        1_u64.checked_shl(self.address_bits).map_or(u64::MAX, |size| size.wrapping_sub(1))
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
}

impl Native {
    /// Whether there is code of the program: without, compiled code runs all of it, and is
    /// compiled as for a module that has no native code (`compile`).
    #[must_use]
    pub fn is_built(&self) -> bool {
        self.compiled.is_some()
    }

    /// Whether compiled code runs any of guest function `index`. One it runs nothing of
    /// needs no compiled body: no address of it is ever passed to that.
    #[must_use]
    pub fn runs_compiled(&self, index: usize) -> bool {
        self.compiled.as_ref().is_none_or(|compiled| compiled.contains(&index))
    }
}

/// How much of a program its code was built from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub functions: u32,
    /// Functions that keep a record on the host stack.
    pub framed: u32,
    pub blocks: u32,
    /// Blocks left to compiled code.
    pub skipped: u32,
    /// Loops that have registers in other places than the program has them.
    pub borrowing: u32,
}

pub mod header {
    //! The first words of a module's code: where it is entered from outside it.
    //!
    //! Each is a branch, so that where it leads can be anywhere in the code:
    //!
    //! - its entry thunk calls the first word, with a guest address in `t0`;
    //! - code of another module of the process jumps to one of the next three with an address
    //!   its own table has no entry for (`far`): what that code was is the word's;
    //! - the frame says where the next five are (`slot::HELPERS`), one for each helper, so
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
    pub const STUBS: u32 = 5;
    /// Words of the header.
    pub const WORDS: u32 = HELPERS / 4 + STUBS;
}

/// Where a function reference has the address of the function's code, which the engine
/// calls it at (`VMFuncRef::wasm_call`); `machine::host` checks that it is so.
pub const FUNC_REF_CODE: u8 = 8;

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
    /// Where the engine's epoch counter is.
    pub const EPOCH: u8 = 1;
    /// The epoch at which the code asks to be preempted.
    pub const DEADLINE: u8 = 2;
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

/// The most text a module's table is made for: 256 MiB.
const MAX_TEXT_WORDS: u64 = 1 << 26;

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
/// nothing but the way to compiled code, which then runs everything.
#[must_use]
pub fn build(program: &Program, host: Host) -> Native {
    built(program, host).unwrap_or_else(|| {
        let (regs, blob) = if linked(program) {
            let regs = Regs::linked();
            let blob = far::nothing(&regs);
            (regs, blob)
        } else {
            (Regs::assign(&[0; 31]), table::nothing())
        };
        Native { regs, blob, host, stats: Stats::default(), compiled: None }
    })
}

fn built(program: &Program, host: Host) -> Option<Native> {
    if !(32..=47).contains(&host.address_bits) {
        return None;
    }
    let (start, end) = program.image.text_span();
    // A table entry for every instruction from the page the text starts in.
    let base = start & !0xfff;
    let words = end.checked_sub(base)? / 4;
    if words == 0 || words > MAX_TEXT_WORDS || end >= 1 << host.address_bits {
        return None;
    }
    let native = emit::Emit::run(program, host, base, words)?;
    // What is not accepted does not run: compiled code does.
    let owned = verify::Owned { mem: native.regs.mem, stack: native.regs.stack(), t0: native.regs.t0, t1: native.regs.t1 };
    verify::verify(&native.blob, owned, host).ok()?;
    Some(native)
}

#[cfg(test)]
mod far_tests {
    use super::{far, verify, Host, Regs};

    /// What a module of a process of several has when nothing of it is built is code that
    /// other modules' code can come into, and that is accepted.
    #[test]
    fn nothing_of_a_linked_program_is_accepted() {
        let regs = Regs::linked();
        let owned = verify::Owned { mem: regs.mem, stack: regs.stack(), t0: regs.t0, t1: regs.t1 };
        assert_eq!(verify::verify(&far::nothing(&regs), owned, Host { address_bits: 38 }), Ok(()));
    }
}
