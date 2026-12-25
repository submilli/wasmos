//! Between the modules of a process (`docs/arch.md` §8.17).
//!
//! Each module of a dynamically linked process has code of its own, built for where its
//! file is mapped, with the registers where every other module's code has them
//! (`plan::LINKED`). An address that the module's table does not reach is looked up in the
//! **code directory**: a table of the executable with a slot for every 64 KiB of the
//! address space, which holds the code of the module there as a function reference. The
//! code goes on at one of the first words of that module's code (`header`), which looks the
//! address up in its own table. Nothing is stored or loaded on the way: a call from a
//! program into its C library is a few instructions more than a call inside it.
//!
//! Every module's code calls the helpers through the frame (`slot::HELPERS`), so that the
//! thunk that stores the registers, and the compiled function it calls, are of the module
//! whose entry thunk made the frame, with that module's context.

use wasmos_aarch64::encode::asm;

use super::buffer::{Blob, Callee, Code, Helper, Label};
use super::plan::Regs;
use super::emit::Emit;
use super::header;
use super::{slot, FUNC_REF_CODE};


/// The helpers, in the order of their stubs (`header::HELPERS`).
pub(super) const HELPER_ORDER: [Helper; header::STUBS as usize] =
    [Helper::Fallback, Helper::Poll, Helper::Fault, Helper::Trap, Helper::Syscall, Helper::IcIvau];

/// The offset of `helper`'s stub from the first.
fn stub(helper: Helper) -> u32 {
    (HELPER_ORDER.iter().position(|&other| other == helper).unwrap_or(0) as u32).saturating_mul(4)
}

/// What a jump into the code of another module comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum From {
    Jump,
    FramedJump,
    Call,
}

impl From {
    /// Where code that comes so enters.
    const fn offset(self) -> u32 {
        match self {
            Self::Jump => header::JUMP,
            Self::FramedJump => header::FRAMED_JUMP,
            Self::Call => header::CALL,
        }
    }
}

/// What the code calls a helper with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Via {
    /// `blr`: it comes back.
    Call,
    /// `br`: it returns to whoever the code would have returned to.
    Tail,
}

/// The labels the header leads to.
#[derive(Clone, Copy)]
pub(super) struct Entries {
    pub entry: Label,
    pub jump: Label,
    pub framed_jump: Label,
    pub call: Label,
}

impl Emit<'_> {
    /// The first words of the code (`header`).
    pub(super) fn header(&mut self) -> Entries {
        let entries = Entries {
            entry: self.code.label(),
            jump: self.shared.ways_jump,
            framed_jump: self.shared.ways_framed_jump,
            call: self.shared.ways_call,
        };
        for label in [entries.entry, entries.jump, entries.framed_jump, entries.call] {
            self.code.b(label);
        }
        self.code.bind(self.shared.helpers);
        for helper in HELPER_ORDER {
            self.code.tail(Callee::Thunk(helper));
        }
        entries
    }

    /// Calls `helper` through the stub the frame names. Uses `t1`, and the host's link
    /// register, as a `bl` would.
    pub(super) fn call_helper(&mut self, helper: Helper, via: Via) {
        let t1 = self.regs.t1;
        self.code.emit(asm::ldur(t1, 29, slot::offset(slot::HELPERS)));
        self.code.emit(asm::add_imm(t1, t1, stub(helper) as u16, false));
        self.code.emit(match via {
            Via::Call => asm::blr(t1),
            Via::Tail => asm::br(t1),
        });
    }

    /// Goes on in the module whose code is at the address in `t0`, entering it as `from`
    /// says this code is; at `miss`, with the address in `t0`, if the code directory has
    /// none there. A call comes back here. Uses `t1` and the slot `ARG`.
    ///
    /// The slot's index is cut to the directory without the flags, which are the guest's:
    /// an index past its end is taken as zero before the slot is read, so a mistaken guess
    /// of the test reads nothing outside the directory.
    pub(super) fn far(&mut self, from: From, miss: Label) {
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        self.code.emit(asm::stur(t0, 29, slot::offset(slot::ARG)));
        self.code.emit(asm::ldur(t1, 29, slot::offset(slot::CODE_DIRECTORY_LAST)));
        self.code.emit(asm::sub_shift(t1, t1, t0, 1, SLOT_SHIFT));
        self.code.tbz(true, t1, 63, miss);
        self.code.emit(asm::bic_shift(t1, t0, t1, 2, 63));
        self.code.emit(asm::lsr(t1, t1, SLOT_SHIFT));
        self.code.emit(asm::ldur(t0, 29, slot::offset(slot::CODE_DIRECTORY)));
        self.code.emit(asm::ldr_index(t1, t0, t1));
        self.code.emit(asm::ldur(t0, 29, slot::offset(slot::ARG)));
        // A function reference with the bit that says it was set, or none.
        self.code.emit(asm::and_imm(t1, t1, !1).unwrap_or(asm::UDF));
        self.code.cbz(false, true, t1, miss);
        self.code.emit(asm::ldr(t1, t1, u16::from(FUNC_REF_CODE)));
        self.code.emit(asm::add_imm(t1, t1, from.offset() as u16, false));
        self.code.emit(match from {
            From::Call => asm::blr(t1),
            From::Jump | From::FramedJump => asm::br(t1),
        });
    }

    /// Where code of another module comes in (`header`), with an address its own table has
    /// no entry for in `t0`: this module's tables are searched as that code would have used
    /// its own. An address none of them has either goes to compiled code.
    pub(super) fn ways_in(&mut self, entries: Entries) -> Option<()> {
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        let link = self.regs.link();
        // From code without a frame, as `Emit::indirect_jump` does for such a function.
        self.code.bind(entries.jump);
        let (range, entry, mid) = (self.code.label(), self.code.label(), self.code.label());
        self.lookup_all(range, entry, false)?;
        self.code.tbz(true, t0, 0, mid);
        self.code.emit(asm::add_reg(t0, t1, t0));
        self.code.emit(asm::br(t0));
        self.code.bind(mid);
        self.code.b(self.shared.mid);
        self.missed_all(range, entry);
        self.code.emit(asm::stp(asm::Index::Pre, 30, asm::ZR, asm::SP, -16));
        self.call_helper(Helper::Fallback, Via::Call);
        self.code.emit(asm::ldp(asm::Index::Post, 30, t1, asm::SP, 16));
        // Whether that is where the caller expects is not known here: say it is not.
        self.code.emit(asm::movz(t1, 1, 0));
        self.code.emit(asm::RET);

        // From code with a frame, as the same does for a function that has one.
        self.code.bind(entries.framed_jump);
        let (range, entry, mid, nested, exit) = (self.code.label(), self.code.label(), self.code.label(), self.code.label(), self.code.label());
        self.lookup_all(range, entry, false)?;
        self.code.tbz(true, t0, 0, mid);
        self.code.emit(asm::add_reg(t0, t1, t0));
        self.code.emit(asm::ldr(t1, asm::SP, 8));
        self.code.emit(asm::eor_reg(t1, t1, link));
        self.code.cbz(true, true, t1, nested);
        self.code.emit(asm::ldp(asm::Index::Post, 30, t1, asm::SP, 16));
        self.code.emit(asm::br(t0));
        self.code.bind(nested);
        self.code.emit(asm::blr(t0));
        self.code.b(exit);
        self.code.bind(mid);
        self.code.emit(asm::add_reg(t0, t1, t0));
        self.code.emit(asm::sub_imm(t0, t0, 1, false));
        self.code.emit(asm::br(t0));
        self.missed_all(range, entry);
        self.call_helper(Helper::Fallback, Via::Call);
        self.code.bind(exit);
        self.code.emit(asm::ldp(asm::Index::Post, 30, t1, asm::SP, 16));
        self.code.emit(asm::eor_reg(t1, t1, t0));
        self.code.emit(asm::RET);

        // A call, as `Emit::call` makes one through a register: the caller set the link
        // register, and the host's is the way back to it.
        self.code.bind(entries.call);
        let (range, entry, mid) = (self.code.label(), self.code.label(), self.code.label());
        self.lookup_all(range, entry, false)?;
        self.code.tbz(true, t0, 0, mid);
        self.code.emit(asm::add_reg(t0, t1, t0));
        self.code.emit(asm::br(t0));
        self.code.bind(mid);
        self.code.b(self.shared.mid);
        self.missed_all(range, entry);
        self.code.b(self.shared.call_out);
        Some(())
    }

    /// Multi-span dispatch for a linked module: entered from a function's miss stub when an
    /// indirect jump or call missed the function's home span. Searches all spans of this
    /// module first, then consults the code directory (`far`) on range miss, or falls back.
    pub(super) fn multi_far_ways(&mut self) -> Option<()> {
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        let link = self.regs.link();

        self.code.bind(self.shared.multi_jump);
        let (range, entry, mid, nofar) = (self.code.label(), self.code.label(), self.code.label(), self.code.label());
        self.lookup_all(range, entry, false)?;
        self.code.tbz(true, t0, 0, mid);
        self.code.emit(asm::add_reg(t0, t1, t0));
        self.code.emit(asm::br(t0));
        self.code.bind(mid);
        self.code.b(self.shared.mid);
        self.code.bind(entry);
        self.code.emit(asm::ldur(t0, 29, slot::offset(slot::ARG)));
        self.code.b(nofar);
        self.code.bind(range);
        self.code.emit(asm::ldur(t0, 29, slot::offset(slot::ARG)));
        self.far(From::Jump, nofar);
        self.code.bind(nofar);
        self.code.emit(asm::stp(asm::Index::Pre, 30, asm::ZR, asm::SP, -16));
        self.call_helper(Helper::Fallback, Via::Call);
        self.code.emit(asm::ldp(asm::Index::Post, 30, t1, asm::SP, 16));
        self.code.emit(asm::movz(t1, 1, 0));
        self.code.emit(asm::RET);

        self.code.bind(self.shared.multi_framed_jump);
        let (range, entry, mid, nested, nofar, exit) =
            (self.code.label(), self.code.label(), self.code.label(), self.code.label(), self.code.label(), self.code.label());
        self.lookup_all(range, entry, false)?;
        self.code.tbz(true, t0, 0, mid);
        self.code.emit(asm::add_reg(t0, t1, t0));
        self.code.emit(asm::ldr(t1, asm::SP, 8));
        self.code.emit(asm::eor_reg(t1, t1, link));
        self.code.cbz(true, true, t1, nested);
        self.code.emit(asm::ldp(asm::Index::Post, 30, t1, asm::SP, 16));
        self.code.emit(asm::br(t0));
        self.code.bind(nested);
        self.code.emit(asm::blr(t0));
        self.code.b(exit);
        self.code.bind(mid);
        self.code.emit(asm::add_reg(t0, t1, t0));
        self.code.emit(asm::sub_imm(t0, t0, 1, false));
        self.code.emit(asm::br(t0));
        self.code.bind(entry);
        self.code.emit(asm::ldur(t0, 29, slot::offset(slot::ARG)));
        self.code.b(nofar);
        self.code.bind(range);
        self.code.emit(asm::ldur(t0, 29, slot::offset(slot::ARG)));
        self.far(From::FramedJump, nofar);
        self.code.bind(nofar);
        self.call_helper(Helper::Fallback, Via::Call);
        self.code.bind(exit);
        self.code.emit(asm::ldp(asm::Index::Post, 30, t1, asm::SP, 16));
        self.code.emit(asm::eor_reg(t1, t1, t0));
        self.code.emit(asm::RET);

        self.code.bind(self.shared.multi_call);
        let (range, entry, mid, nofar, done) =
            (self.code.label(), self.code.label(), self.code.label(), self.code.label(), self.code.label());
        self.lookup_all(range, entry, false)?;
        self.code.tbz(true, t0, 0, mid);
        self.code.emit(asm::add_reg(t0, t1, t0));
        self.code.emit(asm::br(t0));
        self.code.bind(mid);
        self.code.b(self.shared.mid);
        self.code.bind(entry);
        self.code.emit(asm::ldur(t0, 29, slot::offset(slot::ARG)));
        self.code.b(self.shared.call_out);
        self.code.bind(range);
        self.code.emit(asm::ldur(t0, 29, slot::offset(slot::ARG)));
        self.code.emit(asm::stp(asm::Index::Pre, 30, link, asm::SP, -16));
        self.far(From::Call, nofar);
        self.code.b(done);
        self.code.bind(nofar);
        self.call_helper(Helper::Fallback, Via::Call);
        self.code.bind(done);
        self.code.emit(asm::ldp(asm::Index::Post, 30, t1, asm::SP, 16));
        self.code.emit(asm::eor_reg(t1, t1, t0));
        self.code.emit(asm::RET);
        Some(())
    }
}

/// log2 of the bytes a slot of the code directory stands for.
const SLOT_SHIFT: u8 = crate::tables::DIRECTORY_SHIFT as u8;

/// Code of a module of a process of several that has nothing of the program
/// (`table::nothing`): the header the other modules' code comes in at, and behind each of
/// its ways in compiled code, as code of its own that had no entry would go to it.
pub(super) fn nothing(regs: &Regs) -> Blob {
    let (t0, t1) = (regs.t0, regs.t1);
    let mut code = Code::default();
    let (entry, jump, framed_jump, call, helpers) = (code.label(), code.label(), code.label(), code.label(), code.label());
    for label in [entry, jump, framed_jump, call] {
        code.b(label);
    }
    code.bind(helpers);
    for helper in HELPER_ORDER {
        code.tail(Callee::Thunk(helper));
    }
    let fallback = |code: &mut Code, last: u32| {
        code.emit(asm::ldur(t1, 29, slot::offset(slot::HELPERS)));
        code.emit(asm::add_imm(t1, t1, stub(Helper::Fallback) as u16, false));
        code.emit(last);
    };
    code.bind(entry);
    code.near(t1, helpers);
    code.emit(asm::stur(t1, 29, slot::offset(slot::HELPERS)));
    fallback(&mut code, asm::br(t1));
    // As `Emit::ways_in` misses.
    code.bind(jump);
    code.emit(asm::stp(asm::Index::Pre, 30, asm::ZR, asm::SP, -16));
    fallback(&mut code, asm::blr(t1));
    code.emit(asm::ldp(asm::Index::Post, 30, t1, asm::SP, 16));
    code.emit(asm::movz(t1, 1, 0));
    code.emit(asm::RET);
    code.bind(framed_jump);
    fallback(&mut code, asm::blr(t1));
    code.emit(asm::ldp(asm::Index::Post, 30, t1, asm::SP, 16));
    code.emit(asm::eor_reg(t1, t1, t0));
    code.emit(asm::RET);
    code.bind(call);
    code.emit(asm::stp(asm::Index::Pre, 30, regs.link(), asm::SP, -16));
    code.b(framed_jump);
    code.finish().unwrap_or_default()
}

