//! Registers that change places for a loop (`emit::Region`).
//!
//! Outside a region every guest register is where the program has it (`Emit::canon`),
//! which is what everything outside this code relies on too: the thunks, compiled code,
//! another function. So the code keeps one rule: whatever goes out of a region gives the
//! borrowed registers back first, and whatever comes into one takes them. A block of a
//! region has two labels for that, one for its own region and one for everybody else,
//! which takes the registers and jumps to the first.

use wasmos_aarch64::encode::asm;

use super::emit::{Emit, Stub};
use super::plan::Loan;
use super::slot;

impl Emit<'_> {
    /// The region of the function being built that the block at `pc` is in.
    pub(super) fn region_of(&self, pc: u64) -> Option<usize> {
        self.f.regions.iter().position(|region| region.from <= pc && pc <= region.to)
    }

    /// From here on, builds code of `region`, or of none.
    pub(super) fn enter(&mut self, region: Option<usize>) {
        if self.f.region == region && region.is_none() && self.regs == self.canon {
            return;
        }
        self.f.region = region;
        self.regs = match region.and_then(|index| self.f.regions.get(index)) {
            Some(region) => region.regs.clone(),
            None => self.canon.clone(),
        };
    }

    fn loans(&self) -> Vec<Loan> {
        self.f.region.and_then(|index| self.f.regions.get(index)).map(|region| region.loans.clone()).unwrap_or_default()
    }

    /// Takes the host registers the region borrows: the guest register each belongs to
    /// waits in the frame, and one the program keeps in the frame is in it instead.
    pub(super) fn borrow(&mut self) {
        for loan in self.loans() {
            self.code.emit(asm::stur(loan.host, 29, slot::offset(slot::GUEST.saturating_add(loan.park))));
            self.code.emit(asm::ldur(loan.host, 29, slot::offset(slot::GUEST.saturating_add(loan.slot))));
        }
    }

    /// Gives them back.
    pub(super) fn give_back(&mut self) {
        for loan in self.loans() {
            self.code.emit(asm::stur(loan.host, 29, slot::offset(slot::GUEST.saturating_add(loan.slot))));
            self.code.emit(asm::ldur(loan.host, 29, slot::offset(slot::GUEST.saturating_add(loan.park))));
        }
    }

    /// Goes on in the block at `next`, which is the one that follows: from one region to
    /// another, the registers change places on the way.
    pub(super) fn cross(&mut self, next: u64) {
        let to = self.region_of(next);
        if to != self.f.region {
            self.give_back();
            self.enter(to);
            self.borrow();
        }
    }

    /// Code for after the function's blocks, built for the region this is and from the
    /// guest instruction this is.
    pub(super) fn later(&mut self, stub: Stub) {
        self.f.stubs.push_back((self.f.region, self.code.pc(), stub));
    }
}
