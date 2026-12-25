//! Registers that change places for a loop (`emit::Region`).
//!
//! Outside a region every guest register is where the program has it (`Emit::canon`),
//! which is what everything outside this code relies on too: the thunks, compiled code,
//! another function. So the code keeps one rule: whatever goes out of a region gives the
//! borrowed registers back first, and whatever comes into one takes them. A block of a
//! region has two labels for that, one for its own region and one for everybody else,
//! which takes the registers and jumps to the first.

use wasmos_aarch64::encode::asm;

use super::emit::{Emit, Region, Stub};
use super::plan::{Loan, Regs};
use super::slot;
use super::weigh::Weight;
use super::window::Windows;
use crate::program::Block;

/// The loops and exclusive windows of a function that get registers of their own.
pub(super) fn regions(canon: &Regs, weight: &Weight, function: &[Block]) -> Vec<Region> {
    let windows = Windows::of(function);
    let mut regions = Vec::new();
    for found in &weight.loops {
        // Registers change places by way of the frame, which nothing between an exclusive
        // load and its store may touch: such a window is inside the loop or outside it.
        if windows.straddle(|block| found.from <= block && block <= found.to) {
            continue;
        }
        let pin = windows.needed_regs(function, |block| found.from <= block && block <= found.to);
        let (regs, loans) = canon.lend_with(&found.uses, found.crossing, pin);
        if !loans.is_empty() {
            regions.push(Region { from: found.from, to: found.to, regs, loans });
        }
    }
    // Exclusive windows outside those loops that touch a frame-resident register borrow a
    // host register across the window so the reservation is not spoiled by a frame access.
    let block_end = |start: u64| {
        function
            .iter()
            .find(|block| block.start == start)
            .and_then(|block| block.insts.last().map(|&(pc, _)| pc))
            .unwrap_or(start)
    };
    for group in windows.groups() {
        let (Some(&first), Some(&last)) = (group.first(), group.last()) else { continue };
        let (mut from, mut to) = (first, block_end(last));
        loop {
            let (prev_from, prev_to) = (from, to);
            for other in windows.groups() {
                if other.iter().any(|&block| from <= block && block <= to) {
                    if let (Some(&f), Some(&l)) = (other.first(), other.last()) {
                        from = from.min(f);
                        to = to.max(block_end(l));
                    }
                }
            }
            if (from, to) == (prev_from, prev_to) {
                break;
            }
        }
        if regions.iter().any(|region| region.from <= to && from <= region.to) {
            continue;
        }
        let pin = windows.needed_regs(function, |block| from <= block && block <= to);
        if canon.framed(pin).next().is_none() {
            continue;
        }
        let (regs, loans) = canon.lend_with(&weight.uses, u64::MAX, pin);
        if !loans.is_empty() {
            regions.push(Region { from, to, regs, loans });
        }
    }
    regions.sort_by_key(|region| region.from);
    regions
}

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
