//! Which host register each guest register lives in.
//!
//! A guest register is in the host register of the same number wherever that is possible,
//! because then an instruction that uses it is copied as it is. Not every one can be: the
//! host's `sp`, `x29` and `x30` are the host's, `x18` is the platform's on some hosts, and
//! the code needs four registers of its own: the base of linear memory, the guest's stack
//! pointer, and two to compute in. So seven guest registers live in the frame instead,
//! the ones the program names least. The host's `x30` is never one to compute in: it holds
//! an address this code returns to, at every instruction.

use crate::decode::{Reg, RegSet, LR, SP};

/// Host registers a guest register can be in.
const POOL: [u8; 28] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28];
/// Guest registers that get a host register.
const IN_REGISTERS: usize = 24;
/// Guest registers that live in the frame.
pub const IN_FRAME: u8 = 7;

/// How often the code of a dynamically linked program and its C library names each
/// register, as `weigh` counts it: Alpine 3.22's BusyBox and musl, together. What a module of
/// such a process has in host registers is decided from it (`Regs::linked`). `x16` and
/// `x17` are counted above `x12`: they are what a call into a library goes through (the PLT),
/// which is few instructions of the code and runs at every such call.
const LINKED: [u64; 31] = [
    80_515_701, 39_100_744, 20_642_351, 10_523_377, 6_817_515, 4_427_280, 2_939_346, 2_212_412, 1_935_904, 1_204_149,
    951_332, 960_344, 1_003_647, 605_270, 470_414, 373_530, 1_100_000, 1_100_000, 155_806, 18_513_789, 11_512_111,
    8_534_450, 7_232_107, 6_064_921, 5_280_773, 4_961_176, 5_180_376, 4_514_656, 4_735_379, 820_312, 22_424_419,
];

/// Where a guest register is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Home {
    /// A host register.
    Reg(u8),
    /// The n-th register slot of the frame.
    Frame(u8),
    /// The stack pointer: a host register holds the host address of what it points at,
    /// so that an access through it is the guest's instruction and nothing else. Its value
    /// is that less where the memory is, and it is cut to the size of the address space
    /// whenever it is written (`memory`).
    Stack(u8),
    /// A read-mostly base pointer (such as Go's `g` register `x28`): a host register holds
    /// `mem + (guest & space)` with `0 <= guest < 2^address_bits` and zero drift, so any
    /// non-negative immediate access through it is a single instruction.
    Base(u8),
}

/// A host register a function has another guest register in than the program has: one
/// the function uses much and the program keeps in the frame, in place of one the function
/// uses little.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Loan {
    pub host: u8,
    /// The frame slot of the register that borrows it.
    pub slot: u8,
    /// The frame slot the register it belongs to waits in meanwhile.
    pub park: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Regs {
    /// For `x0`..`x30`, and the stack pointer last.
    home: [Home; 32],
    /// Holds the address of linear memory.
    pub mem: u8,
    /// Free between any two guest instructions.
    pub t0: u8,
    pub t1: u8,
}

impl Regs {
    /// From how often the program names each of `x0`..`x30`.
    pub fn assign(counts: &[u64; 31]) -> Self {
        Self::assign_with_base(counts, None)
    }

    /// Like [`Self::assign`], also keeping `base` (if any, `!= LR`) as [`Home::Base`].
    pub fn assign_with_base(counts: &[u64; 31], base: Option<Reg>) -> Self {
        let base = base.filter(|&r| r < LR);
        let mut order: Vec<u8> = (0..31).collect();
        // The link register first (and `base` right after): both stay in host registers.
        let used = |reg: u8| {
            if reg == LR {
                u64::MAX
            } else if base == Some(reg) {
                u64::MAX - 1
            } else {
                counts.get(usize::from(reg)).copied().unwrap_or(0)
            }
        };
        order.sort_by_key(|&reg| (std::cmp::Reverse(used(reg)), reg));
        let mut pool: Vec<u8> = POOL.to_vec();
        let mut home = [Home::Frame(0); 32];
        let mut set = |reg: u8, to: Home| {
            if let Some(slot) = home.get_mut(usize::from(reg)) {
                *slot = to;
            }
        };
        let (registers, frame) = order.split_at(IN_REGISTERS.min(order.len()));
        let mut moved = Vec::new();
        for &reg in registers {
            match pool.iter().position(|&host| host == reg) {
                Some(at) => {
                    pool.remove(at);
                    let place = if base == Some(reg) { Home::Base(reg) } else { Home::Reg(reg) };
                    set(reg, place);
                }
                None => moved.push(reg),
            }
        }
        // What is left of the pool is as many registers as are still needed: the ones the
        // guest's `x18`, `x29` and `x30` did not find free, and the four of the code's own.
        let mut take = || if pool.is_empty() { 0 } else { pool.remove(0) };
        for reg in moved {
            let host = take();
            let place = if base == Some(reg) { Home::Base(host) } else { Home::Reg(host) };
            set(reg, place);
        }
        set(31, Home::Stack(take()));
        let (mem, t0, t1) = (take(), take(), take());
        for (slot, &reg) in frame.iter().enumerate() {
            set(reg, Home::Frame(slot as u8));
        }
        Self { home, mem, t0, t1 }
    }

    /// The plan of every module of a process of several (`far`): one for all of them, so
    /// that code of one goes to another's with the registers where they are.
    pub fn linked() -> Self {
        Self::assign(&LINKED)
    }

    /// Where a function has the registers that names each `uses` times, if a register in
    /// another place than here costs it `crossing`: the registers of the frame it uses
    /// most borrow the host registers of the ones it uses least, as long as that is worth
    /// more than it costs.
    pub fn lend(&self, uses: &[u64; 31], crossing: u64) -> (Self, Vec<Loan>) {
        self.lend_with(uses, crossing, 0)
    }

    /// Like [`Self::lend`], while also keeping every general register in `pin` (`x0`..`x29`)
    /// in a host register: frame-resident registers in `pin` are borrowed regardless of
    /// `crossing`, and host-resident registers in `pin` are never parked. If fewer unpinned
    /// host registers exist than frame registers in `pin`, falls back to unpinned lending.
    pub fn lend_with(&self, uses: &[u64; 31], crossing: u64, pin: RegSet) -> (Self, Vec<Loan>) {
        let used = |reg: Reg| uses.get(usize::from(reg)).copied().unwrap_or(0);
        let must: Vec<(Reg, u8)> = self.framed(pin).collect();
        let mut lenders: Vec<(Reg, u8)> = (0..LR)
            .filter(|&reg| crate::decode::xbit(reg) & pin == 0)
            .filter_map(|reg| Some((reg, self.host(reg)?)))
            .collect();
        if lenders.len() < must.len() {
            return if pin == 0 { (self.clone(), Vec::new()) } else { self.lend_with(uses, crossing, 0) };
        }
        lenders.sort_by_key(|&(reg, _)| (used(reg), std::cmp::Reverse(reg)));
        let mut optional: Vec<(Reg, u8)> = self.framed(RegSet::MAX & !pin).collect();
        optional.sort_by_key(|&(reg, _)| (std::cmp::Reverse(used(reg)), reg));

        let mut local = self.clone();
        let mut loans = Vec::new();
        let mut lend_one = |borrower: Reg, slot: u8, lender: Reg, host: u8| {
            let park = IN_FRAME.saturating_add(loans.len() as u8);
            for (reg, home) in [(borrower, Home::Reg(host)), (lender, Home::Frame(park))] {
                if let Some(place) = local.home.get_mut(usize::from(reg)) {
                    *place = home;
                }
            }
            loans.push(Loan { host, slot, park });
        };
        let mut lender_iter = lenders.into_iter();
        for (borrower, slot) in must {
            if let Some((lender, host)) = lender_iter.next() {
                lend_one(borrower, slot, lender, host);
            }
        }
        for ((borrower, slot), (lender, host)) in optional.into_iter().zip(lender_iter) {
            if used(borrower) <= used(lender).saturating_add(crossing) {
                break;
            }
            lend_one(borrower, slot, lender, host);
        }
        (local, loans)
    }

    /// Reconstructs a [`Regs`] from serialized parts (`native::meta`).
    #[must_use]
    pub const fn from_parts(home: [Home; 32], mem: u8, t0: u8, t1: u8) -> Self {
        Self { home, mem, t0, t1 }
    }

    /// Returns a copy of this canonical plan with borrowing-loop `loans` applied.
    #[must_use]
    pub fn apply_loans(&self, loans: &[Loan]) -> Self {
        let mut local = self.clone();
        for loan in loans {
            for reg in 0..31_u8 {
                match self.home(reg) {
                    Home::Frame(slot) if slot == loan.slot => {
                        if let Some(place) = local.home.get_mut(usize::from(reg)) {
                            *place = Home::Reg(loan.host);
                        }
                    }
                    Home::Reg(host) if host == loan.host => {
                        if let Some(place) = local.home.get_mut(usize::from(reg)) {
                            *place = Home::Frame(loan.park);
                        }
                    }
                    _ => {}
                }
            }
        }
        local
    }

    pub fn home(&self, reg: Reg) -> Home {
        let index = if reg == SP { 31 } else { usize::from(reg) };
        self.home.get(index).copied().unwrap_or(Home::Frame(0))
    }

    /// The host register the guest's link register is in.
    pub fn link(&self) -> u8 {
        self.host(LR).unwrap_or(self.t1)
    }

    /// The host register `reg` is in, if its value is in one.
    pub fn host(&self, reg: Reg) -> Option<u8> {
        match self.home(reg) {
            Home::Reg(host) => Some(host),
            Home::Frame(_) | Home::Stack(_) | Home::Base(_) => None,
        }
    }

    /// The `(guest_reg, host_reg)` kept as [`Home::Base`], if any.
    pub fn base(&self) -> Option<(Reg, u8)> {
        (0..31_u8).find_map(|reg| match self.home(reg) {
            Home::Base(host) => Some((reg, host)),
            _ => None,
        })
    }

    /// Whether `reg` is kept as [`Home::Base`].
    pub fn is_base(&self, reg: Reg) -> bool {
        matches!(self.home(reg), Home::Base(_))
    }

    /// The host register with the host address of the stack.
    pub fn stack(&self) -> u8 {
        match self.home(SP) {
            Home::Reg(host) | Home::Stack(host) | Home::Base(host) => host,
            Home::Frame(_) => self.t0,
        }
    }

    /// Whether every general register of `set` is in the host register of its own number.
    pub fn untouched(&self, set: RegSet) -> bool {
        (0..=SP).filter(|&reg| reg != 31).all(|reg| crate::decode::xbit(reg) & set == 0 || self.home(reg) == Home::Reg(reg))
    }

    /// The guest registers that live in the frame among `set`.
    pub fn framed(&self, set: RegSet) -> impl Iterator<Item = (Reg, u8)> + '_ {
        (0..31_u8).filter_map(move |reg| match self.home(reg) {
            Home::Frame(slot) if crate::decode::xbit(reg) & set != 0 => Some((reg, slot)),
            _ => None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_register_has_one_place() {
        let mut counts = [0_u64; 31];
        for (reg, count) in counts.iter_mut().enumerate() {
            *count = 1000 - reg as u64;
        }
        // A program that hardly names x3 and x4 but uses its frame and link registers.
        counts[3] = 0;
        counts[4] = 0;
        counts[29] = 5000;
        counts[30] = 5000;
        let regs = Regs::assign(&counts);
        let mut hosts = vec![regs.mem, regs.t0, regs.t1];
        let mut slots = Vec::new();
        for reg in (0..31).chain([SP]) {
            match regs.home(reg) {
                Home::Reg(host) | Home::Stack(host) | Home::Base(host) => hosts.push(host),
                Home::Frame(slot) => slots.push(slot),
            }
        }
        assert_eq!(regs.home(SP), Home::Stack(regs.stack()));
        assert_eq!(regs.host(SP), None);
        hosts.sort_unstable();
        assert_eq!(hosts, POOL.to_vec());
        slots.sort_unstable();
        assert_eq!(slots, (0..IN_FRAME).collect::<Vec<_>>());
        assert_eq!(regs.home(0), Home::Reg(0));
        assert_eq!(regs.home(3), Home::Frame(5));
        assert!(matches!(regs.home(30), Home::Reg(host) if host != 30));
        assert!(regs.untouched(crate::decode::xbit(0) | crate::decode::xbit(1)));
        assert!(!regs.untouched(crate::decode::xbit(30)));
        assert!(!regs.untouched(crate::decode::xbit(SP)));
    }

    #[test]
    fn a_function_borrows_what_is_worth_it() {
        let mut counts = [1000_u64; 31];
        for count in counts.iter_mut().take(10).skip(3) {
            *count = 0;
        }
        let regs = Regs::assign(&counts);
        assert!(regs.host(3).is_none() && regs.host(9).is_none());
        // A function that computes with x3 and x4 and never names x27 and x28.
        let mut uses = [50_u64; 31];
        (uses[3], uses[4], uses[5], uses[27], uses[28]) = (900, 800, 60, 0, 0);
        let (local, loans) = regs.lend(&uses, 100);
        assert_eq!(loans.len(), 2);
        assert_eq!((local.host(3), local.host(4)), (regs.host(28), regs.host(27)));
        assert_eq!((local.home(28), local.home(27)), (Home::Frame(IN_FRAME), Home::Frame(IN_FRAME + 1)));
        assert_eq!(local.home(5), regs.home(5));
        assert_eq!((local.mem, local.t0, local.t1, local.stack()), (regs.mem, regs.t0, regs.t1, regs.stack()));
        // Nothing where leaving the function costs more than the frame does.
        assert_eq!(regs.lend(&uses, 1000), (regs.clone(), Vec::new()));
        // Pinning a frame register borrows it regardless of crossing, and never parks a
        // pinned host register.
        let pin = crate::decode::xbit(3) | crate::decode::xbit(28);
        let (pinned, pinned_loans) = regs.lend_with(&uses, u64::MAX, pin);
        assert_eq!(pinned_loans.len(), 1);
        assert!(pinned.host(3).is_some() && pinned.host(28).is_some());
        assert_eq!(pinned.host(3), regs.host(27));
    }
}

