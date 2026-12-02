//! The state of one RV64 hart in user mode.

/// Registers of the interpreted code, and where that code may be.
///
/// Addresses below `code_base` are not RISC-V code: a guest function pointer with such a
/// value names something else (a WebAssembly table entry, `docs/arch.md` §8.2). The
/// interpreter stops when control goes there instead of fetching from it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cpu {
    x: [u64; 32],
    pc: u64,
    instret: u64,
    code_base: u64,
    /// What the last `lr` reserved, until an `sc` or a drop (`interp::atomic`).
    reservation: Option<Reservation>,
}

/// The address an `lr` read and the value it read there, sign-extended to 64 bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Reservation {
    pub addr: u64,
    pub value: u64,
}

impl Cpu {
    /// A hart with every register zero. Pass 0 as `code_base` when every address is code.
    pub const fn new(code_base: u64) -> Self {
        Self { x: [0; 32], pc: 0, instret: 0, code_base, reservation: None }
    }

    /// Integer register `x<reg>`; `x0` reads as zero.
    pub fn x(&self, reg: u8) -> u64 {
        self.x.get(usize::from(reg & 31)).copied().unwrap_or(0)
    }

    /// Writes integer register `x<reg>`; a write to `x0` is dropped.
    pub fn set_x(&mut self, reg: u8, value: u64) {
        if reg & 31 == 0 {
            return;
        }
        if let Some(slot) = self.x.get_mut(usize::from(reg & 31)) {
            *slot = value;
        }
    }

    /// The address of the next instruction to execute.
    pub const fn pc(&self) -> u64 {
        self.pc
    }

    pub fn set_pc(&mut self, pc: u64) {
        self.pc = pc;
    }

    /// Instructions executed to completion since the hart was created.
    pub const fn instret(&self) -> u64 {
        self.instret
    }

    pub const fn code_base(&self) -> u64 {
        self.code_base
    }

    pub(crate) fn reserve(&mut self, addr: u64, value: u64) {
        self.reservation = Some(Reservation { addr, value });
    }

    /// Removes the reservation and returns what it was.
    pub(crate) fn take_reservation(&mut self) -> Option<Reservation> {
        self.reservation.take()
    }

    /// Forgets the reservation, so that the next `sc` fails unless an `lr` comes first.
    pub(crate) fn drop_reservation(&mut self) {
        self.reservation = None;
    }

    /// Moves past an instruction that completed.
    pub(crate) fn retire(&mut self, next_pc: u64) {
        self.pc = next_pc;
        self.instret = self.instret.wrapping_add(1);
    }
}
