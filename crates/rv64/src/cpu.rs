//! The state of one RV64 hart in user mode.

use crate::vector::Vregs;

/// Registers of the interpreted code, and where that code may be.
///
/// Addresses below `code_base` are not RISC-V code: a guest function pointer with such a
/// value names something else (a WebAssembly table entry, `docs/arch.md` §8.2). The
/// interpreter stops when control goes there instead of fetching from it.
///
/// The layout is fixed (`repr(C)`), because code translated from hot regions
/// (`docs/arch.md` §8.13) reads and writes the registers in place: [`HartLayout`] says where.
#[derive(Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Cpu {
    x: [u64; 32],
    /// Float registers as raw bits; a single-precision value is NaN-boxed (`interp::float`).
    f: [u64; 32],
    /// `fcsr`: the accrued exception flags in bits 0..5, the rounding mode in bits 5..8.
    fcsr: u32,
    pc: u64,
    instret: u64,
    code_base: u64,
    /// What the last `lr` reserved, until an `sc` or a drop (`interp::atomic`).
    reservation: Option<Reservation>,
    /// The vector registers and CSRs.
    v: Vregs,
}

/// Where translated code finds a hart's registers, as byte offsets into [`Cpu`]. Register `n`
/// of a file is 8 bytes at the file's offset plus `8 * n`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HartLayout {
    pub x: usize,
    pub f: usize,
    /// 4 bytes.
    pub fcsr: usize,
    pub pc: usize,
    pub instret: usize,
}

impl Cpu {
    pub const LAYOUT: HartLayout = HartLayout {
        x: core::mem::offset_of!(Cpu, x),
        f: core::mem::offset_of!(Cpu, f),
        fcsr: core::mem::offset_of!(Cpu, fcsr),
        pc: core::mem::offset_of!(Cpu, pc),
        instret: core::mem::offset_of!(Cpu, instret),
    };
}

/// The bits of `fcsr` that exist: `fflags` (0..5) and `frm` (5..8).
pub(crate) const FCSR_MASK: u32 = 0xff;

/// The address an `lr` read and the value it read there, sign-extended to 64 bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Reservation {
    pub addr: u64,
    pub value: u64,
}

impl Cpu {
    /// A hart with every register zero and `vtype.vill` set. Pass 0 as `code_base` when every address is code.
    pub const fn new(code_base: u64) -> Self {
        Self { x: [0; 32], f: [0; 32], fcsr: 0, pc: 0, instret: 0, code_base, reservation: None, v: Vregs::new() }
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

    /// The raw bits of float register `f<reg>`.
    pub fn f(&self, reg: u8) -> u64 {
        self.f.get(usize::from(reg & 31)).copied().unwrap_or(0)
    }

    /// Writes the raw bits of float register `f<reg>`.
    pub fn set_f(&mut self, reg: u8, bits: u64) {
        if let Some(slot) = self.f.get_mut(usize::from(reg & 31)) {
            *slot = bits;
        }
    }

    /// The floating-point control and status register. Only its low 8 bits exist.
    pub const fn fcsr(&self) -> u32 {
        self.fcsr
    }

    /// Writes `fcsr`; bits above the low 8 are dropped, as on RISC-V.
    pub fn set_fcsr(&mut self, value: u32) {
        self.fcsr = value & FCSR_MASK;
    }

    /// The vector registers and CSRs.
    pub const fn vregs(&self) -> &Vregs {
        &self.v
    }

    pub fn vregs_mut(&mut self) -> &mut Vregs {
        &mut self.v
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

    /// Whether an `lr` made a reservation that is still there.
    pub(crate) const fn has_reservation(&self) -> bool {
        self.reservation.is_some()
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
