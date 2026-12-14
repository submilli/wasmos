//! The state of one AArch64 thread at EL0.

use crate::decode::sysreg::{FPCR_MASK, FPSR_MASK, NZCV_MASK};
use crate::decode::{Reg, SP, ZR};
use crate::simd::Vregs;

/// The registers of the executed code, and where that code may be.
///
/// Addresses below `code_base` are not AArch64 code: the executor stops when control goes
/// there instead of fetching from it.
///
/// The layout is fixed (`repr(C)`), because code translated from hot regions
/// (`docs/arch.md` §8.16) reads and writes the registers in place: [`HartLayout`] says where.
#[derive(Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Cpu {
    x: [u64; 31],
    sp: u64,
    pc: u64,
    /// The condition flags, in bits 31..28 as in `PSTATE`.
    nzcv: u32,
    fpcr: u32,
    fpsr: u32,
    /// `TPIDR_EL0`: the thread pointer.
    tpidr: u64,
    v: Vregs,
    instret: u64,
    code_base: u64,
    /// What the last exclusive load reserved, until an exclusive store or a drop.
    reservation: Option<Reservation>,
}

/// Where translated code finds a thread's registers, as byte offsets into [`Cpu`]. General
/// register `n` is 8 bytes at `x + 8 * n`, and SIMD register `n` is 16 little-endian bytes at
/// `v + 16 * n`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HartLayout {
    pub x: usize,
    pub sp: usize,
    pub pc: usize,
    /// 4 bytes: the flags in bits 31..28.
    pub nzcv: usize,
    /// 4 bytes.
    pub fpcr: usize,
    /// 4 bytes.
    pub fpsr: usize,
    pub tpidr: usize,
    pub v: usize,
    pub instret: usize,
}

/// The address an exclusive load read, how many bytes of each register, and what it read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Reservation {
    pub addr: u64,
    pub size: u8,
    pub pair: bool,
    pub value: [u64; 2],
}

impl Cpu {
    pub const LAYOUT: HartLayout = HartLayout {
        x: core::mem::offset_of!(Cpu, x),
        sp: core::mem::offset_of!(Cpu, sp),
        pc: core::mem::offset_of!(Cpu, pc),
        nzcv: core::mem::offset_of!(Cpu, nzcv),
        fpcr: core::mem::offset_of!(Cpu, fpcr),
        fpsr: core::mem::offset_of!(Cpu, fpsr),
        tpidr: core::mem::offset_of!(Cpu, tpidr),
        v: core::mem::offset_of!(Cpu, v),
        instret: core::mem::offset_of!(Cpu, instret),
    };

    /// A thread with every register zero. Pass 0 as `code_base` when every address is code.
    #[must_use]
    pub const fn new(code_base: u64) -> Self {
        Self {
            x: [0; 31],
            sp: 0,
            pc: 0,
            nzcv: 0,
            fpcr: 0,
            fpsr: 0,
            tpidr: 0,
            v: Vregs::new(),
            instret: 0,
            code_base,
            reservation: None,
        }
    }

    /// General register `reg` as decoded: [`ZR`] reads as zero, [`SP`] is the stack pointer.
    #[must_use]
    pub fn x(&self, reg: Reg) -> u64 {
        match reg {
            SP => self.sp,
            ZR => 0,
            _ => self.x.get(usize::from(reg)).copied().unwrap_or(0),
        }
    }

    /// Writes general register `reg`; a write to [`ZR`] is dropped.
    pub fn set_x(&mut self, reg: Reg, value: u64) {
        match reg {
            SP => self.sp = value,
            _ => {
                if let Some(slot) = self.x.get_mut(usize::from(reg)) {
                    *slot = value;
                }
            }
        }
    }

    /// The flags as NZCV in bits 3..0.
    #[must_use]
    pub const fn flags(&self) -> u8 {
        (self.nzcv >> 28) as u8
    }

    pub const fn set_flags(&mut self, nzcv: u8) {
        self.nzcv = (nzcv as u32 & 0xf) << 28;
    }

    /// The `NZCV` register: the flags in bits 31..28.
    #[must_use]
    pub const fn nzcv(&self) -> u64 {
        self.nzcv as u64
    }

    pub const fn set_nzcv(&mut self, value: u64) {
        self.nzcv = (value & NZCV_MASK) as u32;
    }

    #[must_use]
    pub const fn fpcr(&self) -> u64 {
        self.fpcr as u64
    }

    pub const fn set_fpcr(&mut self, value: u64) {
        self.fpcr = (value & FPCR_MASK) as u32;
    }

    #[must_use]
    pub const fn fpsr(&self) -> u64 {
        self.fpsr as u64
    }

    pub const fn set_fpsr(&mut self, value: u64) {
        self.fpsr = (value & FPSR_MASK) as u32;
    }

    #[must_use]
    pub const fn tpidr(&self) -> u64 {
        self.tpidr
    }

    pub const fn set_tpidr(&mut self, value: u64) {
        self.tpidr = value;
    }

    /// The SIMD and floating-point registers.
    #[must_use]
    pub const fn vregs(&self) -> &Vregs {
        &self.v
    }

    pub const fn vregs_mut(&mut self) -> &mut Vregs {
        &mut self.v
    }

    /// The address of the next instruction to execute.
    #[must_use]
    pub const fn pc(&self) -> u64 {
        self.pc
    }

    pub const fn set_pc(&mut self, pc: u64) {
        self.pc = pc;
    }

    /// Instructions executed to completion since the thread was created.
    #[must_use]
    pub const fn instret(&self) -> u64 {
        self.instret
    }

    #[must_use]
    pub const fn code_base(&self) -> u64 {
        self.code_base
    }

    pub(crate) const fn reserve(&mut self, reservation: Reservation) {
        self.reservation = Some(reservation);
    }

    /// Removes the reservation and returns what it was.
    pub(crate) const fn take_reservation(&mut self) -> Option<Reservation> {
        self.reservation.take()
    }

    /// Whether an exclusive load made a reservation that is still there.
    pub(crate) const fn has_reservation(&self) -> bool {
        self.reservation.is_some()
    }

    /// Forgets the reservation, so that the next exclusive store fails unless an exclusive
    /// load comes first.
    pub const fn drop_reservation(&mut self) {
        self.reservation = None;
    }

    /// Moves past an instruction that completed.
    pub(crate) const fn retire(&mut self, next_pc: u64) {
        self.pc = next_pc;
        self.instret = self.instret.wrapping_add(1);
    }
}
