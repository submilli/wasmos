//! A64 instruction decoder: the ARMv8.0-A base set, the scalar floating-point instructions,
//! the exclusive and LSE atomics, CRC32, and Advanced SIMD.
//!
//! This is the instruction set of the kernel for AArch64 code, translated ahead of time and
//! interpreted alike. Whatever is not decoded here is [`Op::Illegal`] to both.
//!
//! Register fields are resolved here: encoding 31 is the zero register in some instructions
//! and the stack pointer in others, and a decoded [`Inst`] says which ([`ZR`], [`SP`]).
//! Advanced SIMD instructions decode to five operations that say only which general
//! registers they use; the instruction word stays in [`Inst::word`], and the SIMD unit
//! (`crate::simd`) takes the rest apart.

mod branch;
mod dpimm;
mod dpreg;
mod fp;
mod ldst;
mod regs;
pub mod sysreg;
#[cfg(test)]
mod tests;

pub use regs::{cond_holds, vbit, xbit, RegSet, FLAGS, SVC_DEFS, SVC_USES};

/// A general register as decoded: 0..=30 are `x0`..`x30`, [`ZR`] reads as zero and ignores
/// writes, [`SP`] is the stack pointer.
pub type Reg = u8;
pub const LR: Reg = 30;
pub const ZR: Reg = 31;
pub const SP: Reg = 32;

/// Register 31 of an encoding where it names the stack pointer.
const fn or_sp(reg: u32) -> Reg {
    if reg & 31 == 31 { SP } else { (reg & 31) as Reg }
}

/// Register 31 of an encoding where it names the zero register.
const fn or_zr(reg: u32) -> Reg {
    (reg & 31) as Reg
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[rustfmt::skip]
pub enum Op {
    // Arithmetic and logic. The second operand is `Inst::mode`: an immediate, a shifted
    // register or an extended register. `Inst::sf` selects the 64-bit form throughout.
    Add, Adds, Sub, Subs,
    Adc, Adcs, Sbc, Sbcs,
    And, Ands, Orr, Eor, Bic, Bics, Orn, Eon,
    /// `rd = imm` (`movz`, `movn`).
    MovImm,
    /// Inserts the 16 bits of `imm` at bit `amount`.
    Movk,
    /// Bitfield moves: `amount` is `immr`, `flags` is `imms`.
    Sbfm, Bfm, Ubfm,
    /// `rd = (rn:rm) >> amount`.
    Extr,
    /// `rd = pc + imm`.
    Adr,
    /// `rd = (pc & !0xfff) + imm`.
    Adrp,
    Lslv, Lsrv, Asrv, Rorv, Udiv, Sdiv,
    /// `rd = ra + rn * rm`, `rd = ra - rn * rm`.
    Madd, Msub,
    /// The same with 32-bit `rn` and `rm`, sign- or zero-extended, and a 64-bit result.
    Smaddl, Smsubl, Umaddl, Umsubl,
    Smulh, Umulh,
    Rbit, Rev16, Rev32, Rev, Clz, Cls,
    Csel, Csinc, Csinv, Csneg,
    /// Conditional compare: `Inst::flags` is the NZCV taken when `cond` fails. The second
    /// operand is `imm` (`Mode::Imm`) or `rm`.
    Ccmn, Ccmp,
    /// `size` is log2 of the bytes of `rm` taken in.
    Crc32, Crc32c,

    // Control flow. A target is `pc + imm`.
    B, Bl,
    Bcond,
    /// Tests `rd`.
    Cbz, Cbnz,
    /// Tests bit `amount` of `rd`.
    Tbz, Tbnz,
    Br, Blr, Ret,
    Svc, Brk,

    // System.
    Nop,
    Clrex,
    Dmb, Dsb,
    /// `rd = sysreg`, `sysreg = rd`: `imm` is the register's encoding (`sysreg`).
    Mrs, Msr,
    /// `dc zva`: zeroes the 64-byte block that contains the address in `rd`.
    DcZva,
    /// `ic ivau`: the code at the address in `rd` changed.
    IcIvau,

    // Loads and stores of general registers. `size` is log2 of the bytes accessed; the
    // address is `rn` with `Inst::mode`.
    /// Zero-extending load.
    Ldr,
    /// Sign-extending load, to 64 bits if `sf` and to 32 otherwise.
    Ldrs,
    Str,
    /// Pairs: `rd` and `ra`, each `1 << size` bytes.
    Ldp, Ldpsw, Stp,
    // Loads and stores of SIMD and floating-point registers; `size` 0..=4 is B, H, S, D, Q.
    LdrV, StrV, LdpV, StpV,

    // Atomics. `rd` is `Rt`, `rm` is `Rt2`, `ra` is `Rs`.
    Ldar, Stlr,
    Ldxr, Stxr, Ldxp, Stxp,
    Cas, Casp,
    Swp, Ldadd, Ldclr, Ldeor, Ldset, Ldsmax, Ldsmin, Ldumax, Ldumin,

    // Scalar floating point. `size` is 2 for single and 3 for double precision.
    Fmov, Fabs, Fneg, Fsqrt,
    /// Converts from precision `size` to precision `flags` (1 is half).
    Fcvt,
    /// Rounds to an integral value; `flags` is a [`Rounding`].
    Frint,
    Fadd, Fsub, Fmul, Fdiv, Fnmul, Fmax, Fmin, Fmaxnm, Fminnm,
    Fmadd, Fmsub, Fnmadd, Fnmsub,
    /// Compares `rn` with `rm`, or with zero (`Mode::Imm`).
    Fcmp,
    Fccmp,
    Fcsel,
    /// `rd = imm`, the value's bits.
    FmovImm,
    /// Integer `rn` to floating point, `amount` fraction bits.
    Scvtf, Ucvtf,
    /// Floating point `rn` to integer `rd`, rounding by `flags` (a [`Rounding`]), with
    /// `amount` fraction bits.
    Fcvts, Fcvtu,
    /// Bits of float register `rn` to `rd`; `flags` 1 takes the upper half of the vector.
    FmovToInt,
    FmovFromInt,

    // Advanced SIMD: `Inst::word` holds the instruction, which `simd` takes apart.
    /// Uses vector registers only.
    SimdV,
    /// Reads general register `rn`.
    SimdFromX,
    /// Writes general register `rd`.
    SimdToX,
    /// Reads memory at `rn`; `Mode::Post` adds `imm`, or `rm` if it is not [`ZR`], to it.
    SimdLoad,
    SimdStore,

    Illegal,
}

/// The form of an instruction's second operand, or of a load or store's address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// `imm`. For a load or store: the address is `rn + imm`.
    Imm,
    /// `rm`, shifted by `amount` in the way `shift` says ([`Shift`]).
    Shifted,
    /// `rm`, extended as `shift` says ([`Extend`]) and shifted left by `amount`. For a load
    /// or store: the address is `rn` plus that.
    Extended,
    /// The address is `rn + imm`, which is written back to `rn`.
    Pre,
    /// The address is `rn`; `rn + imm` is written back afterwards.
    Post,
    /// The address is `pc + imm`.
    Literal,
}

/// `Inst::shift` under [`Mode::Shifted`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Shift {
    Lsl = 0,
    Lsr = 1,
    Asr = 2,
    Ror = 3,
}

impl Shift {
    #[must_use]
    pub const fn of(bits: u8) -> Self {
        match bits & 3 {
            0 => Self::Lsl,
            1 => Self::Lsr,
            2 => Self::Asr,
            _ => Self::Ror,
        }
    }
}

/// `Inst::shift` under [`Mode::Extended`]: the low three bits are the encoding's `option`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Extend {
    Uxtb = 0,
    Uxth = 1,
    Uxtw = 2,
    Uxtx = 3,
    Sxtb = 4,
    Sxth = 5,
    Sxtw = 6,
    Sxtx = 7,
}

impl Extend {
    #[must_use]
    pub const fn of(bits: u8) -> Self {
        match bits & 7 {
            0 => Self::Uxtb,
            1 => Self::Uxth,
            2 => Self::Uxtw,
            3 => Self::Uxtx,
            4 => Self::Sxtb,
            5 => Self::Sxth,
            6 => Self::Sxtw,
            _ => Self::Sxtx,
        }
    }

    /// `value` extended from the width this names to 64 bits.
    #[must_use]
    pub const fn apply(self, value: u64) -> u64 {
        match self {
            Self::Uxtb => value & 0xff,
            Self::Uxth => value & 0xffff,
            Self::Uxtw => value & 0xffff_ffff,
            Self::Uxtx | Self::Sxtx => value,
            Self::Sxtb => value as u8 as i8 as i64 as u64,
            Self::Sxth => value as u16 as i16 as i64 as u64,
            Self::Sxtw => value as u32 as i32 as i64 as u64,
        }
    }
}

/// How a conversion to an integer or to an integral value rounds (`Inst::flags`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Rounding {
    /// To nearest, ties to even.
    Nearest = 0,
    /// Towards plus infinity.
    Up = 1,
    /// Towards minus infinity.
    Down = 2,
    /// Towards zero.
    Zero = 3,
    /// To nearest, ties away from zero.
    Away = 4,
    /// By the mode in `FPCR`, which is always to nearest here (`docs/abi.md` §18.9).
    Current = 5,
}

impl Rounding {
    #[must_use]
    pub const fn of(bits: u8) -> Self {
        match bits {
            0 => Self::Nearest,
            1 => Self::Up,
            2 => Self::Down,
            3 => Self::Zero,
            4 => Self::Away,
            _ => Self::Current,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inst {
    pub op: Op,
    pub rd: Reg,
    pub rn: Reg,
    pub rm: Reg,
    pub ra: Reg,
    pub imm: i64,
    /// The 64-bit form of an integer instruction.
    pub sf: bool,
    pub mode: Mode,
    /// A [`Shift`] or an [`Extend`], by `mode`.
    pub shift: u8,
    pub amount: u8,
    pub cond: u8,
    pub flags: u8,
    pub size: u8,
    /// The instruction as encoded.
    pub word: u32,
}

impl Inst {
    const fn new(op: Op, word: u32) -> Self {
        Self {
            op,
            rd: ZR,
            rn: ZR,
            rm: ZR,
            ra: ZR,
            imm: 0,
            sf: (word >> 31) != 0,
            mode: Mode::Imm,
            shift: 0,
            amount: 0,
            cond: 0,
            flags: 0,
            size: 0,
            word,
        }
    }

    const fn illegal(word: u32) -> Self {
        Self::new(Op::Illegal, word)
    }
}

/// Bits `lo..lo + len` of `word`.
const fn bits(word: u32, lo: u32, len: u32) -> u32 {
    word.wrapping_shr(lo) & !u32::MAX.wrapping_shl(len)
}

/// Sign-extends the low `width` bits of `value`.
const fn sext(value: u32, width: u32) -> i64 {
    let shift = 64_u32.saturating_sub(width);
    (value as i64).wrapping_shl(shift).wrapping_shr(shift)
}

/// Every A64 instruction is four bytes.
pub const INST_BYTES: u64 = 4;

/// Decodes the instruction word `word`.
#[must_use]
pub fn decode_word(word: u32) -> Inst {
    match bits(word, 25, 4) {
        0b1000 | 0b1001 => dpimm::decode(word),
        0b1010 | 0b1011 => branch::decode(word),
        0b0100 | 0b0110 | 0b1100 | 0b1110 => ldst::decode(word),
        0b0101 | 0b1101 => dpreg::decode(word),
        0b0111 | 0b1111 => fp::decode(word),
        _ => Inst::illegal(word),
    }
}

/// Decodes the instruction at the start of `bytes`. `None` means fewer than four bytes.
#[must_use]
pub fn decode(bytes: &[u8]) -> Option<Inst> {
    bytes.first_chunk::<4>().map(|word| decode_word(u32::from_le_bytes(*word)))
}
