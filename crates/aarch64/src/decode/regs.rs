//! Which registers an instruction reads and writes, for the translator's dataflow analysis.

use super::sysreg::SysReg;
use super::{Inst, Mode, Op, Reg, SP, ZR};

/// A set of registers: bit `n` is `x<n>` for `n` up to 30, bit 32 is `sp`, bit 33 the
/// condition flags, and bit `64 + n` is `v<n>`. The zero register is never a member.
pub type RegSet = u128;

/// The condition flags N, Z, C and V, as one member.
pub const FLAGS: RegSet = 1 << 33;

#[must_use]
pub const fn xbit(reg: Reg) -> RegSet {
    if reg == ZR || reg > SP { 0 } else { 1_u128.wrapping_shl(reg as u32) }
}

#[must_use]
pub const fn vbit(reg: u8) -> RegSet {
    1_u128.wrapping_shl(64 | (reg as u32 & 31))
}

/// Whether condition `cond` (`eq`, `ne`, ...: the four bits of an instruction) holds under
/// the flags `nzcv`: N, Z, C and V in bits 3..0.
#[must_use]
pub const fn cond_holds(cond: u8, nzcv: u8) -> bool {
    let (n, z, c, v) = (nzcv & 8 != 0, nzcv & 4 != 0, nzcv & 2 != 0, nzcv & 1 != 0);
    let base = match (cond >> 1) & 7 {
        0 => z,
        1 => c,
        2 => n,
        3 => v,
        4 => c && !z,
        5 => n == v,
        6 => n == v && !z,
        _ => true,
    };
    // The low bit inverts, except for `al` and its twin `nv`.
    if cond & 1 == 1 && (cond & 0xf) != 0xf { !base } else { base }
}

/// `svc` reads the system call number in `x8` and its arguments in `x0`..`x5`.
pub const SVC_USES: RegSet = 0x13f;
/// It writes its result to `x0`.
pub const SVC_DEFS: RegSet = 1;

impl Inst {
    /// The registers a load or store reads to form its address, and writes back.
    fn address(&self) -> (RegSet, RegSet) {
        match self.mode {
            Mode::Imm => (xbit(self.rn), 0),
            Mode::Shifted | Mode::Extended => (xbit(self.rn) | xbit(self.rm), 0),
            Mode::Pre | Mode::Post => (xbit(self.rn), xbit(self.rn)),
            Mode::Literal => (0, 0),
        }
    }

    /// The registers the second operand of an arithmetic instruction reads.
    fn operand(&self) -> RegSet {
        match self.mode {
            Mode::Shifted | Mode::Extended => xbit(self.rm),
            Mode::Imm | Mode::Pre | Mode::Post | Mode::Literal => 0,
        }
    }

    /// Registers the instruction reads and writes.
    #[must_use]
    #[rustfmt::skip]
    pub fn uses_defs(&self) -> (RegSet, RegSet) {
        use Op::*;
        let (rd, rn, rm, ra) = (xbit(self.rd), xbit(self.rn), xbit(self.rm), xbit(self.ra));
        let (vd, vn, vm, va) = (vbit(self.rd), vbit(self.rn), vbit(self.rm), vbit(self.ra));
        let (base, back) = self.address();
        match self.op {
            Add | Sub | And | Orr | Eor | Bic | Orn | Eon => (rn | self.operand(), rd),
            Adds | Subs | Ands | Bics => (rn | self.operand(), rd | FLAGS),
            Adc | Sbc => (rn | rm | FLAGS, rd),
            Adcs | Sbcs => (rn | rm | FLAGS, rd | FLAGS),
            MovImm | Adr | Adrp => (0, rd),
            Movk => (rd, rd),
            Sbfm | Ubfm | Rbit | Rev16 | Rev32 | Rev | Clz | Cls => (rn, rd),
            Bfm => (rn | rd, rd),
            Extr | Lslv | Lsrv | Asrv | Rorv | Udiv | Sdiv | Smulh | Umulh | Crc32 | Crc32c => (rn | rm, rd),
            Madd | Msub | Smaddl | Smsubl | Umaddl | Umsubl => (rn | rm | ra, rd),
            Csel | Csinc | Csinv | Csneg => (rn | rm | FLAGS, rd),
            Ccmn | Ccmp => (rn | self.operand() | FLAGS, FLAGS),
            B | Nop | Clrex | Dmb | Dsb | Brk | Illegal => (0, 0),
            Bl => (0, xbit(super::LR)),
            Bcond => (FLAGS, 0),
            Cbz | Cbnz | Tbz | Tbnz | DcZva | IcIvau => (rd, 0),
            Br | Ret => (rn, 0),
            Blr => (rn, xbit(super::LR)),
            Svc => (SVC_USES, SVC_DEFS),
            Mrs => (if self.imm == SysReg::NZCV { FLAGS } else { 0 }, rd),
            Msr => (rd, if self.imm == SysReg::NZCV { FLAGS } else { 0 }),
            Ldr | Ldrs => (base, back | rd),
            Str => (base | rd, back),
            Ldp | Ldpsw => (base, back | rd | ra),
            Stp => (base | rd | ra, back),
            LdrV => (base, back | vd),
            StrV => (base | vd, back),
            LdpV => (base, back | vd | va),
            StpV => (base | vd | va, back),
            Ldar | Ldxr => (rn, rd),
            Stlr => (rn | rd, 0),
            Stxr => (rn | rd, ra),
            Ldxp => (rn, rd | rm),
            Stxp => (rn | rd | rm, ra),
            Cas => (rn | rd | ra, ra),
            Casp => {
                let (rs2, rt2) = (xbit(self.ra.saturating_add(1)), xbit(self.rd.saturating_add(1)));
                (rn | rd | rt2 | ra | rs2, ra | rs2)
            }
            Swp | Ldadd | Ldclr | Ldeor | Ldset | Ldsmax | Ldsmin | Ldumax | Ldumin => (rn | ra, rd),
            Fmov | Fabs | Fneg | Fsqrt | Fcvt | Frint => (vn, vd),
            Fadd | Fsub | Fmul | Fdiv | Fnmul | Fmax | Fmin | Fmaxnm | Fminnm => (vn | vm, vd),
            Fmadd | Fmsub | Fnmadd | Fnmsub => (vn | vm | va, vd),
            Fcmp if matches!(self.mode, Mode::Imm) => (vn, FLAGS),
            Fcmp => (vn | vm, FLAGS),
            Fccmp => (vn | vm | FLAGS, FLAGS),
            Fcsel => (vn | vm | FLAGS, vd),
            FmovImm => (0, vd),
            Scvtf | Ucvtf => (rn, vd),
            Fcvts | Fcvtu => (vn, rd),
            // The upper half of a vector is written into the register that keeps its lower.
            FmovToInt => (vn, rd),
            FmovFromInt if self.flags != 0 => (rn | vd, vd),
            FmovFromInt => (rn, vd),
            SimdV | SimdFromX | SimdToX | SimdLoad | SimdStore => self.simd_uses_defs(),
        }
    }

    fn simd_uses_defs(&self) -> (RegSet, RegSet) {
        let Some(operands) = crate::simd::operands(self.word) else { return (0, 0) };
        let wide = |set: u32| RegSet::from(set).wrapping_shl(64);
        let (mut uses, mut defs) = (wide(operands.reads), wide(operands.writes));
        match self.op {
            Op::SimdFromX => uses |= xbit(self.rn),
            Op::SimdToX => defs |= xbit(self.rd),
            Op::SimdLoad | Op::SimdStore => {
                uses |= xbit(self.rn);
                if matches!(self.mode, Mode::Post) {
                    uses |= xbit(self.rm);
                    defs |= xbit(self.rn);
                }
            }
            _ => {}
        }
        (uses, defs)
    }
}
