//! RV64GCVB instruction decoder: RV64I, M, A, F, D, C, V, Zba, Zbb, Zbs, Zicsr, Zifencei.
//!
//! This is the instruction set of the kernel, for code translated ahead of time and for code
//! interpreted at run time alike. Whatever is not decoded here is [`Op::Illegal`] to both.
//!
//! Compressed instructions decode to the base instruction they abbreviate, so everything after
//! the decoder sees one instruction set. `Inst::len` keeps the encoded length (2 or 4).

mod base;
mod compressed;
#[cfg(test)]
mod tests;
pub mod vector;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[rustfmt::skip]
pub enum Op {
    Lui, Auipc, Jal, Jalr,
    Beq, Bne, Blt, Bge, Bltu, Bgeu,
    Lb, Lh, Lw, Ld, Lbu, Lhu, Lwu,
    Sb, Sh, Sw, Sd,
    Addi, Slti, Sltiu, Xori, Ori, Andi, Slli, Srli, Srai,
    Add, Sub, Sll, Slt, Sltu, Xor, Srl, Sra, Or, And,
    Addiw, Slliw, Srliw, Sraiw, Addw, Subw, Sllw, Srlw, Sraw,
    Fence, FenceI, Ecall, Ebreak,
    Mul, Mulh, Mulhsu, Mulhu, Div, Divu, Rem, Remu,
    Mulw, Divw, Divuw, Remw, Remuw,
    // Zba, Zbb, Zbs bit-manipulation.
    AddUw, Sh1Add, Sh2Add, Sh3Add, Sh1AddUw, Sh2AddUw, Sh3AddUw, SlliUw,
    Andn, Orn, Xnor, Clz, Clzw, Ctz, Ctzw, Cpop, Cpopw,
    Max, Maxu, Min, Minu, SextB, SextH, ZextH,
    Rol, Rolw, Ror, Rori, Roriw, Rorw, OrcB, Rev8,
    Bclr, Bclri, Bext, Bexti, Binv, Binvi, Bset, Bseti,
    // A: `Inst::dbl` selects the 64-bit form.
    Lr, Sc, AmoSwap, AmoAdd, AmoXor, AmoAnd, AmoOr, AmoMin, AmoMax, AmoMinu, AmoMaxu,
    // F and D: `Inst::dbl` selects double precision.
    Fl, Fs,
    Fmadd, Fmsub, Fnmsub, Fnmadd,
    Fadd, Fsub, Fmul, Fdiv, Fsqrt,
    Fsgnj, Fsgnjn, Fsgnjx, Fmin, Fmax,
    /// Float to integer; `Inst::rs2` is 0 (w), 1 (wu), 2 (l) or 3 (lu).
    FcvtToInt,
    /// Integer to float; `Inst::rs2` as for `FcvtToInt`.
    FcvtFromInt,
    /// `fcvt.s.d` when `dbl` is false (the destination format), `fcvt.d.s` when true.
    FcvtFloat,
    FmvToInt, FmvFromInt, Feq, Flt, Fle, Fclass,
    Csrrw, Csrrs, Csrrc, Csrrwi, Csrrsi, Csrrci,
    // V: `Inst::imm` holds the instruction word, which `vector` takes apart. The operation
    // says only which scalar registers it uses.
    /// `vsetvli rd, rs1, vtypei`.
    Vsetvli,
    /// `vsetivli rd, uimm, vtypei`.
    Vsetivli,
    /// `vsetvl rd, rs1, rs2`.
    Vsetvl,
    /// Vector arithmetic with no scalar operand (`.vv`, `.vi`, `.vs`, `.mm`, unary).
    Vv,
    /// Reads integer `rs1` (`.vx`, `vmv.s.x`, `vslide1*`).
    Vx,
    /// Reads float `rs1` (`.vf`, `vfmv.s.f`, `vfslide1*`).
    Vf,
    /// Writes integer `rd`: `vmv.x.s`, `vcpop.m`, `vfirst.m`.
    VtoX,
    /// Writes float `rd`: `vfmv.f.s`.
    VtoF,
    /// Reads integer `rs1`, and `rs2` when strided.
    Vload,
    Vstore,
    Illegal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inst {
    pub op: Op,
    pub rd: u8,
    pub rs1: u8,
    pub rs2: u8,
    pub rs3: u8,
    pub imm: i64,
    /// Rounding mode field of a floating-point instruction (7 = dynamic).
    pub rm: u8,
    /// Double precision (F/D) or 64-bit (A).
    pub dbl: bool,
    /// Encoded length in bytes: 2 or 4.
    pub len: u8,
}

impl Inst {
    const fn new(op: Op, len: u8) -> Self {
        Self { op, rd: 0, rs1: 0, rs2: 0, rs3: 0, imm: 0, rm: 0, dbl: false, len }
    }

    const fn illegal(len: u8) -> Self {
        Self::new(Op::Illegal, len)
    }
}

/// How an instruction uses its register fields, for the liveness analysis and the lowering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    None,
    /// Writes integer `rd`.
    Rd,
    /// Reads integer `rs1`, writes integer `rd`.
    RdRs1,
    /// Reads integer `rs1` and `rs2`.
    Rs1Rs2,
    /// Reads integer `rs1` and `rs2`, writes integer `rd`.
    RdRs1Rs2,
    /// Reads integer `rs1`, writes float `rd`.
    FrdRs1,
    /// Reads integer `rs1` and float `rs2`.
    Rs1Frs2,
    /// Reads float `rs1`, `rs2`, `rs3`, writes float `rd`.
    FrdFrs1Frs2Frs3,
    /// Reads float `rs1`, `rs2`, writes float `rd`.
    FrdFrs1Frs2,
    /// Reads float `rs1`, writes float `rd`.
    FrdFrs1,
    /// Reads float `rs1`, writes integer `rd`.
    RdFrs1,
    /// Reads float `rs1`, `rs2`, writes integer `rd`.
    RdFrs1Frs2,
    /// Reads `a7` and `a0`..`a5`, writes `a0`.
    Ecall,
    /// Reads integer `rs1`.
    Rs1,
    /// Reads float `rs1`.
    Frs1,
    /// Writes float `rd`.
    Frd,
}

/// A set of registers: bit `n` is `x<n>`, bit `32 + n` is `f<n>`. `x0` is never a member.
pub type RegSet = u64;

pub const fn xbit(r: u8) -> RegSet {
    if r == 0 { 0 } else { 1 << r }
}

pub const fn fbit(r: u8) -> RegSet {
    1 << (32 + r as u32)
}

/// `a7`, `a0`..`a5`.
pub const ECALL_USES: RegSet = (1 << 17) | (0x3f << 10);
pub const A0: RegSet = 1 << 10;

/// The CSR numbers of the counters `cycle`, `time` and `instret`, which `rdcycle`, `rdtime`
/// and `rdinstret` read. Their high halves (`0xc80`..) exist on RV32 only. All three read
/// the monotonic clock in nanoseconds (`docs/abi.md` §12.5), and none can be written.
pub const COUNTER_CSRS: core::ops::RangeInclusive<i64> = 0xc00..=0xc02;

impl Inst {
    /// Whether a CSR instruction writes its CSR: `csrrw` always, `csrrs` and `csrrc` (and
    /// their immediate forms) only with a source other than zero. A write to a read-only CSR
    /// is illegal, a read of it is not.
    pub fn csr_writes(&self) -> bool {
        matches!(self.op, Op::Csrrw | Op::Csrrwi) || self.rs1 != 0
    }

    #[rustfmt::skip]
    pub fn shape(&self) -> Shape {
        use Op::*;
        match self.op {
            Lui | Auipc | Jal | Csrrwi | Csrrsi | Csrrci => Shape::Rd,
            Jalr | Lb | Lh | Lw | Ld | Lbu | Lhu | Lwu
            | Addi | Slti | Sltiu | Xori | Ori | Andi | Slli | Srli | Srai
            | Addiw | Slliw | Srliw | Sraiw | SlliUw
            | Clz | Clzw | Ctz | Ctzw | Cpop | Cpopw | SextB | SextH | ZextH
            | Rori | Roriw | OrcB | Rev8 | Bclri | Bexti | Binvi | Bseti
            | Lr | Csrrw | Csrrs | Csrrc => Shape::RdRs1,
            Beq | Bne | Blt | Bge | Bltu | Bgeu | Sb | Sh | Sw | Sd => Shape::Rs1Rs2,
            Add | Sub | Sll | Slt | Sltu | Xor | Srl | Sra | Or | And
            | Addw | Subw | Sllw | Srlw | Sraw
            | Mul | Mulh | Mulhsu | Mulhu | Div | Divu | Rem | Remu
            | Mulw | Divw | Divuw | Remw | Remuw
            | AddUw | Sh1Add | Sh2Add | Sh3Add | Sh1AddUw | Sh2AddUw | Sh3AddUw
            | Andn | Orn | Xnor | Max | Maxu | Min | Minu | Rol | Rolw | Ror | Rorw
            | Bclr | Bext | Binv | Bset
            | Sc | AmoSwap | AmoAdd | AmoXor | AmoAnd | AmoOr
            | AmoMin | AmoMax | AmoMinu | AmoMaxu => Shape::RdRs1Rs2,
            Fl | FcvtFromInt | FmvFromInt => Shape::FrdRs1,
            Fs => Shape::Rs1Frs2,
            Fmadd | Fmsub | Fnmsub | Fnmadd => Shape::FrdFrs1Frs2Frs3,
            Fadd | Fsub | Fmul | Fdiv | Fsgnj | Fsgnjn | Fsgnjx | Fmin | Fmax => Shape::FrdFrs1Frs2,
            Fsqrt | FcvtFloat => Shape::FrdFrs1,
            FcvtToInt | FmvToInt | Fclass => Shape::RdFrs1,
            Feq | Flt | Fle => Shape::RdFrs1Frs2,
            Ecall => Shape::Ecall,
            Vsetvli => Shape::RdRs1,
            Vsetivli | VtoX => Shape::Rd,
            Vsetvl => Shape::RdRs1Rs2,
            Vx => Shape::Rs1,
            Vf => Shape::Frs1,
            VtoF => Shape::Frd,
            Vload | Vstore if (self.imm >> 26) & 3 == 2 => Shape::Rs1Rs2,
            Vload | Vstore => Shape::Rs1,
            Fence | FenceI | Ebreak | Vv | Illegal => Shape::None,
        }
    }

    /// Registers the instruction reads and writes.
    pub fn uses_defs(&self) -> (RegSet, RegSet) {
        let (rd, rs1, rs2, rs3) = (self.rd, self.rs1, self.rs2, self.rs3);
        match self.shape() {
            Shape::None => (0, 0),
            Shape::Rd => (0, xbit(rd)),
            Shape::RdRs1 => (xbit(rs1), xbit(rd)),
            Shape::Rs1Rs2 => (xbit(rs1) | xbit(rs2), 0),
            Shape::RdRs1Rs2 => (xbit(rs1) | xbit(rs2), xbit(rd)),
            Shape::FrdRs1 => (xbit(rs1), fbit(rd)),
            Shape::Rs1Frs2 => (xbit(rs1) | fbit(rs2), 0),
            Shape::FrdFrs1Frs2Frs3 => (fbit(rs1) | fbit(rs2) | fbit(rs3), fbit(rd)),
            Shape::FrdFrs1Frs2 => (fbit(rs1) | fbit(rs2), fbit(rd)),
            Shape::FrdFrs1 => (fbit(rs1), fbit(rd)),
            Shape::RdFrs1 => (fbit(rs1), xbit(rd)),
            Shape::RdFrs1Frs2 => (fbit(rs1) | fbit(rs2), xbit(rd)),
            Shape::Ecall => (ECALL_USES, A0),
            Shape::Rs1 => (xbit(rs1), 0),
            Shape::Frs1 => (fbit(rs1), 0),
            Shape::Frd => (0, fbit(rd)),
        }
    }
}

/// Sign-extends the low `bits` bits of `value`.
fn sext(value: u32, bits: u32) -> i64 {
    let shift = 64_u32.saturating_sub(bits);
    i64::from(value).wrapping_shl(shift).wrapping_shr(shift)
}

/// Decodes the instruction at the start of `bytes`. `None` means fewer bytes than the
/// instruction needs.
pub fn decode(bytes: &[u8]) -> Option<Inst> {
    let lo = u16::from_le_bytes([*bytes.first()?, *bytes.get(1)?]);
    if lo & 3 != 3 {
        return Some(compressed::decode16(lo));
    }
    let hi = u16::from_le_bytes([*bytes.get(2)?, *bytes.get(3)?]);
    Some(base::decode32(u32::from(lo) | (u32::from(hi) << 16)))
}
