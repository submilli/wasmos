//! The V extension, version 1.0: which 32-bit words are vector instructions, and what each one
//! is. The decoder uses this to accept or refuse a word; the vector unit (`crate::vector`) uses
//! it again to execute one, from the word the decoder keeps in `Inst::imm`.
//!
//! Only the encoding is checked here. What depends on `vtype` (the element width, register
//! group alignment, whether floating point exists at that width) is checked when the
//! instruction runs.

/// Where the second operand of an arithmetic instruction comes from (`funct3` of OP-V).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Src {
    /// Vector register `vs1`.
    V,
    /// Integer register `rs1`.
    X,
    /// The 5-bit immediate in the `vs1` field.
    I,
    /// Float register `rs1`.
    F,
}

/// A floating-point conversion: the low three bits of the `vs1` field of `VFUNARY0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cvt {
    XuF,
    XF,
    FXu,
    FX,
    /// Float to float, widening or narrowing.
    FF,
    /// `vfncvt.rod.f.f.w`: narrowing, rounding to odd.
    RodFF,
    RtzXuF,
    RtzXF,
}

/// A vector arithmetic, mask or permutation instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[rustfmt::skip]
pub enum VOp {
    // Integer, every operand of the element width (SEW).
    Add, Sub, Rsub, Minu, Min, Maxu, Max, And, Or, Xor, Sll, Srl, Sra,
    Mul, Mulh, Mulhu, Mulhsu, Divu, Div, Remu, Rem,
    Macc, Nmsac, Madd, Nmsub,
    // Fixed point.
    Saddu, Sadd, Ssubu, Ssub, Aaddu, Aadd, Asubu, Asub, Smul, Ssrl, Ssra,
    // Widening: the destination is 2 * SEW; the `W` forms take a 2 * SEW `vs2` too.
    Waddu, Wadd, Wsubu, Wsub, WadduW, WaddW, WsubuW, WsubW, Wmulu, Wmul, Wmulsu,
    Wmaccu, Wmacc, Wmaccsu, Wmaccus,
    // Narrowing: `vs2` is 2 * SEW.
    Nsrl, Nsra, Nclipu, Nclip,
    // Carry and borrow.
    Adc, Madc, Sbc, Msbc,
    // Comparisons, into a mask.
    Mseq, Msne, Msltu, Mslt, Msleu, Msle, Msgtu, Msgt,
    /// `vmerge` when masked, `vmv.v.*` when not.
    Merge,
    // `vzext` and `vsext` by a factor of 2, 4 or 8.
    Zext2, Sext2, Zext4, Sext4, Zext8, Sext8,
    // Reductions.
    Redsum, Redand, Redor, Redxor, Redminu, Redmin, Redmaxu, Redmax, Wredsumu, Wredsum,
    // Mask logic and mask scans.
    Mandn, Mand, Mor, Mxor, Morn, Mnand, Mnor, Mxnor,
    Cpop, First, Msbf, Msof, Msif, Iota, Id,
    // Moves between element 0 and a scalar register, and of whole registers.
    MvXS, MvSX, FmvFS, FmvSF, MvNr,
    // Permutations.
    Rgather, Rgatherei16, Slideup, Slidedown, Slide1up, Slide1down, Fslide1up, Fslide1down,
    Compress,
    // Floating point.
    Fadd, Fsub, Frsub, Fmul, Fdiv, Frdiv, Fmin, Fmax, Fsgnj, Fsgnjn, Fsgnjx,
    Fmacc, Fnmacc, Fmsac, Fnmsac, Fmadd, Fnmadd, Fmsub, Fnmsub,
    Fwadd, Fwsub, FwaddW, FwsubW, Fwmul, Fwmacc, Fwnmacc, Fwmsac, Fwnmsac,
    Mfeq, Mfle, Mflt, Mfne, Mfgt, Mfge,
    Fsqrt, Frsqrt7, Frec7, Fclass,
    /// `vfmerge.vfm` when masked, `vfmv.v.f` when not.
    Fmerge,
    Fcvt(Cvt), Fwcvt(Cvt), Fncvt(Cvt),
    Fredusum, Fredosum, Fredmin, Fredmax, Fwredusum, Fwredosum,
}

/// An OP-V word other than `vset*`, taken apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VArith {
    pub op: VOp,
    pub src: Src,
    pub vd: u8,
    pub vs2: u8,
    /// `vs1`, `rs1` or the immediate field.
    pub rs1: u8,
    /// Unmasked (`vm` = 1).
    pub vm: bool,
}

impl VArith {
    /// The 5-bit immediate, sign-extended.
    pub const fn simm(&self) -> i64 {
        ((self.rs1 as i8) << 3 >> 3) as i64
    }
}

/// How a vector load or store walks memory (`mop`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mop {
    Unit,
    Strided,
    Indexed,
}

/// The variants of a unit-stride access (`lumop` / `sumop`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    Normal,
    /// `vl<n>r` / `vs<n>r`: whole registers, whatever `vtype` and `vl` are.
    Whole,
    /// `vlm.v` / `vsm.v`: a mask, `ceil(vl / 8)` bytes.
    Mask,
    /// `vle<eew>ff.v`: a fault past the first element shortens `vl` instead.
    FaultFirst,
}

/// A vector load or store, taken apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VMem {
    pub store: bool,
    pub mop: Mop,
    pub unit: Unit,
    /// Fields of a segment access, 1 to 8; registers of a whole-register access.
    pub nf: u8,
    /// Bytes of a data element (unit and strided) or of an index (indexed).
    pub eew: u8,
    pub vm: bool,
    /// `vd`, or `vs3` of a store.
    pub vd: u8,
    pub rs1: u8,
    /// `rs2` (the stride) or `vs2` (the indices).
    pub rs2: u8,
}

const fn field(w: u32, shift: u32, bits: u32) -> u8 {
    (w.wrapping_shr(shift) & 1_u32.wrapping_shl(bits).wrapping_sub(1)) as u8
}

/// The element width of a vector load or store's `width` field, or `None` for the widths the
/// scalar F and D loads use.
pub const fn mem_eew(width: u32) -> Option<u8> {
    match width {
        0 => Some(1),
        5 => Some(2),
        6 => Some(4),
        7 => Some(8),
        _ => None,
    }
}

/// A LOAD-FP or STORE-FP word whose width is a vector width.
pub fn mem(w: u32) -> Option<VMem> {
    let store = w & 0x7f == 0x27;
    let eew = mem_eew((w >> 12) & 7)?;
    if (w >> 28) & 1 != 0 {
        return None; // `mew`: element widths above 64 bits
    }
    let (vm, nf, rs2) = ((w >> 25) & 1 == 1, field(w, 29, 3).saturating_add(1), field(w, 20, 5));
    let mop = match (w >> 26) & 3 {
        0 => Mop::Unit,
        2 => Mop::Strided,
        _ => Mop::Indexed,
    };
    let unit = match (mop, rs2, store) {
        (Mop::Unit, 0, _) => Unit::Normal,
        (Mop::Unit, 8, _) if vm && matches!(nf, 1 | 2 | 4 | 8) && (!store || eew == 1) => Unit::Whole,
        (Mop::Unit, 0xb, _) if vm && nf == 1 && eew == 1 => Unit::Mask,
        (Mop::Unit, 0x10, false) => Unit::FaultFirst,
        (Mop::Unit, _, _) => return None,
        _ => Unit::Normal,
    };
    Some(VMem { store, mop, unit, nf, eew, vm, vd: field(w, 7, 5), rs1: field(w, 15, 5), rs2 })
}

/// An OP-V word with `funct3` other than 7 (`vset*`).
pub fn arith(w: u32) -> Option<VArith> {
    let f3 = (w >> 12) & 7;
    let f6 = w >> 26;
    let vm = (w >> 25) & 1 == 1;
    let (vd, vs2, rs1) = (field(w, 7, 5), field(w, 20, 5), field(w, 15, 5));
    let (op, src) = match f3 {
        0 => (opi(f6, Src::V, vm, vs2, rs1)?, Src::V),
        3 => (opi(f6, Src::I, vm, vs2, rs1)?, Src::I),
        4 => (opi(f6, Src::X, vm, vs2, rs1)?, Src::X),
        2 => (opm(f6, Src::V, vm, vs2, rs1)?, Src::V),
        6 => (opm(f6, Src::X, vm, vs2, rs1)?, Src::X),
        1 => (opf(f6, Src::V, vm, vs2, rs1)?, Src::V),
        5 => (opf(f6, Src::F, vm, vs2, rs1)?, Src::F),
        _ => return None,
    };
    Some(VArith { op, src, vd, vs2, rs1, vm })
}

/// OPIVV, OPIVX and OPIVI.
#[rustfmt::skip]
fn opi(f6: u32, src: Src, vm: bool, vs2: u8, rs1: u8) -> Option<VOp> {
    use VOp::*;
    let (v, i) = (src == Src::V, src == Src::I);
    Some(match f6 {
        0x00 => Add,
        0x02 if !i => Sub,
        0x03 if !v => Rsub,
        0x04 if !i => Minu,
        0x05 if !i => Min,
        0x06 if !i => Maxu,
        0x07 if !i => Max,
        0x09 => And,
        0x0a => Or,
        0x0b => Xor,
        0x0c => Rgather,
        0x0e if v => Rgatherei16,
        0x0e => Slideup,
        0x0f if !v => Slidedown,
        0x10 if !vm => Adc,
        0x11 => Madc,
        0x12 if !vm && !i => Sbc,
        0x13 if !i => Msbc,
        0x17 if !vm || vs2 == 0 => Merge,
        0x18 => Mseq,
        0x19 => Msne,
        0x1a if !i => Msltu,
        0x1b if !i => Mslt,
        0x1c => Msleu,
        0x1d => Msle,
        0x1e if !v => Msgtu,
        0x1f if !v => Msgt,
        0x20 => Saddu,
        0x21 => Sadd,
        0x22 if !i => Ssubu,
        0x23 if !i => Ssub,
        0x25 => Sll,
        0x27 if !i => Smul,
        0x27 if vm && matches!(rs1, 0 | 1 | 3 | 7) => MvNr,
        0x28 => Srl,
        0x29 => Sra,
        0x2a => Ssrl,
        0x2b => Ssra,
        0x2c => Nsrl,
        0x2d => Nsra,
        0x2e => Nclipu,
        0x2f => Nclip,
        0x30 if v => Wredsumu,
        0x31 if v => Wredsum,
        _ => return None,
    })
}

/// OPMVV and OPMVX.
#[rustfmt::skip]
fn opm(f6: u32, src: Src, vm: bool, vs2: u8, rs1: u8) -> Option<VOp> {
    use VOp::*;
    let (v, x) = (src == Src::V, src == Src::X);
    Some(match f6 {
        0x00 if v => Redsum,
        0x01 if v => Redand,
        0x02 if v => Redor,
        0x03 if v => Redxor,
        0x04 if v => Redminu,
        0x05 if v => Redmin,
        0x06 if v => Redmaxu,
        0x07 if v => Redmax,
        0x08 => Aaddu,
        0x09 => Aadd,
        0x0a => Asubu,
        0x0b => Asub,
        0x0e if x => Slide1up,
        0x0f if x => Slide1down,
        0x10 if v => match (rs1, vm) {
            (0, true) => MvXS,
            (0x10, _) => Cpop,
            (0x11, _) => First,
            _ => return None,
        },
        0x10 if vm && vs2 == 0 => MvSX,
        0x12 if v => match rs1 {
            2 => Zext8,
            3 => Sext8,
            4 => Zext4,
            5 => Sext4,
            6 => Zext2,
            7 => Sext2,
            _ => return None,
        },
        0x14 if v => match rs1 {
            1 => Msbf,
            2 => Msof,
            3 => Msif,
            0x10 => Iota,
            0x11 if vs2 == 0 => Id,
            _ => return None,
        },
        0x17 if v && vm => Compress,
        0x18 if v && vm => Mandn,
        0x19 if v && vm => Mand,
        0x1a if v && vm => Mor,
        0x1b if v && vm => Mxor,
        0x1c if v && vm => Morn,
        0x1d if v && vm => Mnand,
        0x1e if v && vm => Mnor,
        0x1f if v && vm => Mxnor,
        0x20 => Divu,
        0x21 => Div,
        0x22 => Remu,
        0x23 => Rem,
        0x24 => Mulhu,
        0x25 => Mul,
        0x26 => Mulhsu,
        0x27 => Mulh,
        0x29 => Madd,
        0x2b => Nmsub,
        0x2d => Macc,
        0x2f => Nmsac,
        0x30 => Waddu,
        0x31 => Wadd,
        0x32 => Wsubu,
        0x33 => Wsub,
        0x34 => WadduW,
        0x35 => WaddW,
        0x36 => WsubuW,
        0x37 => WsubW,
        0x38 => Wmulu,
        0x3a => Wmulsu,
        0x3b => Wmul,
        0x3c => Wmaccu,
        0x3d => Wmacc,
        0x3e if x => Wmaccus,
        0x3f => Wmaccsu,
        _ => return None,
    })
}

/// OPFVV and OPFVF.
#[rustfmt::skip]
fn opf(f6: u32, src: Src, vm: bool, vs2: u8, rs1: u8) -> Option<VOp> {
    use VOp::*;
    let (v, f) = (src == Src::V, src == Src::F);
    Some(match f6 {
        0x00 => Fadd,
        0x01 if v => Fredusum,
        0x02 => Fsub,
        0x03 if v => Fredosum,
        0x04 => Fmin,
        0x05 if v => Fredmin,
        0x06 => Fmax,
        0x07 if v => Fredmax,
        0x08 => Fsgnj,
        0x09 => Fsgnjn,
        0x0a => Fsgnjx,
        0x0e if f => Fslide1up,
        0x0f if f => Fslide1down,
        0x10 if v && vm && rs1 == 0 => FmvFS,
        0x10 if f && vm && vs2 == 0 => FmvSF,
        0x12 if v => cvt(rs1)?,
        0x13 if v => match rs1 {
            0 => Fsqrt,
            4 => Frsqrt7,
            5 => Frec7,
            0x10 => Fclass,
            _ => return None,
        },
        0x17 if f && (!vm || vs2 == 0) => Fmerge,
        0x18 => Mfeq,
        0x19 => Mfle,
        0x1b => Mflt,
        0x1c => Mfne,
        0x1d if f => Mfgt,
        0x1f if f => Mfge,
        0x20 => Fdiv,
        0x21 if f => Frdiv,
        0x24 => Fmul,
        0x27 if f => Frsub,
        0x28 => Fmadd,
        0x29 => Fnmadd,
        0x2a => Fmsub,
        0x2b => Fnmsub,
        0x2c => Fmacc,
        0x2d => Fnmacc,
        0x2e => Fmsac,
        0x2f => Fnmsac,
        0x30 => Fwadd,
        0x31 if v => Fwredusum,
        0x32 => Fwsub,
        0x33 if v => Fwredosum,
        0x34 => FwaddW,
        0x36 => FwsubW,
        0x38 => Fwmul,
        0x3c => Fwmacc,
        0x3d => Fwnmacc,
        0x3e => Fwmsac,
        0x3f => Fwnmsac,
        _ => return None,
    })
}

/// `VFUNARY0`: the conversions.
fn cvt(code: u8) -> Option<VOp> {
    let kind = match code & 7 {
        0 => Cvt::XuF,
        1 => Cvt::XF,
        2 => Cvt::FXu,
        3 => Cvt::FX,
        4 => Cvt::FF,
        5 => Cvt::RodFF,
        6 => Cvt::RtzXuF,
        _ => Cvt::RtzXF,
    };
    match (code >> 3, kind) {
        (0, Cvt::FF | Cvt::RodFF) | (1, Cvt::RodFF) => None,
        (0, _) => Some(VOp::Fcvt(kind)),
        (1, _) => Some(VOp::Fwcvt(kind)),
        (2, _) => Some(VOp::Fncvt(kind)),
        _ => None,
    }
}

/// The three forms of `vset*`, with `funct3` 7.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vset {
    /// `vsetvli rd, rs1, vtypei`: `vtypei` is 11 bits.
    Vli { vtype: u64 },
    /// `vsetivli rd, uimm, vtypei`: the AVL is the `rs1` field, `vtypei` 10 bits.
    Vivli { vtype: u64 },
    /// `vsetvl rd, rs1, rs2`.
    Vl,
}

pub fn vset(w: u32) -> Option<Vset> {
    match w >> 30 {
        0 | 1 => Some(Vset::Vli { vtype: u64::from((w >> 20) & 0x7ff) }),
        3 => Some(Vset::Vivli { vtype: u64::from((w >> 20) & 0x3ff) }),
        _ if (w >> 25) & 0x3f == 0 => Some(Vset::Vl),
        _ => None,
    }
}
