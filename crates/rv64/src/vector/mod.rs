//! The vector unit: the V extension, version 1.0, with VLEN = 128 and ELEN = 64
//! (`docs/abi.md` §12.5). The interpreter executes vector instructions here, and so does a
//! translated RISC-V executable, through an import (`docs/abi.md` §16.2), so both give every
//! vector instruction the same result.
//!
//! Choices the specification leaves open, made once for both:
//! - **Agnostic is undisturbed.** Tail elements, and inactive elements under a mask, keep
//!   what they held, whatever `vta` and `vma` say.
//! - **`vl`** is `min(AVL, VLMAX)`.
//! - **Floating point** has the model of the scalar instructions (`interp::float`): round to
//!   nearest whatever the mode, except in a conversion to an integer that names `rtz`; no
//!   exception flags; canonical NaNs. Only SEW = 32 and 64 have floating point (no Zvfh).
//! - **Overlapping operands** that the specification reserves are not refused: an
//!   instruction reads all of its sources before it writes its destination.
//! - **A fault** in a load leaves registers as they were; in a strided, indexed or masked
//!   store it leaves `vstart` at the element that faulted, with the elements before it stored.

mod approx;
mod fixed;
mod fp;
mod int;
mod mem;
mod perm;

use crate::bus::Bus;
use crate::decode::vector::{self as dv, Src, VArith, VOp, Vset};
use crate::decode::{Inst, Op};

/// Bits in a vector register.
pub const VLEN: u64 = 128;
/// `vlenb`: bytes in a vector register.
pub const VLENB: usize = 16;
/// The register file: 32 registers of `VLENB` bytes, register `n` at `n * VLENB`.
const FILE: usize = 32 * VLENB;
/// `vtype.vill`.
pub const VILL: u64 = 1 << 63;

/// The vector CSRs, by number.
pub const CSR_VSTART: i64 = 0x008;
pub const CSR_VXSAT: i64 = 0x009;
pub const CSR_VXRM: i64 = 0x00a;
pub const CSR_VCSR: i64 = 0x00f;
pub const CSR_VL: i64 = 0xc20;
pub const CSR_VTYPE: i64 = 0xc21;
pub const CSR_VLENB: i64 = 0xc22;

/// Whether `csr` is one of the vector CSRs.
#[must_use]
pub const fn is_csr(csr: i64) -> bool {
    matches!(csr, CSR_VSTART | CSR_VXSAT | CSR_VXRM | CSR_VCSR | CSR_VL | CSR_VTYPE | CSR_VLENB)
}

/// The vector state of a hart: the registers and the vector CSRs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vregs {
    v: [u8; FILE],
    vtype: u64,
    vl: u64,
    vstart: u64,
    /// `vxrm` in bits 1..3, `vxsat` in bit 0: `vcsr`.
    vcsr: u64,
}

impl Default for Vregs {
    fn default() -> Self {
        Self::new()
    }
}

/// Why a vector instruction could not be executed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VFault {
    Illegal,
    Load { addr: u64 },
    Store { addr: u64 },
}

/// The scalar operands an instruction may read: integer `rs1` and `rs2`, float `rs1` (raw).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Scalars {
    pub x1: u64,
    pub x2: u64,
    pub f1: u64,
}

impl Vregs {
    /// The state after `execve`: every register zero and `vtype.vill` set.
    pub const fn new() -> Self {
        Self { v: [0; FILE], vtype: VILL, vl: 0, vstart: 0, vcsr: 0 }
    }

    /// The size of [`Vregs::to_bytes`].
    pub const STATE_BYTES: usize = FILE + 32;
    /// Where [`Vregs::to_bytes`] puts `vtype`, `vl`, `vstart` and `vcsr`, after the registers.
    pub const VTYPE_OFFSET: usize = FILE;
    pub const VL_OFFSET: usize = FILE + 8;
    pub const VSTART_OFFSET: usize = FILE + 16;
    pub const VCSR_OFFSET: usize = FILE + 24;

    /// The state as bytes: the registers, then `vtype`, `vl`, `vstart` and `vcsr` as
    /// little-endian 64-bit words. A translated executable keeps it in its memory like this.
    pub fn to_bytes(&self) -> [u8; Self::STATE_BYTES] {
        let mut out = [0_u8; Self::STATE_BYTES];
        let words = [self.vtype, self.vl, self.vstart, self.vcsr];
        for (chunk, byte) in out.iter_mut().zip(self.v.iter().copied().chain(words.iter().flat_map(|w| w.to_le_bytes()))) {
            *chunk = byte;
        }
        out
    }

    /// The state [`Vregs::to_bytes`] wrote. Bytes that memory could have changed into
    /// something no instruction can leave are made valid: an impossible `vtype` is `vill`,
    /// `vl` is at most VLMAX, and `vstart` and `vcsr` keep the bits that exist.
    pub fn from_bytes(bytes: &[u8; Self::STATE_BYTES]) -> Self {
        let mut v = [0_u8; FILE];
        v.iter_mut().zip(bytes.iter()).for_each(|(d, s)| *d = *s);
        let word = |n: usize| {
            let mut w = [0_u8; 8];
            let at = FILE.saturating_add(n.saturating_mul(8));
            if let Some(src) = bytes.get(at..at.saturating_add(8)) {
                w.copy_from_slice(src);
            }
            u64::from_le_bytes(w)
        };
        let (vtype, vl) = match Config::parse(word(0)) {
            Some(cfg) => (word(0), word(1).min(cfg.vlmax())),
            None => (VILL, 0),
        };
        Self { v, vtype, vl, vstart: word(2) & VSTART_MASK, vcsr: word(3) & 7 }
    }

    pub const fn vtype(&self) -> u64 {
        self.vtype
    }

    pub const fn vl(&self) -> u64 {
        self.vl
    }

    pub const fn vstart(&self) -> u64 {
        self.vstart
    }

    /// The bytes of register `reg`.
    pub fn reg(&self, reg: u8) -> &[u8] {
        let at = usize::from(reg & 31).saturating_mul(VLENB);
        self.v.get(at..at.saturating_add(VLENB)).unwrap_or_default()
    }

    /// Reads or writes a vector CSR: `op` is the instruction, `source` its operand (the
    /// immediate of the `i` forms). Returns the old value, or `None` for a CSR that is not a
    /// vector CSR or a write to a read-only one.
    pub fn csr(&mut self, number: i64, op: Op, source: u64, writes: bool) -> Option<u64> {
        let old = match number {
            CSR_VSTART => self.vstart,
            CSR_VXSAT => self.vcsr & 1,
            CSR_VXRM => self.vcsr >> 1,
            CSR_VCSR => self.vcsr,
            CSR_VL => self.vl,
            CSR_VTYPE => self.vtype,
            CSR_VLENB => VLENB as u64,
            _ => return None,
        };
        if !writes {
            return Some(old);
        }
        let new = match op {
            Op::Csrrw | Op::Csrrwi => source,
            Op::Csrrs | Op::Csrrsi => old | source,
            _ => old & !source,
        };
        match number {
            CSR_VSTART => self.vstart = new & VSTART_MASK,
            CSR_VXSAT => self.vcsr = (self.vcsr & !1) | (new & 1),
            CSR_VXRM => self.vcsr = (self.vcsr & 1) | ((new & 3) << 1),
            CSR_VCSR => self.vcsr = new & 7,
            _ => return None,
        }
        Some(old)
    }

    /// Executes a vector instruction (`Op::Vset*`, `Op::V*`, `Op::Vload`, `Op::Vstore`) and
    /// returns the scalar it writes, if any: `vl` for `vset*`, the integer of `Op::VtoX`, the
    /// raw float of `Op::VtoF`; 0 for the others.
    pub fn execute<B: Bus + ?Sized>(&mut self, inst: &Inst, s: Scalars, bus: &mut B) -> Result<u64, VFault> {
        let w = inst.imm as u32;
        match inst.op {
            Op::Vsetvli | Op::Vsetivli | Op::Vsetvl => self.vset(w, s),
            Op::Vload | Op::Vstore => {
                let access = dv::mem(w).ok_or(VFault::Illegal)?;
                mem::execute(self, &access, s, bus)?;
                Ok(0)
            }
            _ => {
                let a = dv::arith(w).ok_or(VFault::Illegal)?;
                let out = self.arith(&a, s)?;
                self.vstart = 0;
                Ok(out)
            }
        }
    }

    fn vset(&mut self, w: u32, s: Scalars) -> Result<u64, VFault> {
        let (rd, rs1) = ((w >> 7) & 31, (w >> 15) & 31);
        let (vtype, avl) = match dv::vset(w).ok_or(VFault::Illegal)? {
            Vset::Vli { vtype } => (vtype, None),
            Vset::Vivli { vtype } => (vtype, Some(u64::from(rs1))),
            Vset::Vl => (s.x2, None),
        };
        self.vstart = 0;
        let Some(cfg) = Config::parse(vtype) else {
            self.vtype = VILL;
            self.vl = 0;
            return Ok(0);
        };
        let vlmax = cfg.vlmax();
        self.vl = match avl {
            Some(avl) => avl.min(vlmax),
            None if rs1 != 0 => s.x1.min(vlmax),
            None if rd != 0 => vlmax,
            // `rs1 = rd = x0` keeps `vl`; with a different VLMAX that is reserved.
            None => self.vl.min(vlmax),
        };
        self.vtype = vtype;
        Ok(self.vl)
    }

    /// The configuration in `vtype`, or `Illegal` if `vill` is set.
    fn config(&self) -> Result<Config, VFault> {
        Config::parse(self.vtype).ok_or(VFault::Illegal)
    }

    fn arith(&mut self, a: &VArith, s: Scalars) -> Result<u64, VFault> {
        if a.op == VOp::MvNr {
            return perm::move_whole(self, a);
        }
        let cfg = self.config()?;
        let cx = Cx { cfg, vl: self.vl as usize, vstart: self.vstart as usize, vm: a.vm };
        // A masked instruction may not write `v0`, except those whose result is a mask.
        if !a.vm && a.vd == 0 && !writes_mask(a.op) {
            return Err(VFault::Illegal);
        }
        if int::handles(a.op) {
            int::execute(self, &cx, a, s).map(|()| 0)
        } else if fp::handles(a.op) {
            fp::execute(self, &cx, a, s)
        } else {
            perm::execute(self, &cx, a, s)
        }
    }

    fn vxrm(&self) -> u64 {
        (self.vcsr >> 1) & 3
    }

    fn saturated(&mut self) {
        self.vcsr |= 1;
    }
}

/// `vstart` holds element indices up to VLMAX - 1, at most 127.
const VSTART_MASK: u64 = 0x7f;

/// Whether the result of `op` is a mask, which a masked instruction may write into `v0`.
const fn writes_mask(op: VOp) -> bool {
    use VOp::*;
    matches!(
        op,
        Madc | Msbc | Mseq | Msne | Msltu | Mslt | Msleu | Msle | Msgtu | Msgt | Mfeq | Mfle | Mflt | Mfne
            | Mfgt | Mfge | Mandn | Mand | Mor | Mxor | Morn | Mnand | Mnor | Mxnor | Msbf | Msof | Msif
            | Cpop | First | Redsum | Redand | Redor | Redxor | Redminu | Redmin | Redmaxu | Redmax
            | Wredsumu | Wredsum | Fredusum | Fredosum | Fredmin | Fredmax | Fwredusum | Fwredosum
            | MvXS | FmvFS
    )
}

/// What `vtype` says: the element width and the register group size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Config {
    /// SEW in bytes: 1, 2, 4 or 8.
    pub sew: usize,
    /// log2 of LMUL, -3 to 3.
    pub lmul: i8,
}

impl Config {
    pub fn parse(vtype: u64) -> Option<Self> {
        if vtype >> 8 != 0 {
            return None; // `vill`, or reserved bits
        }
        let lmul: i8 = match vtype & 7 {
            0 => 0,
            1 => 1,
            2 => 2,
            3 => 3,
            5 => -3,
            6 => -2,
            7 => -1,
            _ => return None,
        };
        let sew: usize = match (vtype >> 3) & 7 {
            0 => 1,
            1 => 2,
            2 => 4,
            3 => 8,
            _ => return None,
        };
        // A fractional LMUL holds elements up to LMUL * ELEN bits.
        if lmul < 0 && sew > 8_usize.wrapping_shr(u32::from(lmul.unsigned_abs())) {
            return None;
        }
        Some(Self { sew, lmul })
    }

    pub fn vlmax(&self) -> u64 {
        scale(VLENB.checked_div(self.sew).unwrap_or(0) as u64, self.lmul)
    }

    /// log2 of EMUL for elements of `eew` bytes, if it is between 1/8 and 8.
    pub fn emul(&self, eew: usize) -> Option<i8> {
        let e = self.lmul.checked_add(log2(eew))?.checked_sub(log2(self.sew))?;
        (-3..=3).contains(&e).then_some(e)
    }
}

/// `n * 2^log`, for `log` from -3 to 3.
fn scale(n: u64, log: i8) -> u64 {
    if log >= 0 {
        n.wrapping_shl(u32::from(log.unsigned_abs()))
    } else {
        n.wrapping_shr(u32::from(log.unsigned_abs()))
    }
}

pub(crate) fn log2(bytes: usize) -> i8 {
    bytes.trailing_zeros() as i8
}

/// Registers in a group of EMUL = 2^`emul`.
pub(crate) fn regs(emul: i8) -> u8 {
    if emul <= 0 { 1 } else { 1_u8.wrapping_shl(u32::from(emul.unsigned_abs())) }
}

/// Whether register group `reg` with EMUL = 2^`emul` is aligned and inside the file.
pub(crate) fn group_ok(reg: u8, emul: i8) -> bool {
    let n = regs(emul);
    reg.is_multiple_of(n) && u32::from(reg).saturating_add(u32::from(n)) <= 32
}

/// What an arithmetic instruction runs with.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Cx {
    pub cfg: Config,
    pub vl: usize,
    pub vstart: usize,
    /// Unmasked.
    pub vm: bool,
}

impl Cx {
    pub fn active(&self, v: &[u8; FILE], i: usize) -> bool {
        self.vm || bit(v, 0, i)
    }

    /// SEW in bits.
    pub fn bits(&self) -> u32 {
        (self.cfg.sew as u32).wrapping_mul(8)
    }

    /// Whether an operand group at `reg` of elements of `eew` bytes is legal.
    pub fn group(&self, reg: u8, eew: usize) -> Result<(), VFault> {
        match self.cfg.emul(eew) {
            Some(emul) if group_ok(reg, emul) => Ok(()),
            _ => Err(VFault::Illegal),
        }
    }
}

/// Element `i` of `eew` bytes of the group at `reg`, zero-extended.
pub(crate) fn get(v: &[u8; FILE], reg: u8, eew: usize, i: usize) -> u64 {
    let at = usize::from(reg).saturating_mul(VLENB).saturating_add(i.saturating_mul(eew));
    let mut b = [0_u8; 8];
    if let (Some(dst), Some(src)) = (b.get_mut(..eew), v.get(at..at.saturating_add(eew))) {
        dst.copy_from_slice(src);
    }
    u64::from_le_bytes(b)
}

pub(crate) fn set(v: &mut [u8; FILE], reg: u8, eew: usize, i: usize, value: u64) {
    let at = usize::from(reg).saturating_mul(VLENB).saturating_add(i.saturating_mul(eew));
    let bytes = value.to_le_bytes();
    if let (Some(dst), Some(src)) = (v.get_mut(at..at.saturating_add(eew)), bytes.get(..eew)) {
        dst.copy_from_slice(src);
    }
}

/// Bit `i` of the mask in register `reg`.
pub(crate) fn bit(v: &[u8; FILE], reg: u8, i: usize) -> bool {
    let at = usize::from(reg).saturating_mul(VLENB).saturating_add(i / 8);
    v.get(at).is_some_and(|byte| byte.wrapping_shr((i % 8) as u32) & 1 == 1)
}

pub(crate) fn set_bit(v: &mut [u8; FILE], reg: u8, i: usize, value: bool) {
    let at = usize::from(reg).saturating_mul(VLENB).saturating_add(i / 8);
    if let Some(byte) = v.get_mut(at) {
        let m = 1_u8.wrapping_shl((i % 8) as u32);
        *byte = if value { *byte | m } else { *byte & !m };
    }
}

/// The low `bits` bits of `x`, sign-extended.
pub(crate) fn sext(x: u64, bits: u32) -> i64 {
    let shift = 64_u32.saturating_sub(bits);
    (x.wrapping_shl(shift) as i64).wrapping_shr(shift)
}

/// The low `bits` bits of `x`.
pub(crate) fn trunc(x: u64, bits: u32) -> u64 {
    if bits >= 64 { x } else { x & 1_u64.wrapping_shl(bits).wrapping_sub(1) }
}

/// The scalar or immediate operand of a `.vx` / `.vi` / `.vf` instruction.
pub(crate) fn scalar(a: &VArith, s: Scalars, unsigned_imm: bool) -> u64 {
    match a.src {
        Src::X => s.x1,
        Src::F => s.f1,
        Src::I if unsigned_imm => u64::from(a.rs1),
        Src::I | Src::V => a.simm() as u64,
    }
}
