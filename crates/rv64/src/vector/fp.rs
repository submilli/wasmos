//! Floating point, at SEW = 32 and 64, with the model of the scalar instructions
//! (`interp::float`): round to nearest, no flags, canonical NaNs from arithmetic.

use super::{approx, bit, get, set, set_bit, sext, trunc, Cx, Scalars, VFault, Vregs};
use crate::decode::vector::{Cvt, Src, VArith, VOp};
use crate::decode::Op;
use crate::interp::float::{boxed, classify, pick, unbox, CANONICAL_F32, CANONICAL_F64};

#[rustfmt::skip]
pub(super) const fn handles(op: VOp) -> bool {
    use VOp::*;
    matches!(op,
        Fadd | Fsub | Frsub | Fmul | Fdiv | Frdiv | Fmin | Fmax | Fsgnj | Fsgnjn | Fsgnjx
        | Fmacc | Fnmacc | Fmsac | Fnmsac | Fmadd | Fnmadd | Fmsub | Fnmsub
        | Fwadd | Fwsub | FwaddW | FwsubW | Fwmul | Fwmacc | Fwnmacc | Fwmsac | Fwnmsac
        | Mfeq | Mfle | Mflt | Mfne | Mfgt | Mfge | Fsqrt | Frsqrt7 | Frec7 | Fclass | Fmerge
        | Fcvt(_) | Fwcvt(_) | Fncvt(_) | Fredusum | Fredosum | Fredmin | Fredmax
        | Fwredusum | Fwredosum | FmvFS | FmvSF)
}

/// A float format. Arithmetic is spelled out per type: the lints refuse operators on a
/// generic type.
trait Fl: Copy + PartialOrd {
    const CANON: u64;
    const EXP: u32;
    const FRAC: u32;
    fn of(bits: u64) -> Self;
    fn raw(self) -> u64;
    fn nan(self) -> bool;
    fn negative(self) -> bool;
    fn add(self, b: Self) -> Self;
    fn sub(self, b: Self) -> Self;
    fn mul(self, b: Self) -> Self;
    fn div(self, b: Self) -> Self;
    fn neg(self) -> Self;
    fn root(self) -> Self;
    fn fma(self, b: Self, c: Self) -> Self;
}

macro_rules! float {
    ($t:ty, $bits:ty, $canon:expr, $exp:expr, $frac:expr) => {
        impl Fl for $t {
            const CANON: u64 = $canon;
            const EXP: u32 = $exp;
            const FRAC: u32 = $frac;
            fn of(bits: u64) -> Self {
                Self::from_bits(bits as $bits)
            }
            fn raw(self) -> u64 {
                u64::from(self.to_bits())
            }
            fn nan(self) -> bool {
                self.is_nan()
            }
            fn negative(self) -> bool {
                self.is_sign_negative()
            }
            fn add(self, b: Self) -> Self {
                self + b
            }
            fn sub(self, b: Self) -> Self {
                self - b
            }
            fn mul(self, b: Self) -> Self {
                self * b
            }
            fn div(self, b: Self) -> Self {
                self / b
            }
            fn neg(self) -> Self {
                -self
            }
            fn root(self) -> Self {
                self.sqrt()
            }
            fn fma(self, b: Self, c: Self) -> Self {
                self.mul_add(b, c)
            }
        }
    };
}

float!(f32, u32, CANONICAL_F32 as u64, 8, 23);
float!(f64, u64, CANONICAL_F64, 11, 52);

/// What an arithmetic instruction writes for `x`.
fn canon<F: Fl>(x: F) -> u64 {
    if x.nan() { F::CANON } else { x.raw() }
}

fn minmax<F: Fl>(op: VOp, a: F, b: F) -> u64 {
    let scalar = if matches!(op, VOp::Fmin | VOp::Fredmin) { Op::Fmin } else { Op::Fmax };
    match pick(a.nan(), b.nan(), a < b, a == b && a.negative(), scalar) {
        Some(true) => a.raw(),
        Some(false) => b.raw(),
        None => F::CANON,
    }
}

/// An element-wise instruction on elements `b` (`vs2`), `o` (the other source) and `d`
/// (the old destination).
#[rustfmt::skip]
fn element<F: Fl>(op: VOp, b: u64, o: u64, d: u64) -> u64 {
    use VOp::*;
    let (fb, fo, fd) = (F::of(b), F::of(o), F::of(d));
    let sign = 1_u64.wrapping_shl(F::EXP.wrapping_add(F::FRAC));
    match op {
        Fadd => canon(fb.add(fo)),
        Fsub => canon(fb.sub(fo)),
        Frsub => canon(fo.sub(fb)),
        Fmul => canon(fb.mul(fo)),
        Fdiv => canon(fb.div(fo)),
        Frdiv => canon(fo.div(fb)),
        Fmin | Fmax => minmax(op, fb, fo),
        Fsgnj => (b & !sign) | (o & sign),
        Fsgnjn => (b & !sign) | (!o & sign),
        Fsgnjx => b ^ (o & sign),
        Fmacc => canon(fo.fma(fb, fd)),
        Fnmacc => canon(fo.neg().fma(fb, fd.neg())),
        Fmsac => canon(fo.fma(fb, fd.neg())),
        Fnmsac => canon(fo.neg().fma(fb, fd)),
        Fmadd => canon(fo.fma(fd, fb)),
        Fnmadd => canon(fo.neg().fma(fd, fb.neg())),
        Fmsub => canon(fo.fma(fd, fb.neg())),
        Fnmsub => canon(fo.neg().fma(fd, fb)),
        Fsqrt => canon(fb.root()),
        Fclass => classify(b, F::EXP, F::FRAC),
        Frec7 => approx::rec7(b, F::EXP, F::FRAC),
        Frsqrt7 => approx::rsqrt7(b, F::EXP, F::FRAC),
        Mfeq => u64::from(fb == fo),
        Mfne => u64::from(fb != fo),
        Mflt => u64::from(fb < fo),
        Mfle => u64::from(fb <= fo),
        Mfgt => u64::from(fb > fo),
        Mfge => u64::from(fb >= fo),
        _ => d,
    }
}

fn at_width(sew: usize, op: VOp, b: u64, o: u64, d: u64) -> u64 {
    if sew == 4 { element::<f32>(op, b, o, d) } else { element::<f64>(op, b, o, d) }
}

/// SEW, if floating point exists at it.
fn float_sew(cx: &Cx) -> Result<usize, VFault> {
    match cx.cfg.sew {
        sew @ (4 | 8) => Ok(sew),
        _ => Err(VFault::Illegal),
    }
}

/// The float register `f1` as an element of `sew` bytes: a single that is not NaN-boxed is
/// the canonical NaN.
pub(super) fn scalar_bits(sew: usize, f1: u64) -> u64 {
    if sew == 4 { u64::from(unbox(f1).to_bits()) } else { f1 }
}

pub(super) fn execute(vr: &mut Vregs, cx: &Cx, a: &VArith, s: Scalars) -> Result<u64, VFault> {
    use VOp::*;
    match a.op {
        FmvFS => {
            let sew = float_sew(cx)?;
            let e = get(&vr.v, a.vs2, sew, 0);
            return Ok(if sew == 4 { boxed(e as u32) } else { e });
        }
        FmvSF => {
            let sew = float_sew(cx)?;
            if cx.vstart < cx.vl {
                set(&mut vr.v, a.vd, sew, 0, scalar_bits(sew, s.f1));
            }
        }
        Fcvt(kind) => convert(vr, cx, a, kind, 0)?,
        Fwcvt(kind) => convert(vr, cx, a, kind, 1)?,
        Fncvt(kind) => convert(vr, cx, a, kind, -1)?,
        Fwadd | Fwsub | FwaddW | FwsubW | Fwmul | Fwmacc | Fwnmacc | Fwmsac | Fwnmsac => widen(vr, cx, a, s)?,
        Fredusum | Fredosum | Fredmin | Fredmax | Fwredusum | Fwredosum => reduce(vr, cx, a)?,
        Mfeq | Mfle | Mflt | Mfne | Mfgt | Mfge => compare(vr, cx, a, s)?,
        Fmerge => merge(vr, cx, a, s)?,
        _ => same_width(vr, cx, a, s)?,
    }
    Ok(0)
}

fn same_width(vr: &mut Vregs, cx: &Cx, a: &VArith, s: Scalars) -> Result<(), VFault> {
    let sew = float_sew(cx)?;
    cx.group(a.vd, sew)?;
    cx.group(a.vs2, sew)?;
    let has_vs1 = a.src == Src::V && !matches!(a.op, VOp::Fsqrt | VOp::Frsqrt7 | VOp::Frec7 | VOp::Fclass);
    if has_vs1 {
        cx.group(a.rs1, sew)?;
    }
    let x = scalar_bits(sew, s.f1);
    for i in cx.vstart..cx.vl {
        if !cx.active(&vr.v, i) {
            continue;
        }
        let o = if has_vs1 { get(&vr.v, a.rs1, sew, i) } else { x };
        let r = at_width(sew, a.op, get(&vr.v, a.vs2, sew, i), o, get(&vr.v, a.vd, sew, i));
        set(&mut vr.v, a.vd, sew, i, r);
    }
    Ok(())
}

fn compare(vr: &mut Vregs, cx: &Cx, a: &VArith, s: Scalars) -> Result<(), VFault> {
    let sew = float_sew(cx)?;
    cx.group(a.vs2, sew)?;
    if a.src == Src::V {
        cx.group(a.rs1, sew)?;
    }
    let x = scalar_bits(sew, s.f1);
    let src = vr.v;
    for i in cx.vstart..cx.vl {
        if !cx.active(&src, i) {
            continue;
        }
        let o = if a.src == Src::V { get(&src, a.rs1, sew, i) } else { x };
        let r = at_width(sew, a.op, get(&src, a.vs2, sew, i), o, 0);
        set_bit(&mut vr.v, a.vd, i, r == 1);
    }
    Ok(())
}

/// `vfmerge.vfm` and `vfmv.v.f`: bits are copied, not rounded.
fn merge(vr: &mut Vregs, cx: &Cx, a: &VArith, s: Scalars) -> Result<(), VFault> {
    let sew = float_sew(cx)?;
    cx.group(a.vd, sew)?;
    if !a.vm {
        cx.group(a.vs2, sew)?;
    }
    let x = scalar_bits(sew, s.f1);
    for i in cx.vstart..cx.vl {
        let r = if a.vm || bit(&vr.v, 0, i) { x } else { get(&vr.v, a.vs2, sew, i) };
        set(&mut vr.v, a.vd, sew, i, r);
    }
    Ok(())
}

/// Widening arithmetic, single to double: SEW is 32.
fn widen(vr: &mut Vregs, cx: &Cx, a: &VArith, s: Scalars) -> Result<(), VFault> {
    use VOp::*;
    if cx.cfg.sew != 4 {
        return Err(VFault::Illegal);
    }
    let wide_vs2 = matches!(a.op, FwaddW | FwsubW);
    cx.group(a.vd, 8)?;
    cx.group(a.vs2, if wide_vs2 { 8 } else { 4 })?;
    if a.src == Src::V {
        cx.group(a.rs1, 4)?;
    }
    let single = |bits: u64| f64::from(f32::from_bits(bits as u32));
    let x = f64::from(unbox(s.f1));
    let src = vr.v;
    for i in cx.vstart..cx.vl {
        if !cx.active(&src, i) {
            continue;
        }
        let b = if wide_vs2 { f64::from_bits(get(&src, a.vs2, 8, i)) } else { single(get(&src, a.vs2, 4, i)) };
        let o = if a.src == Src::V { single(get(&src, a.rs1, 4, i)) } else { x };
        let d = f64::from_bits(get(&src, a.vd, 8, i));
        let r = match a.op {
            Fwadd | FwaddW => b + o,
            Fwsub | FwsubW => b - o,
            Fwmul => b * o,
            Fwmacc => o.mul_add(b, d),
            Fwnmacc => (-o).mul_add(b, -d),
            Fwmsac => o.mul_add(b, -d),
            _ => (-o).mul_add(b, d), // Fwnmsac
        };
        set(&mut vr.v, a.vd, 8, i, canon(r));
    }
    Ok(())
}

/// Sums are taken in element order, for the unordered forms too. Nothing is written when
/// `vl` is 0.
fn reduce(vr: &mut Vregs, cx: &Cx, a: &VArith) -> Result<(), VFault> {
    use VOp::*;
    let sew = float_sew(cx)?;
    let wide = matches!(a.op, Fwredusum | Fwredosum);
    if (wide && sew != 4) || cx.vstart != 0 {
        return Err(VFault::Illegal);
    }
    cx.group(a.vs2, sew)?;
    if cx.vl == 0 {
        return Ok(());
    }
    let aeew = if wide { 8 } else { sew };
    let mut acc = get(&vr.v, a.rs1, aeew, 0);
    for i in 0..cx.vl {
        if !cx.active(&vr.v, i) {
            continue;
        }
        let e = get(&vr.v, a.vs2, sew, i);
        acc = match (a.op, wide) {
            (_, true) => canon(f64::from_bits(acc) + f64::from(f32::from_bits(e as u32))),
            (Fredmin | Fredmax, _) if sew == 4 => minmax(a.op, f32::of(acc), f32::of(e)),
            (Fredmin | Fredmax, _) => minmax(a.op, f64::of(acc), f64::of(e)),
            _ => at_width(sew, Fadd, acc, e, 0),
        };
    }
    set(&mut vr.v, a.vd, aeew, 0, acc);
    Ok(())
}

/// The conversions; `scale` is 0 for `vfcvt`, 1 for `vfwcvt` (the destination is twice as
/// wide) and -1 for `vfncvt` (the source is).
fn convert(vr: &mut Vregs, cx: &Cx, a: &VArith, kind: Cvt, scale: i8) -> Result<(), VFault> {
    let sew = cx.cfg.sew;
    let double = sew.saturating_mul(2);
    let (from, to) = match scale {
        0 => (sew, sew),
        1 => (sew, double),
        _ => (double, sew),
    };
    let float = |eew: usize| matches!(eew, 4 | 8);
    let legal = match kind {
        Cvt::XuF | Cvt::XF | Cvt::RtzXuF | Cvt::RtzXF => float(from) && to <= 8,
        Cvt::FXu | Cvt::FX => float(to) && from <= 8,
        Cvt::FF => scale != 0 && float(from) && float(to),
        Cvt::RodFF => scale < 0 && from == 8,
    };
    if !legal {
        return Err(VFault::Illegal);
    }
    cx.group(a.vd, to)?;
    cx.group(a.vs2, from)?;
    let (fbits, tbits) = ((from as u32).saturating_mul(8), (to as u32).saturating_mul(8));
    let src = vr.v;
    for i in cx.vstart..cx.vl {
        if !cx.active(&src, i) {
            continue;
        }
        let e = get(&src, a.vs2, from, i);
        let value = |bits: u64| if from == 4 { f64::from(f32::from_bits(bits as u32)) } else { f64::from_bits(bits) };
        let r = match kind {
            Cvt::XuF => to_int(value(e), false, tbits, false),
            Cvt::XF => to_int(value(e), true, tbits, false),
            Cvt::RtzXuF => to_int(value(e), false, tbits, true),
            Cvt::RtzXF => to_int(value(e), true, tbits, true),
            Cvt::FXu => from_int(e, false, fbits, to),
            Cvt::FX => from_int(e, true, fbits, to),
            Cvt::FF if to == 8 => canon(value(e)),
            Cvt::FF => canon(value(e) as f32),
            Cvt::RodFF => round_odd(value(e)),
        };
        set(&mut vr.v, a.vd, to, i, trunc(r, tbits));
    }
    Ok(())
}

/// The saturating conversion of `x` to an integer of `bits` bits, rounding to nearest-even
/// or, with `rtz`, toward zero. A NaN converts to the largest value.
fn to_int(x: f64, signed: bool, bits: u32, rtz: bool) -> u64 {
    let r = if rtz { x.trunc() } else { x.round_ties_even() };
    let umax = trunc(u64::MAX, bits);
    if signed {
        let max = (umax >> 1) as i64;
        let min = max.wrapping_neg().wrapping_sub(1);
        if x.is_nan() { max as u64 } else { (r as i64).clamp(min, max) as u64 }
    } else if x.is_nan() {
        umax
    } else {
        (r as u64).min(umax)
    }
}

/// An integer of `bits` bits to a float of `to` bytes, rounded to nearest once.
fn from_int(x: u64, signed: bool, bits: u32, to: usize) -> u64 {
    let s = sext(x, bits);
    match (to, signed) {
        (4, true) => u64::from((s as f32).to_bits()),
        (4, false) => u64::from((x as f32).to_bits()),
        (_, true) => (s as f64).to_bits(),
        (_, false) => (x as f64).to_bits(),
    }
}

/// Double to single, rounding to odd: toward zero, and the lowest bit set if that was
/// inexact.
fn round_odd(x: f64) -> u64 {
    if x.is_nan() {
        return u64::from(CANONICAL_F32);
    }
    let near = x as f32;
    if f64::from(near) == x {
        return u64::from(near.to_bits());
    }
    let toward_zero = if f64::from(near).abs() > x.abs() { near.to_bits().wrapping_sub(1) } else { near.to_bits() };
    u64::from(toward_zero | 1)
}
