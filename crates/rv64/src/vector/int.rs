//! Integer and fixed-point arithmetic, comparisons into a mask, carries, merges and
//! extensions.

use super::fixed::{clamp_s, clamp_u, round_s, round_u};
use super::{bit, get, scalar, set, set_bit, sext, trunc, Cx, Scalars, VFault, Vregs};
use crate::decode::vector::{Src, VArith, VOp};

#[rustfmt::skip]
pub(super) const fn handles(op: VOp) -> bool {
    use VOp::*;
    matches!(op,
        Add | Sub | Rsub | Minu | Min | Maxu | Max | And | Or | Xor | Sll | Srl | Sra
        | Mul | Mulh | Mulhu | Mulhsu | Divu | Div | Remu | Rem | Macc | Nmsac | Madd | Nmsub
        | Saddu | Sadd | Ssubu | Ssub | Aaddu | Aadd | Asubu | Asub | Smul | Ssrl | Ssra
        | Waddu | Wadd | Wsubu | Wsub | WadduW | WaddW | WsubuW | WsubW | Wmulu | Wmul | Wmulsu
        | Wmaccu | Wmacc | Wmaccsu | Wmaccus | Nsrl | Nsra | Nclipu | Nclip
        | Adc | Madc | Sbc | Msbc | Mseq | Msne | Msltu | Mslt | Msleu | Msle | Msgtu | Msgt
        | Merge | Zext2 | Sext2 | Zext4 | Sext4 | Zext8 | Sext8)
}

/// Whether the immediate form of `op` takes its immediate unsigned.
const fn unsigned_imm(op: VOp) -> bool {
    use VOp::*;
    matches!(op, Sll | Srl | Sra | Ssrl | Ssra | Nsrl | Nsra | Nclipu | Nclip)
}

pub(super) fn execute(vr: &mut Vregs, cx: &Cx, a: &VArith, s: Scalars) -> Result<(), VFault> {
    use VOp::*;
    match a.op {
        Zext2 | Sext2 | Zext4 | Sext4 | Zext8 | Sext8 => extend(vr, cx, a),
        Adc | Sbc | Madc | Msbc => carry(vr, cx, a, s),
        Mseq | Msne | Msltu | Mslt | Msleu | Msle | Msgtu | Msgt => compare(vr, cx, a, s),
        Waddu | Wadd | Wsubu | Wsub | WadduW | WaddW | WsubuW | WsubW | Wmulu | Wmul | Wmulsu | Wmaccu
        | Wmacc | Wmaccsu | Wmaccus => widen(vr, cx, a, s),
        Nsrl | Nsra | Nclipu | Nclip => narrow(vr, cx, a, s),
        Merge => merge(vr, cx, a, s),
        _ => same_width(vr, cx, a, s),
    }
}

/// The second operand of element `i`: `vs1[i]`, or the scalar `x` for the other forms.
fn operand(v: &[u8; 512], a: &VArith, eew: usize, i: usize, x: u64) -> u64 {
    if a.src == Src::V { get(v, a.rs1, eew, i) } else { x }
}

/// Every operand of SEW bits. Groups of the same EEW are either the same registers or
/// disjoint, so element `i` can be written as soon as it is computed.
fn same_width(vr: &mut Vregs, cx: &Cx, a: &VArith, s: Scalars) -> Result<(), VFault> {
    let (sew, bits) = (cx.cfg.sew, cx.bits());
    cx.group(a.vd, sew)?;
    cx.group(a.vs2, sew)?;
    if a.src == Src::V {
        cx.group(a.rs1, sew)?;
    }
    let x = trunc(scalar(a, s, unsigned_imm(a.op)), bits);
    let rm = vr.vxrm();
    let mut sat = false;
    for i in cx.vstart..cx.vl {
        if !cx.active(&vr.v, i) {
            continue;
        }
        let (b, o, d) = (get(&vr.v, a.vs2, sew, i), operand(&vr.v, a, sew, i, x), get(&vr.v, a.vd, sew, i));
        let r = element(a.op, b, o, d, bits, rm, &mut sat);
        set(&mut vr.v, a.vd, sew, i, trunc(r, bits));
    }
    if sat {
        vr.saturated();
    }
    Ok(())
}

/// One element of a same-width instruction: `b` is `vs2[i]`, `o` the other source, `d` the
/// old `vd[i]`, all zero-extended from `bits`.
#[rustfmt::skip]
fn element(op: VOp, b: u64, o: u64, d: u64, bits: u32, rm: u64, sat: &mut bool) -> u64 {
    use VOp::*;
    let (sb, so) = (sext(b, bits), sext(o, bits));
    let shamt = (o & u64::from(bits.saturating_sub(1))) as u32;
    let wide = |x: i64| i128::from(x);
    match op {
        Add => b.wrapping_add(o),
        Sub => b.wrapping_sub(o),
        Rsub => o.wrapping_sub(b),
        Minu => b.min(o),
        Maxu => b.max(o),
        Min => if sb < so { b } else { o },
        Max => if sb > so { b } else { o },
        And => b & o,
        Or => b | o,
        Xor => b ^ o,
        Sll => b.wrapping_shl(shamt),
        Srl => b.wrapping_shr(shamt),
        Sra => sb.wrapping_shr(shamt) as u64,
        Mul => b.wrapping_mul(o),
        Mulh => wide(sb).wrapping_mul(wide(so)).wrapping_shr(bits) as u64,
        Mulhu => u128::from(b).wrapping_mul(u128::from(o)).wrapping_shr(bits) as u64,
        Mulhsu => wide(sb).wrapping_mul(i128::from(o)).wrapping_shr(bits) as u64,
        Divu => b.checked_div(o).unwrap_or(u64::MAX),
        Remu => b.checked_rem(o).unwrap_or(b),
        // Division by zero gives all ones, the remainder the dividend; the one overflow,
        // the most negative value by -1, gives that value and remainder 0.
        Div => match sb.checked_div(so) { Some(q) => q as u64, None if so == 0 => u64::MAX, None => b },
        Rem => match sb.checked_rem(so) { Some(r) => r as u64, None if so == 0 => b, None => 0 },
        Macc => o.wrapping_mul(b).wrapping_add(d),
        Nmsac => d.wrapping_sub(o.wrapping_mul(b)),
        Madd => o.wrapping_mul(d).wrapping_add(b),
        Nmsub => b.wrapping_sub(o.wrapping_mul(d)),
        Saddu => clamp_u(u128::from(b).wrapping_add(u128::from(o)), bits, sat),
        Sadd => clamp_s(wide(sb).wrapping_add(wide(so)), bits, sat),
        Ssubu => if b < o { *sat = true; 0 } else { b.wrapping_sub(o) },
        Ssub => clamp_s(wide(sb).wrapping_sub(wide(so)), bits, sat),
        // Averages are computed in SEW + 1 bits; the result is truncated to SEW.
        Aaddu => round_u(u128::from(b).wrapping_add(u128::from(o)), 1, rm) as u64,
        Aadd => round_s(wide(sb).wrapping_add(wide(so)), 1, rm) as u64,
        Asubu => round_s(i128::from(b).wrapping_sub(i128::from(o)), 1, rm) as u64,
        Asub => round_s(wide(sb).wrapping_sub(wide(so)), 1, rm) as u64,
        Smul => clamp_s(round_s(wide(sb).wrapping_mul(wide(so)), bits.saturating_sub(1), rm), bits, sat),
        Ssrl => round_u(u128::from(b), shamt, rm) as u64,
        Ssra => round_s(wide(sb), shamt, rm) as u64,
        _ => d,
    }
}

/// Destination of 2 * SEW: SEW is at most 32, and EMUL = 2 * LMUL at most 8.
fn widen(vr: &mut Vregs, cx: &Cx, a: &VArith, s: Scalars) -> Result<(), VFault> {
    use VOp::*;
    let (sew, bits) = (cx.cfg.sew, cx.bits());
    let wsew = sew.saturating_mul(2);
    if sew > 4 {
        return Err(VFault::Illegal);
    }
    let wide_vs2 = matches!(a.op, WadduW | WaddW | WsubuW | WsubW);
    cx.group(a.vd, wsew)?;
    cx.group(a.vs2, if wide_vs2 { wsew } else { sew })?;
    if a.src == Src::V {
        cx.group(a.rs1, sew)?;
    }
    let x = trunc(scalar(a, s, false), bits);
    let src = vr.v;
    let wbits = bits.saturating_mul(2);
    for i in cx.vstart..cx.vl {
        if !cx.active(&src, i) {
            continue;
        }
        let b = get(&src, a.vs2, if wide_vs2 { wsew } else { sew }, i);
        let o = operand(&src, a, sew, i, x);
        let d = get(&src, a.vd, wsew, i);
        let (zb, sb, zo, so) = (b, sext(b, bits) as u64, o, sext(o, bits) as u64);
        let r = match a.op {
            Waddu => zb.wrapping_add(zo),
            Wadd => sb.wrapping_add(so),
            Wsubu => zb.wrapping_sub(zo),
            Wsub => sb.wrapping_sub(so),
            WadduW => b.wrapping_add(zo),
            WaddW => b.wrapping_add(so),
            WsubuW => b.wrapping_sub(zo),
            WsubW => b.wrapping_sub(so),
            Wmulu => zb.wrapping_mul(zo),
            Wmul => sb.wrapping_mul(so),
            Wmulsu => sb.wrapping_mul(zo),
            Wmaccu => d.wrapping_add(zo.wrapping_mul(zb)),
            Wmacc => d.wrapping_add(so.wrapping_mul(sb)),
            Wmaccsu => d.wrapping_add(so.wrapping_mul(zb)),
            _ => d.wrapping_add(zo.wrapping_mul(sb)), // Wmaccus
        };
        set(&mut vr.v, a.vd, wsew, i, trunc(r, wbits));
    }
    Ok(())
}

/// `vs2` of 2 * SEW, destination of SEW.
fn narrow(vr: &mut Vregs, cx: &Cx, a: &VArith, s: Scalars) -> Result<(), VFault> {
    let (sew, bits) = (cx.cfg.sew, cx.bits());
    let (wsew, wbits) = (sew.saturating_mul(2), bits.saturating_mul(2));
    if sew > 4 {
        return Err(VFault::Illegal);
    }
    cx.group(a.vd, sew)?;
    cx.group(a.vs2, wsew)?;
    if a.src == Src::V {
        cx.group(a.rs1, sew)?;
    }
    let x = trunc(scalar(a, s, true), bits);
    let rm = vr.vxrm();
    let mut sat = false;
    let src = vr.v;
    for i in cx.vstart..cx.vl {
        if !cx.active(&src, i) {
            continue;
        }
        let b = get(&src, a.vs2, wsew, i);
        let shamt = (operand(&src, a, sew, i, x) & u64::from(wbits.saturating_sub(1))) as u32;
        let r = match a.op {
            VOp::Nsrl => b.wrapping_shr(shamt),
            VOp::Nsra => sext(b, wbits).wrapping_shr(shamt) as u64,
            VOp::Nclipu => clamp_u(round_u(u128::from(b), shamt, rm), bits, &mut sat),
            _ => clamp_s(round_s(i128::from(sext(b, wbits)), shamt, rm), bits, &mut sat),
        };
        set(&mut vr.v, a.vd, sew, i, trunc(r, bits));
    }
    if sat {
        vr.saturated();
    }
    Ok(())
}

/// `vadc` and `vsbc` write sums; `vmadc` and `vmsbc` write the carry or borrow out as a
/// mask. The carry in is `v0` when `vm` is 0; nothing is masked.
fn carry(vr: &mut Vregs, cx: &Cx, a: &VArith, s: Scalars) -> Result<(), VFault> {
    let (sew, bits) = (cx.cfg.sew, cx.bits());
    let to_mask = matches!(a.op, VOp::Madc | VOp::Msbc);
    if !to_mask {
        cx.group(a.vd, sew)?;
    }
    cx.group(a.vs2, sew)?;
    if a.src == Src::V {
        cx.group(a.rs1, sew)?;
    }
    let x = trunc(scalar(a, s, false), bits);
    let src = vr.v;
    for i in cx.vstart..cx.vl {
        let (b, o) = (u128::from(get(&src, a.vs2, sew, i)), u128::from(operand(&src, a, sew, i, x)));
        let c = u128::from(!a.vm && bit(&src, 0, i));
        let add = matches!(a.op, VOp::Adc | VOp::Madc);
        let r = if add { b.wrapping_add(o).wrapping_add(c) } else { b.wrapping_sub(o).wrapping_sub(c) };
        if to_mask {
            let out = if add { r.wrapping_shr(bits) & 1 == 1 } else { b < o.wrapping_add(c) };
            set_bit(&mut vr.v, a.vd, i, out);
        } else {
            set(&mut vr.v, a.vd, sew, i, trunc(r as u64, bits));
        }
    }
    Ok(())
}

fn compare(vr: &mut Vregs, cx: &Cx, a: &VArith, s: Scalars) -> Result<(), VFault> {
    use VOp::*;
    let (sew, bits) = (cx.cfg.sew, cx.bits());
    cx.group(a.vs2, sew)?;
    if a.src == Src::V {
        cx.group(a.rs1, sew)?;
    }
    let x = trunc(scalar(a, s, false), bits);
    let src = vr.v;
    for i in cx.vstart..cx.vl {
        if !cx.active(&src, i) {
            continue;
        }
        let (b, o) = (get(&src, a.vs2, sew, i), operand(&src, a, sew, i, x));
        let (sb, so) = (sext(b, bits), sext(o, bits));
        let r = match a.op {
            Mseq => b == o,
            Msne => b != o,
            Msltu => b < o,
            Mslt => sb < so,
            Msleu => b <= o,
            Msle => sb <= so,
            Msgtu => b > o,
            _ => sb > so,
        };
        set_bit(&mut vr.v, a.vd, i, r);
    }
    Ok(())
}

/// `vmerge` (masked: `v0` chooses the source of every element) and `vmv.v.*` (unmasked).
fn merge(vr: &mut Vregs, cx: &Cx, a: &VArith, s: Scalars) -> Result<(), VFault> {
    let (sew, bits) = (cx.cfg.sew, cx.bits());
    cx.group(a.vd, sew)?;
    if !a.vm {
        cx.group(a.vs2, sew)?;
    }
    if a.src == Src::V {
        cx.group(a.rs1, sew)?;
    }
    let x = trunc(scalar(a, s, false), bits);
    for i in cx.vstart..cx.vl {
        let take = a.vm || bit(&vr.v, 0, i);
        let r = if take { operand(&vr.v, a, sew, i, x) } else { get(&vr.v, a.vs2, sew, i) };
        set(&mut vr.v, a.vd, sew, i, r);
    }
    Ok(())
}

/// `vzext.vf<n>` and `vsext.vf<n>`: the source has SEW / n bits per element.
fn extend(vr: &mut Vregs, cx: &Cx, a: &VArith) -> Result<(), VFault> {
    use VOp::*;
    let sew = cx.cfg.sew;
    let factor = match a.op {
        Zext2 | Sext2 => 2,
        Zext4 | Sext4 => 4,
        _ => 8,
    };
    let eew = sew.checked_div(factor).filter(|e| *e >= 1).ok_or(VFault::Illegal)?;
    cx.group(a.vd, sew)?;
    cx.group(a.vs2, eew)?;
    let signed = matches!(a.op, Sext2 | Sext4 | Sext8);
    let ebits = (eew as u32).saturating_mul(8);
    let src = vr.v;
    for i in cx.vstart..cx.vl {
        if !cx.active(&src, i) {
            continue;
        }
        let e = get(&src, a.vs2, eew, i);
        let r = if signed { sext(e, ebits) as u64 } else { e };
        set(&mut vr.v, a.vd, sew, i, r);
    }
    Ok(())
}
