//! Integer reductions, mask instructions, moves, slides, gathers and `vcompress`.

use super::fp::scalar_bits;
use super::{bit, get, group_ok, regs, scalar, set, set_bit, sext, trunc, Config, Cx, Scalars, VFault, Vregs, VLENB};
use crate::decode::vector::{Src, VArith, VOp};

pub(super) fn execute(vr: &mut Vregs, cx: &Cx, a: &VArith, s: Scalars) -> Result<u64, VFault> {
    use VOp::*;
    match a.op {
        Redsum | Redand | Redor | Redxor | Redminu | Redmin | Redmaxu | Redmax | Wredsumu | Wredsum => {
            reduce(vr, cx, a)?;
        }
        Mandn | Mand | Mor | Mxor | Morn | Mnand | Mnor | Mxnor => logic(vr, cx, a),
        Cpop | First => return scan(vr, cx, a),
        Msbf | Msof | Msif => set_first(vr, cx, a)?,
        Iota | Id => index(vr, cx, a)?,
        MvXS => return Ok(sext(get(&vr.v, a.vs2, cx.cfg.sew, 0), cx.bits()) as u64),
        MvSX => {
            if cx.vstart < cx.vl {
                set(&mut vr.v, a.vd, cx.cfg.sew, 0, s.x1);
            }
        }
        Slideup | Slidedown | Slide1up | Slide1down | Fslide1up | Fslide1down => slide(vr, cx, a, s)?,
        Rgather | Rgatherei16 => gather(vr, cx, a, s)?,
        Compress => compress(vr, cx, a)?,
        _ => return Err(VFault::Illegal),
    }
    Ok(0)
}

/// Nothing is written when `vl` is 0.
fn reduce(vr: &mut Vregs, cx: &Cx, a: &VArith) -> Result<(), VFault> {
    use VOp::*;
    let (sew, bits) = (cx.cfg.sew, cx.bits());
    let wide = matches!(a.op, Wredsumu | Wredsum);
    if (wide && sew > 4) || cx.vstart != 0 {
        return Err(VFault::Illegal);
    }
    cx.group(a.vs2, sew)?;
    if cx.vl == 0 {
        return Ok(());
    }
    let aeew = if wide { sew.saturating_mul(2) } else { sew };
    let mut acc = get(&vr.v, a.rs1, aeew, 0);
    for i in 0..cx.vl {
        if !cx.active(&vr.v, i) {
            continue;
        }
        let e = get(&vr.v, a.vs2, sew, i);
        let (sa, se) = (sext(acc, bits), sext(e, bits));
        acc = match a.op {
            Redsum => acc.wrapping_add(e),
            Redand => acc & e,
            Redor => acc | e,
            Redxor => acc ^ e,
            Redminu => acc.min(e),
            Redmaxu => acc.max(e),
            Redmin => if sa < se { acc } else { e },
            Redmax => if sa > se { acc } else { e },
            Wredsumu => acc.wrapping_add(e),
            _ => acc.wrapping_add(se as u64), // Wredsum
        };
    }
    set(&mut vr.v, a.vd, aeew, 0, acc);
    Ok(())
}

/// `vm*.mm`: bit by bit, so a destination that is a source is fine.
fn logic(vr: &mut Vregs, cx: &Cx, a: &VArith) {
    use VOp::*;
    for i in cx.vstart..cx.vl {
        let (x, y) = (bit(&vr.v, a.vs2, i), bit(&vr.v, a.rs1, i));
        let r = match a.op {
            Mandn => x && !y,
            Mand => x && y,
            Mor => x || y,
            Mxor => x != y,
            Morn => x || !y,
            Mnand => !(x && y),
            Mnor => !(x || y),
            _ => x == y, // Mxnor
        };
        set_bit(&mut vr.v, a.vd, i, r);
    }
}

/// `vcpop.m` and `vfirst.m`.
fn scan(vr: &Vregs, cx: &Cx, a: &VArith) -> Result<u64, VFault> {
    if cx.vstart != 0 {
        return Err(VFault::Illegal);
    }
    let mut set_bits = (0..cx.vl).filter(|i| cx.active(&vr.v, *i) && bit(&vr.v, a.vs2, *i));
    Ok(if a.op == VOp::Cpop {
        set_bits.count() as u64
    } else {
        set_bits.next().map_or(u64::MAX, |i| i as u64)
    })
}

/// `vmsbf.m`, `vmsif.m` and `vmsof.m`.
fn set_first(vr: &mut Vregs, cx: &Cx, a: &VArith) -> Result<(), VFault> {
    if cx.vstart != 0 {
        return Err(VFault::Illegal);
    }
    let src = vr.v;
    let mut found = false;
    for i in 0..cx.vl {
        if !cx.active(&src, i) {
            continue;
        }
        let b = bit(&src, a.vs2, i);
        let r = match a.op {
            VOp::Msbf => !found && !b,
            VOp::Msif => !found,
            _ => !found && b, // Msof
        };
        found |= b;
        set_bit(&mut vr.v, a.vd, i, r);
    }
    Ok(())
}

/// `viota.m` (a running count of the set bits of active elements) and `vid.v`.
fn index(vr: &mut Vregs, cx: &Cx, a: &VArith) -> Result<(), VFault> {
    let sew = cx.cfg.sew;
    cx.group(a.vd, sew)?;
    if a.op == VOp::Id {
        for i in cx.vstart..cx.vl {
            if cx.active(&vr.v, i) {
                set(&mut vr.v, a.vd, sew, i, i as u64);
            }
        }
        return Ok(());
    }
    if cx.vstart != 0 {
        return Err(VFault::Illegal);
    }
    let src = vr.v;
    let mut count = 0_u64;
    for i in 0..cx.vl {
        if !cx.active(&src, i) {
            continue;
        }
        set(&mut vr.v, a.vd, sew, i, count);
        if bit(&src, a.vs2, i) {
            count = count.wrapping_add(1);
        }
    }
    Ok(())
}

fn slide(vr: &mut Vregs, cx: &Cx, a: &VArith, s: Scalars) -> Result<(), VFault> {
    use VOp::*;
    let (sew, bits) = (cx.cfg.sew, cx.bits());
    cx.group(a.vd, sew)?;
    cx.group(a.vs2, sew)?;
    let x = match a.op {
        Fslide1up | Fslide1down if matches!(sew, 4 | 8) => scalar_bits(sew, s.f1),
        Fslide1up | Fslide1down => return Err(VFault::Illegal),
        Slide1up | Slide1down => trunc(s.x1, bits),
        _ => scalar(a, s, true),
    };
    let vlmax = cx.cfg.vlmax();
    let src = vr.v;
    for i in cx.vstart..cx.vl {
        if !cx.active(&src, i) {
            continue;
        }
        let up = |by: u64| (i as u64).checked_sub(by).map(|j| get(&src, a.vs2, sew, j as usize));
        let r = match a.op {
            Slideup => match up(x) {
                Some(e) => e,
                None => continue,
            },
            Slidedown => match (i as u64).checked_add(x) {
                Some(j) if j < vlmax => get(&src, a.vs2, sew, j as usize),
                _ => 0,
            },
            Slide1up | Fslide1up => up(1).unwrap_or(x),
            _ if i.saturating_add(1) < cx.vl => get(&src, a.vs2, sew, i.saturating_add(1)),
            _ => x,
        };
        set(&mut vr.v, a.vd, sew, i, r);
    }
    Ok(())
}

/// `vrgather` and `vrgatherei16`: an index at or past VLMAX gives 0.
fn gather(vr: &mut Vregs, cx: &Cx, a: &VArith, s: Scalars) -> Result<(), VFault> {
    let sew = cx.cfg.sew;
    let ieew = if a.op == VOp::Rgatherei16 { 2 } else { sew };
    cx.group(a.vd, sew)?;
    cx.group(a.vs2, sew)?;
    if a.src == Src::V {
        cx.group(a.rs1, ieew)?;
    }
    let x = scalar(a, s, true);
    let vlmax = cx.cfg.vlmax();
    let src = vr.v;
    for i in cx.vstart..cx.vl {
        if !cx.active(&src, i) {
            continue;
        }
        let index = if a.src == Src::V { get(&src, a.rs1, ieew, i) } else { x };
        let r = if index < vlmax { get(&src, a.vs2, sew, index as usize) } else { 0 };
        set(&mut vr.v, a.vd, sew, i, r);
    }
    Ok(())
}

/// `vcompress.vm`: `vs1` is the mask; elements past the packed ones are left alone.
fn compress(vr: &mut Vregs, cx: &Cx, a: &VArith) -> Result<(), VFault> {
    let sew = cx.cfg.sew;
    if cx.vstart != 0 {
        return Err(VFault::Illegal);
    }
    cx.group(a.vd, sew)?;
    cx.group(a.vs2, sew)?;
    let src = vr.v;
    let mut k = 0_usize;
    for i in 0..cx.vl {
        if bit(&src, a.rs1, i) {
            set(&mut vr.v, a.vd, sew, k, get(&src, a.vs2, sew, i));
            k = k.saturating_add(1);
        }
    }
    Ok(())
}

/// `vmv<n>r.v`: whole registers, from element `vstart` of the current SEW (of bytes when
/// `vtype` is not valid).
pub(super) fn move_whole(vr: &mut Vregs, a: &VArith) -> Result<u64, VFault> {
    let n = a.rs1.saturating_add(1);
    let emul = n.trailing_zeros() as i8;
    if !group_ok(a.vd, emul) || !group_ok(a.vs2, emul) || regs(emul) != n {
        return Err(VFault::Illegal);
    }
    let eew = Config::parse(vr.vtype).map_or(1, |cfg| cfg.sew);
    let total = usize::from(n).saturating_mul(VLENB);
    let start = (vr.vstart as usize).saturating_mul(eew).min(total);
    let from = usize::from(a.vs2).saturating_mul(VLENB);
    let to = usize::from(a.vd).saturating_mul(VLENB);
    let src = vr.v;
    if let (Some(dst), Some(s)) = (
        vr.v.get_mut(to.saturating_add(start)..to.saturating_add(total)),
        src.get(from.saturating_add(start)..from.saturating_add(total)),
    ) {
        dst.copy_from_slice(s);
    }
    vr.vstart = 0;
    Ok(0)
}
