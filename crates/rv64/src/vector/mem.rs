//! Vector loads and stores.
//!
//! A load writes its registers only once every element it reads has been read, so a fault
//! leaves them as they were (and `vstart` at 0); a fault-only-first load shortens `vl`
//! instead when the fault is past element 0. A store writes element by element; when one
//! faults, the elements before it are in memory and `vstart` names it, as the specification
//! has it. An unmasked unit-stride access from element 0 is one access of the bus, which
//! completes or fails as a whole.

use super::{bit, get, group_ok, regs, set, Scalars, VFault, Vregs, FILE, VLENB};
use crate::bus::Bus;
use crate::decode::vector::{Mop, Unit, VMem};

pub(super) fn execute<B: Bus + ?Sized>(vr: &mut Vregs, m: &VMem, s: Scalars, bus: &mut B) -> Result<(), VFault> {
    match m.unit {
        Unit::Whole => whole(vr, m, s.x1, bus)?,
        Unit::Mask => mask(vr, m, s.x1, bus)?,
        Unit::Normal | Unit::FaultFirst => elements(vr, m, s, bus)?,
    }
    vr.vstart = 0;
    Ok(())
}

/// Where element `i` of a field is, and in which registers.
struct Plan {
    /// Bytes of a data element.
    eew: usize,
    /// Bytes of an index, for an indexed access.
    ieew: usize,
    /// Registers per field.
    group: u8,
    base: u64,
    /// Bytes between elements, for unit-stride and strided accesses.
    stride: u64,
}

fn plan(vr: &Vregs, m: &VMem, s: Scalars) -> Result<Plan, VFault> {
    let cfg = vr.config()?;
    let (eew, ieew) = match m.mop {
        Mop::Indexed => (cfg.sew, usize::from(m.eew)),
        Mop::Unit | Mop::Strided => (usize::from(m.eew), 0),
    };
    let emul = cfg.emul(eew).ok_or(VFault::Illegal)?;
    let group = regs(emul);
    let span = u32::from(group).saturating_mul(u32::from(m.nf));
    if !group_ok(m.vd, emul) || span > 8 || u32::from(m.vd).saturating_add(span) > 32 {
        return Err(VFault::Illegal);
    }
    if m.mop == Mop::Indexed {
        match cfg.emul(ieew) {
            Some(iemul) if group_ok(m.rs2, iemul) => {}
            _ => return Err(VFault::Illegal),
        }
    }
    // A masked load may not write the mask.
    if !m.store && !m.vm && m.vd == 0 {
        return Err(VFault::Illegal);
    }
    let stride = match m.mop {
        Mop::Unit => (eew as u64).wrapping_mul(u64::from(m.nf)),
        Mop::Strided => s.x2,
        Mop::Indexed => 0,
    };
    Ok(Plan { eew, ieew, group, base: s.x1, stride })
}

fn elements<B: Bus + ?Sized>(vr: &mut Vregs, m: &VMem, s: Scalars, bus: &mut B) -> Result<(), VFault> {
    let p = plan(vr, m, s)?;
    let (vl, vstart) = (vr.vl as usize, vr.vstart as usize);
    if vstart >= vl {
        return Ok(());
    }
    if m.mop == Mop::Unit && m.nf == 1 && m.vm && vstart == 0 && contiguous(vr, m, &p, vl, bus) {
        return Ok(());
    }
    let mut regs_after = vr.v;
    for i in vstart..vl {
        if !m.vm && !bit(&vr.v, 0, i) {
            continue;
        }
        let at = match m.mop {
            Mop::Indexed => p.base.wrapping_add(get(&vr.v, m.rs2, p.ieew, i)),
            Mop::Unit | Mop::Strided => p.base.wrapping_add((i as u64).wrapping_mul(p.stride)),
        };
        for f in 0..m.nf {
            let addr = at.wrapping_add(u64::from(f).wrapping_mul(p.eew as u64));
            let reg = m.vd.saturating_add(f.saturating_mul(p.group));
            if m.store {
                let value = get(&vr.v, reg, p.eew, i).to_le_bytes();
                if let Err(refused) = bus.store(addr, value.get(..p.eew).unwrap_or_default()) {
                    vr.vstart = i as u64;
                    return Err(VFault::Store { addr: refused.addr });
                }
                continue;
            }
            let mut bytes = [0_u8; 8];
            if let Err(refused) = bus.load(addr, bytes.get_mut(..p.eew).unwrap_or_default()) {
                if m.unit == Unit::FaultFirst && i > 0 {
                    vr.v = regs_after;
                    vr.vl = i as u64;
                    return Ok(());
                }
                return Err(VFault::Load { addr: refused.addr });
            }
            set(&mut regs_after, reg, p.eew, i, u64::from_le_bytes(bytes));
        }
    }
    if !m.store {
        vr.v = regs_after;
    }
    Ok(())
}

/// An unmasked unit-stride access of one field from element 0, as one access. Returns
/// `false` when it could not be made, for the caller to go element by element: it then
/// reports the fault, or for a fault-only-first load shortens `vl`.
fn contiguous<B: Bus + ?Sized>(vr: &mut Vregs, m: &VMem, p: &Plan, vl: usize, bus: &mut B) -> bool {
    let start = usize::from(m.vd).saturating_mul(VLENB);
    let end = start.saturating_add(vl.saturating_mul(p.eew)).min(FILE);
    let Some(bytes) = vr.v.get_mut(start..end) else { return false };
    if m.store {
        bus.store(p.base, bytes).is_ok()
    } else {
        let mut read = [0_u8; FILE];
        let Some(buf) = read.get_mut(..bytes.len()) else { return false };
        if bus.load(p.base, buf).is_err() {
            return false;
        }
        bytes.copy_from_slice(buf);
        true
    }
}

/// `vl<n>r.v` and `vs<n>r.v`: `n` whole registers, whatever `vtype` and `vl` are, from element
/// `vstart` of the access's element width.
fn whole<B: Bus + ?Sized>(vr: &mut Vregs, m: &VMem, base: u64, bus: &mut B) -> Result<(), VFault> {
    let emul = m.nf.trailing_zeros() as i8;
    if !group_ok(m.vd, emul) {
        return Err(VFault::Illegal);
    }
    let total = usize::from(m.nf).saturating_mul(VLENB);
    let skip = (vr.vstart as usize).saturating_mul(usize::from(m.eew)).min(total);
    let start = usize::from(m.vd).saturating_mul(VLENB);
    transfer(vr, m.store, start.saturating_add(skip), start.saturating_add(total), base.wrapping_add(skip as u64), bus)
}

/// `vlm.v` and `vsm.v`: `ceil(vl / 8)` bytes, from byte `vstart`.
fn mask<B: Bus + ?Sized>(vr: &mut Vregs, m: &VMem, base: u64, bus: &mut B) -> Result<(), VFault> {
    vr.config()?;
    let len = (vr.vl as usize).div_ceil(8);
    let skip = (vr.vstart as usize).min(len);
    let start = usize::from(m.vd).saturating_mul(VLENB);
    transfer(vr, m.store, start.saturating_add(skip), start.saturating_add(len), base.wrapping_add(skip as u64), bus)
}

/// Moves register file bytes `from..to` to or from memory at `addr`, as one access.
fn transfer<B: Bus + ?Sized>(vr: &mut Vregs, store: bool, from: usize, to: usize, addr: u64, bus: &mut B) -> Result<(), VFault> {
    let Some(bytes) = vr.v.get_mut(from..to) else { return Err(VFault::Illegal) };
    if store {
        return bus.store(addr, bytes).map_err(|refused| VFault::Store { addr: refused.addr });
    }
    let mut read = [0_u8; FILE];
    let buf = read.get_mut(..bytes.len()).unwrap_or_default();
    bus.load(addr, buf).map_err(|refused| VFault::Load { addr: refused.addr })?;
    bytes.copy_from_slice(buf);
    Ok(())
}
