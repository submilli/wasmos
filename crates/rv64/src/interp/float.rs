//! F and D, and the floating-point CSRs, with the meaning the translator gives them
//! (`crates/rv64-aot/src/lower/fp.rs`). The two are compared bit for bit
//! (`crates/vm/tests/rv64_fp_differential.rs`).
//!
//! A float register holds raw bits. A single-precision value is NaN-boxed, as on hardware:
//! the low 32 bits hold it and the high 32 bits are all ones; a single read from a register
//! that is not boxed is the canonical NaN.
//!
//! The floating-point model is WebAssembly's, on both sides (`docs/arch.md` §8.4, `docs/abi.md`
//! §12.5), and differs from RISC-V only in state most programs never look at:
//! - the accrued exception flags (`fflags`) are not updated;
//! - arithmetic rounds to nearest-even whatever the rounding mode: the dynamic mode in `frm`,
//!   and a static mode on anything but a float-to-integer conversion, are ignored.
//!
//! Every NaN an arithmetic instruction produces is the canonical one, as RISC-V specifies.
//! Moves, loads, stores and sign injection keep a NaN's bits.

use super::{load, store, Event, Fault};
use crate::bus::Bus;
use crate::cpu::{Cpu, FCSR_MASK};
use crate::decode::{Inst, Op, COUNTER_CSRS};

const BOX: u64 = 0xffff_ffff_0000_0000;
pub(crate) const CANONICAL_F32: u32 = 0x7fc0_0000;
pub(crate) const CANONICAL_F64: u64 = 0x7ff8_0000_0000_0000;
const SIGN_F32: u32 = 0x8000_0000;
const SIGN_F64: u64 = 0x8000_0000_0000_0000;

/// The single-precision value in a register holding `bits`.
pub(crate) fn unbox(bits: u64) -> f32 {
    if bits & BOX == BOX {
        f32::from_bits(bits as u32)
    } else {
        f32::from_bits(CANONICAL_F32)
    }
}

pub(crate) const fn boxed(bits: u32) -> u64 {
    BOX | bits as u64
}

/// What an arithmetic instruction writes for a single-precision result.
fn arith_f32(value: f32) -> u64 {
    boxed(if value.is_nan() { CANONICAL_F32 } else { value.to_bits() })
}

/// What an arithmetic instruction writes for a double-precision result.
fn arith_f64(value: f64) -> u64 {
    if value.is_nan() { CANONICAL_F64 } else { value.to_bits() }
}

/// Executes a floating-point instruction other than a CSR access; it writes its own
/// destination.
pub(super) fn execute<B: Bus + ?Sized>(cpu: &mut Cpu, bus: &mut B, inst: &Inst) -> Result<(), Event> {
    if inst.dbl { double(cpu, bus, inst) } else { single(cpu, bus, inst) }
}

/// Writes the integer result of a conversion, comparison or move.
fn set_int(cpu: &mut Cpu, inst: &Inst, value: u64) -> Result<(), Event> {
    cpu.set_x(inst.rd, value);
    Ok(())
}

#[rustfmt::skip]
fn single<B: Bus + ?Sized>(cpu: &mut Cpu, bus: &mut B, inst: &Inst) -> Result<(), Event> {
    use Op::*;
    let (raw1, raw2) = (cpu.f(inst.rs1), cpu.f(inst.rs2));
    let (a, b, c) = (unbox(raw1), unbox(raw2), unbox(cpu.f(inst.rs3)));
    let addr = cpu.x(inst.rs1).wrapping_add(inst.imm as u64);
    let bits = match inst.op {
        Fl => boxed(load(bus, addr, 4)? as u32),
        // `fsw` stores the low half whatever the register holds.
        Fs => return store(bus, addr, raw2, 4),
        Fadd => arith_f32(a + b),
        Fsub => arith_f32(a - b),
        Fmul => arith_f32(a * b),
        Fdiv => arith_f32(a / b),
        Fsqrt => arith_f32(a.sqrt()),
        Fmadd => arith_f32(a.mul_add(b, c)),
        Fmsub => arith_f32(a.mul_add(b, -c)),
        Fnmsub => arith_f32((-a).mul_add(b, c)),
        Fnmadd => arith_f32((-a).mul_add(b, -c)),
        Fmin | Fmax => match pick(a.is_nan(), b.is_nan(), a < b, a == b && a.is_sign_negative(), inst.op) {
            Some(true) => boxed(a.to_bits()),
            Some(false) => boxed(b.to_bits()),
            None => boxed(CANONICAL_F32),
        },
        Fsgnj | Fsgnjn | Fsgnjx => {
            let (a, b) = (a.to_bits(), b.to_bits());
            let sign = match inst.op {
                Fsgnj => b,
                Fsgnjn => !b,
                _ => a ^ b,
            };
            boxed((a & !SIGN_F32) | (sign & SIGN_F32))
        }
        // `fcvt.s.d`: the source is double precision.
        FcvtFloat => arith_f32(f64::from_bits(raw1) as f32),
        FcvtToInt => return set_int(cpu, inst, to_int(a.is_nan(), round_f32(a, inst.rm).into(), inst.rs2)),
        FcvtFromInt => {
            let x = cpu.x(inst.rs1);
            boxed(match inst.rs2 {
                0 => x as i32 as f32,
                1 => x as u32 as f32,
                2 => x as i64 as f32,
                _ => x as f32,
            }.to_bits())
        }
        FmvToInt => return set_int(cpu, inst, raw1 as u32 as i32 as u64),
        FmvFromInt => boxed(cpu.x(inst.rs1) as u32),
        Feq => return set_int(cpu, inst, u64::from(a == b)),
        Flt => return set_int(cpu, inst, u64::from(a < b)),
        Fle => return set_int(cpu, inst, u64::from(a <= b)),
        Fclass => return set_int(cpu, inst, classify(u64::from(a.to_bits()), 8, 23)),
        _ => return Err(Event::Fault(Fault::Illegal)),
    };
    cpu.set_f(inst.rd, bits);
    Ok(())
}

#[rustfmt::skip]
fn double<B: Bus + ?Sized>(cpu: &mut Cpu, bus: &mut B, inst: &Inst) -> Result<(), Event> {
    use Op::*;
    let (raw1, raw2) = (cpu.f(inst.rs1), cpu.f(inst.rs2));
    let (a, b, c) = (f64::from_bits(raw1), f64::from_bits(raw2), f64::from_bits(cpu.f(inst.rs3)));
    let addr = cpu.x(inst.rs1).wrapping_add(inst.imm as u64);
    let bits = match inst.op {
        Fl => load(bus, addr, 8)?,
        Fs => return store(bus, addr, raw2, 8),
        Fadd => arith_f64(a + b),
        Fsub => arith_f64(a - b),
        Fmul => arith_f64(a * b),
        Fdiv => arith_f64(a / b),
        Fsqrt => arith_f64(a.sqrt()),
        Fmadd => arith_f64(a.mul_add(b, c)),
        Fmsub => arith_f64(a.mul_add(b, -c)),
        Fnmsub => arith_f64((-a).mul_add(b, c)),
        Fnmadd => arith_f64((-a).mul_add(b, -c)),
        Fmin | Fmax => match pick(a.is_nan(), b.is_nan(), a < b, a == b && a.is_sign_negative(), inst.op) {
            Some(true) => raw1,
            Some(false) => raw2,
            None => CANONICAL_F64,
        },
        Fsgnj | Fsgnjn | Fsgnjx => {
            let sign = match inst.op {
                Fsgnj => raw2,
                Fsgnjn => !raw2,
                _ => raw1 ^ raw2,
            };
            (raw1 & !SIGN_F64) | (sign & SIGN_F64)
        }
        // `fcvt.d.s`: the source is single precision.
        FcvtFloat => arith_f64(f64::from(unbox(raw1))),
        FcvtToInt => return set_int(cpu, inst, to_int(a.is_nan(), round_f64(a, inst.rm), inst.rs2)),
        FcvtFromInt => {
            let x = cpu.x(inst.rs1);
            match inst.rs2 {
                0 => f64::from(x as i32),
                1 => f64::from(x as u32),
                2 => x as i64 as f64,
                _ => x as f64,
            }.to_bits()
        }
        FmvToInt => return set_int(cpu, inst, raw1),
        FmvFromInt => cpu.x(inst.rs1),
        Feq => return set_int(cpu, inst, u64::from(a == b)),
        Flt => return set_int(cpu, inst, u64::from(a < b)),
        Fle => return set_int(cpu, inst, u64::from(a <= b)),
        Fclass => return set_int(cpu, inst, classify(raw1, 11, 52)),
        _ => return Err(Event::Fault(Fault::Illegal)),
    };
    cpu.set_f(inst.rd, bits);
    Ok(())
}

/// `fmin` / `fmax`: whether the result is the first operand (`Some(true)`), the second, or
/// the canonical NaN. A NaN operand gives the other one; `-0` is less than `+0`.
pub(crate) fn pick(a_nan: bool, b_nan: bool, less: bool, equal_and_a_negative: bool, op: Op) -> Option<bool> {
    match (a_nan, b_nan) {
        (true, true) => None,
        (true, false) => Some(false),
        (false, true) => Some(true),
        // Equal values differ only in the sign of a zero: `fmin` wants the negative one.
        _ if op == Op::Fmin => Some(less || equal_and_a_negative),
        _ => Some(!less && !equal_and_a_negative),
    }
}

/// Rounds `value` to an integral value in rounding mode `rm`, ahead of a conversion that
/// truncates. 1 is toward zero, 2 down, 3 up, 4 to nearest with ties away from zero; the
/// others, the dynamic mode (7) included, are nearest-even.
fn round_f64(value: f64, rm: u8) -> f64 {
    match rm {
        1 => value,
        2 => value.floor(),
        3 => value.ceil(),
        4 => {
            // The translator's sequence: `value - trunc(value)` is exact.
            let whole = value.trunc();
            if (value - whole).abs() >= 0.5 { whole + 1.0_f64.copysign(value) } else { whole }
        }
        _ => value.round_ties_even(),
    }
}

fn round_f32(value: f32, rm: u8) -> f32 {
    match rm {
        1 => value,
        2 => value.floor(),
        3 => value.ceil(),
        4 => {
            let whole = value.trunc();
            if (value - whole).abs() >= 0.5 { whole + 1.0_f32.copysign(value) } else { whole }
        }
        _ => value.round_ties_even(),
    }
}

/// The saturating conversion of `rounded` to the integer type `kind` names (0 `w`, 1 `wu`,
/// 2 `l`, 3 `lu`). A NaN converts to the largest value; a 32-bit result is sign-extended,
/// the unsigned one too. Every value of a single is exact as a double, so one path serves
/// both precisions.
fn to_int(nan: bool, rounded: f64, kind: u8) -> u64 {
    match (kind, nan) {
        (0, true) => i32::MAX as u64,
        (0, false) => rounded as i32 as u64,
        (1, true) => u64::MAX,
        (1, false) => rounded as u32 as i32 as u64,
        (2, true) => i64::MAX as u64,
        (2, false) => rounded as i64 as u64,
        (_, true) => u64::MAX,
        (_, false) => rounded as u64,
    }
}

/// `fclass`: a one-hot classification of the float with `exp_bits` exponent and `frac_bits`
/// fraction bits held in the low bits of `bits`.
pub(crate) fn classify(bits: u64, exp_bits: u32, frac_bits: u32) -> u64 {
    let exp_max = (1_u64 << exp_bits).wrapping_sub(1);
    let negative = bits.wrapping_shr(exp_bits.wrapping_add(frac_bits)) & 1 == 1;
    let exp = (bits >> frac_bits) & exp_max;
    let frac = bits & ((1_u64 << frac_bits).wrapping_sub(1));
    let index = if exp == exp_max && frac != 0 {
        // 8 signaling, 9 quiet, whatever the sign.
        8_u64.wrapping_add(frac.wrapping_shr(frac_bits.wrapping_sub(1)))
    } else {
        // Positive infinity 7, normal 6, subnormal 5, zero 4; a negative one is `7 - index`.
        let kind: u64 = match (exp == exp_max, exp == 0, frac == 0) {
            (true, _, _) => 7,
            (false, false, _) => 6,
            (false, true, false) => 5,
            (false, true, true) => 4,
        };
        if negative { 7_u64.wrapping_sub(kind) } else { kind }
    };
    1_u64.wrapping_shl(index as u32)
}

/// A CSR instruction: the floating-point CSRs `fflags` (1), `frm` (2) and `fcsr` (3) are
/// read and written as fields of `fcsr`; the counters (`COUNTER_CSRS`) read `Bus::time` and
/// cannot be written; the vector CSRs are the vector unit's (`Vregs::csr`). Any other CSR is
/// an illegal instruction.
pub(super) fn csr<B: Bus + ?Sized>(cpu: &mut Cpu, bus: &mut B, inst: &Inst) -> Result<u64, Event> {
    let immediate = matches!(inst.op, Op::Csrrwi | Op::Csrrsi | Op::Csrrci);
    let source = if immediate { u64::from(inst.rs1) } else { cpu.x(inst.rs1) };
    let writes = inst.csr_writes();
    if let Some(old) = cpu.vregs_mut().csr(inst.imm, inst.op, source, writes) {
        return Ok(old);
    }
    let (shift, mask): (u32, u32) = match inst.imm {
        1 => (0, 0x1f),
        2 => (5, 0x7),
        3 => (0, FCSR_MASK),
        csr if COUNTER_CSRS.contains(&csr) && !inst.csr_writes() => return Ok(bus.time()),
        _ => return Err(Event::Fault(Fault::Illegal)),
    };
    let fcsr = cpu.fcsr();
    let old = (fcsr >> shift) & mask;
    if inst.csr_writes() {
        let source = if matches!(inst.op, Op::Csrrwi | Op::Csrrsi | Op::Csrrci) {
            u64::from(inst.rs1)
        } else {
            cpu.x(inst.rs1)
        };
        // Only the field's bits of the source matter.
        let source = (source & u64::from(mask)) as u32;
        let new = match inst.op {
            Op::Csrrw | Op::Csrrwi => source,
            Op::Csrrs | Op::Csrrsi => old | source,
            _ => old & !source,
        };
        cpu.set_fcsr((fcsr & !(mask << shift)) | (new << shift));
    }
    Ok(u64::from(old))
}
