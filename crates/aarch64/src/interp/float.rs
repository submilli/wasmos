//! Scalar floating point. A result is written to the low bits of its register and clears
//! the rest; `crate::fp` says what each operation computes.

use super::int::holds;
use crate::cpu::Cpu;
use crate::decode::{Inst, Mode, Op, Rounding};
use crate::fp::{self, Float};

fn low(cpu: &Cpu, reg: u8, size: u8) -> u64 {
    let value = cpu.vregs().get(reg) as u64;
    match size {
        1 => value & 0xffff,
        2 => value & 0xffff_ffff,
        _ => value,
    }
}

fn arithmetic<F: Float>(op: Op, a: F, b: F, c: F) -> F::Bits {
    match op {
        Op::Fadd => fp::canonical(a.add(b)),
        Op::Fsub => fp::canonical(a.sub(b)),
        Op::Fmul => fp::canonical(a.mul(b)),
        Op::Fdiv => fp::canonical(a.div(b)),
        // The product is negated after it is made, so a NaN is the default NaN with its sign
        // set: the one result of arithmetic that is a NaN with other bits.
        Op::Fnmul => F::of(fp::canonical(a.mul(b))).neg().bits(),
        Op::Fmax => fp::max(a, b),
        Op::Fmin => fp::min(a, b),
        Op::Fmaxnm => fp::max_number(a, b),
        Op::Fminnm => fp::min_number(a, b),
        Op::Fsqrt => fp::canonical(a.sqrt()),
        // `rd = ±ra ± rn * rm`.
        Op::Fmadd => fp::canonical(a.fma(b, c)),
        Op::Fmsub => fp::canonical(a.neg().fma(b, c)),
        Op::Fnmadd => fp::canonical(a.neg().fma(b, c.neg())),
        _ => fp::canonical(a.fma(b, c.neg())),
    }
}

/// `fcvt`: `bits` of precision `from` in precision `to` (1 half, 2 single, 3 double).
fn convert(bits: u64, from: u8, to: u8) -> u64 {
    let wide = match from {
        1 => fp::half_to_f64(bits as u16),
        2 => f64::from(f32::from_bits(bits as u32)),
        _ => f64::from_bits(bits),
    };
    match to {
        // A single is a double exactly, so one rounding from there is the right one.
        1 => u64::from(fp::f64_to_half(wide)),
        2 => u64::from(fp::canonical(wide as f32)),
        _ => fp::canonical(wide),
    }
}

/// The instructions that write a floating-point register, and the comparisons.
pub(super) fn execute(cpu: &mut Cpu, inst: &Inst) {
    let size = inst.size;
    let (a, b, c) = (low(cpu, inst.rn, size), low(cpu, inst.rm, size), low(cpu, inst.ra, size));
    let single = size == 2;
    let sign = if single { 1_u64 << 31 } else { 1 << 63 };
    let value = match inst.op {
        Op::Fmov => a,
        Op::Fabs => a & !sign,
        Op::Fneg => a ^ sign,
        Op::Fcvt => convert(a, size, inst.flags),
        Op::Frint if single => fp::canonical(fp::round(f32::from_bits(a as u32), Rounding::of(inst.flags))).into(),
        Op::Frint => fp::canonical(fp::round(f64::from_bits(a), Rounding::of(inst.flags))),
        Op::Fcmp | Op::Fccmp => {
            let with_zero = matches!(inst.mode, Mode::Imm) && matches!(inst.op, Op::Fcmp);
            let b = if with_zero { 0 } else { b };
            let flags = if matches!(inst.op, Op::Fccmp) && !holds(inst.cond, cpu.flags()) {
                inst.flags
            } else if single {
                fp::compare(f32::from_bits(a as u32), f32::from_bits(b as u32))
            } else {
                fp::compare(f64::from_bits(a), f64::from_bits(b))
            };
            cpu.set_flags(flags);
            return;
        }
        Op::Fcsel => {
            if holds(inst.cond, cpu.flags()) { a } else { b }
        }
        Op::FmovImm => inst.imm as u64,
        Op::Scvtf | Op::Ucvtf => from_integer(cpu.x(inst.rn), inst),
        Op::FmovFromInt => {
            let general = cpu.x(inst.rn);
            if inst.flags != 0 {
                let kept = cpu.vregs().get(inst.rd) & u128::from(u64::MAX);
                cpu.vregs_mut().set(inst.rd, kept | u128::from(general) << 64);
                return;
            }
            if single { general & 0xffff_ffff } else { general }
        }
        _ if single => {
            let of = |bits: u64| f32::from_bits(bits as u32);
            arithmetic(inst.op, of(a), of(b), of(c)).into()
        }
        _ => arithmetic(inst.op, f64::from_bits(a), f64::from_bits(b), f64::from_bits(c)),
    };
    cpu.vregs_mut().set(inst.rd, value.into());
}

/// `scvtf` and `ucvtf`: an integer of the instruction's width, with `amount` fraction bits,
/// rounded once to the precision.
fn from_integer(general: u64, inst: &Inst) -> u64 {
    let signed = matches!(inst.op, Op::Scvtf);
    let scale = i32::from(inst.amount).wrapping_neg();
    macro_rules! convert {
        ($float:ty) => {
            match (signed, inst.sf) {
                (true, true) => general as i64 as $float,
                (true, false) => general as i32 as $float,
                (false, true) => general as $float,
                (false, false) => general as u32 as $float,
            }
        };
    }
    // Scaling by a power of two is exact.
    if inst.size == 2 {
        convert!(f32).scale(scale).to_bits().into()
    } else {
        convert!(f64).scale(scale).to_bits()
    }
}

/// The instructions that write a general register: what they write.
pub(super) fn to_general(cpu: &Cpu, inst: &Inst) -> u64 {
    let a = low(cpu, inst.rn, inst.size);
    let width = if inst.sf { 64 } else { 32 };
    let rounding = Rounding::of(inst.flags);
    match (inst.op, inst.size) {
        (Op::FmovToInt, _) if inst.flags != 0 => (cpu.vregs().get(inst.rn) >> 64) as u64,
        (Op::FmovToInt, _) => a,
        (Op::Fcvts, 2) => fp::to_signed(f32::from_bits(a as u32), rounding, inst.amount, width),
        (Op::Fcvts, _) => fp::to_signed(f64::from_bits(a), rounding, inst.amount, width),
        (_, 2) => fp::to_unsigned(f32::from_bits(a as u32), rounding, inst.amount, width),
        _ => fp::to_unsigned(f64::from_bits(a), rounding, inst.amount, width),
    }
}
