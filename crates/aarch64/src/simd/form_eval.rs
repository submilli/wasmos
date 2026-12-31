//! Independent evaluator of `Form`, written from its documentation alone, used by
//! `form_tests` to verify `form` against the reference executor.

use super::form::{Compiled, Form, Fp, Lane, NarrowClamp, Transfer};
use super::tests::Ram;
use super::Vregs;
use crate::decode::Rounding;
use crate::fp;

fn lane_bits(size: u8) -> u32 {
    8 << size
}

fn mask(bits: u32) -> u64 {
    if bits >= 64 { u64::MAX } else { (1 << bits) - 1 }
}

fn get(v: u128, size: u8, i: u32) -> u64 {
    let bits = lane_bits(size);
    ((v >> (i * bits)) as u64) & mask(bits)
}

fn put(v: u128, size: u8, i: u32, value: u64) -> u128 {
    let bits = lane_bits(size);
    let field = u128::from(mask(bits)) << (i * bits);
    (v & !field) | ((u128::from(value & mask(bits)) << (i * bits)) & field)
}

fn signed(value: u64, bits: u32) -> i64 {
    ((value << (64 - bits)) as i64) >> (64 - bits)
}

fn clamp_s(v: i128, bits: u32) -> u64 {
    let max = (1_i128 << (bits - 1)) - 1;
    let min = -(1_i128 << (bits - 1));
    v.clamp(min, max) as u64
}

fn clamp_u(v: i128, bits: u32) -> u64 {
    v.clamp(0, i128::from(mask(bits))) as u64
}

fn low(v: u128, q: bool) -> u128 {
    if q { v } else { v & u128::from(u64::MAX) }
}

fn round_shr(v: i128, k: u8) -> i128 {
    if k == 0 { v } else { (v + (1_i128 << (k - 1))) >> k }
}

/// `op` on one lane of `bits` bits.
fn apply(op: Lane, d: u64, n: u64, m: u64, bits: u32) -> u64 {
    let (sd, sn, sm) = (i128::from(signed(d, bits)), i128::from(signed(n, bits)), i128::from(signed(m, bits)));
    let (ud, un, um) = (i128::from(d), i128::from(n), i128::from(m));
    let all = |holds: bool| if holds { u64::MAX } else { 0 };
    let r = match op {
        Lane::Add => n.wrapping_add(m),
        Lane::Sub => n.wrapping_sub(m),
        Lane::Mul => n.wrapping_mul(m),
        Lane::Mla => d.wrapping_add(n.wrapping_mul(m)),
        Lane::Mls => d.wrapping_sub(n.wrapping_mul(m)),
        Lane::Pmul => (0..bits).fold(0_u64, |acc, k| if (m >> k) & 1 != 0 { acc ^ (n << k) } else { acc }),
        Lane::And => n & m,
        Lane::Bic => n & !m,
        Lane::Orr => n | m,
        Lane::Orn => n | !m,
        Lane::Eor => n ^ m,
        Lane::Not => !n,
        Lane::Bsl => (n & d) | (m & !d),
        Lane::Bit => (n & m) | (d & !m),
        Lane::Bif => (d & m) | (n & !m),
        Lane::Cmeq => all(n == m),
        Lane::Cmge => all(sn >= sm),
        Lane::Cmgt => all(sn > sm),
        Lane::Cmhi => all(n > m),
        Lane::Cmhs => all(n >= m),
        Lane::Cmtst => all(n & m != 0),
        Lane::Cmeq0 => all(n == 0),
        Lane::Cmge0 => all(sn >= 0),
        Lane::Cmgt0 => all(sn > 0),
        Lane::Cmle0 => all(sn <= 0),
        Lane::Cmlt0 => all(sn < 0),
        Lane::Smax => sn.max(sm) as u64,
        Lane::Smin => sn.min(sm) as u64,
        Lane::Umax => n.max(m),
        Lane::Umin => n.min(m),
        Lane::Sabd => (sn - sm).unsigned_abs() as u64,
        Lane::Uabd => n.abs_diff(m),
        Lane::Saba => d.wrapping_add((sn - sm).unsigned_abs() as u64),
        Lane::Uaba => d.wrapping_add(n.abs_diff(m)),
        Lane::Shadd => ((sn + sm) >> 1) as u64,
        Lane::Uhadd => ((un + um) >> 1) as u64,
        Lane::Srhadd => ((sn + sm + 1) >> 1) as u64,
        Lane::Urhadd => ((un + um + 1) >> 1) as u64,
        Lane::Shsub => ((sn - sm) >> 1) as u64,
        Lane::Uhsub => ((un - um) >> 1) as u64,
        Lane::Sqadd => clamp_s(sn + sm, bits),
        Lane::Uqadd => clamp_u(un + um, bits),
        Lane::Sqsub => clamp_s(sn - sm, bits),
        Lane::Uqsub => clamp_u(un - um, bits),
        Lane::Sqabs => clamp_s(sn.abs(), bits),
        Lane::Sqneg => clamp_s(-sn, bits),
        Lane::Suqadd => clamp_s(sd + un, bits),
        Lane::Usqadd => clamp_u(ud + sn, bits),
        Lane::Sqdmulh => clamp_s((2 * sn * sm) >> bits, bits),
        Lane::Sqrdmulh => clamp_s((2 * sn * sm + (1_i128 << (bits - 1))) >> bits, bits),
        Lane::Sqdmull => clamp_s(2 * sn * sm, bits),
        Lane::Sqdmlal => clamp_s(sd + i128::from(signed(clamp_s(2 * sn * sm, bits), bits)), bits),
        Lane::Sqdmlsl => clamp_s(sd - i128::from(signed(clamp_s(2 * sn * sm, bits), bits)), bits),
        Lane::Abs => sn.unsigned_abs() as u64,
        Lane::Neg => n.wrapping_neg(),
        Lane::Cnt => u64::from(n.count_ones()),
        Lane::Clz => u64::from(n.leading_zeros() - (64 - bits)),
        Lane::Cls => {
            let s = signed(n, bits);
            let diff = ((s ^ (s >> 1)) as u64) & mask(bits - 1);
            u64::from(diff.leading_zeros() - (65 - bits))
        }
        Lane::Rbit => n.reverse_bits() >> (64 - bits),
        Lane::Shl(k) => n << k,
        Lane::Ushr(k) => n.checked_shr(k.into()).unwrap_or(0),
        Lane::Sshr(k) => (signed(n, bits) >> u32::from(k).min(63)) as u64,
        Lane::Urshr(k) => round_shr(un, k) as u64,
        Lane::Srshr(k) => round_shr(sn, k) as u64,
        Lane::Usra(k) => d.wrapping_add(n.checked_shr(k.into()).unwrap_or(0)),
        Lane::Ssra(k) => d.wrapping_add((signed(n, bits) >> u32::from(k).min(63)) as u64),
        Lane::Ursra(k) => d.wrapping_add(round_shr(un, k) as u64),
        Lane::Srsra(k) => d.wrapping_add(round_shr(sn, k) as u64),
        Lane::Sqshl(k) => clamp_s(sn << k, bits),
        Lane::Uqshl(k) => clamp_u(un << k, bits),
        Lane::Sqshlu(k) => clamp_u(sn << k, bits),
        Lane::ShiftReg { signed: s, round, saturate } => {
            let val = if s { sn } else { un };
            let sh = i32::from(m as u8 as i8);
            let wide = if sh >= 0 {
                let k = sh as u32;
                if k < bits {
                    val << k
                } else if !saturate {
                    0
                } else {
                    val.saturating_mul(i128::MAX)
                }
            } else {
                let k = sh.unsigned_abs().min(65);
                if round { (val + (1_i128 << (k - 1))) >> k } else { val >> k }
            };
            match (saturate, s) {
                (false, _) => wide as u64,
                (true, true) => clamp_s(wide, bits),
                (true, false) => clamp_u(wide, bits),
            }
        }
        Lane::Sli(k) => (d & mask(k.into())) | (n << k),
        Lane::Sri(k) => {
            let moved = n.checked_shr(k.into()).unwrap_or(0);
            let kept = !mask(bits).checked_shr(k.into()).unwrap_or(0);
            (d & kept) | moved
        }
    };
    r & mask(bits)
}

/// Floating-point `op` on one 32-bit or 64-bit lane.
fn apply_fp(op: Fp, d: u64, n: u64, m: u64, double: bool) -> u64 {
    macro_rules! eval_lane {
        ($f:ty, $u:ty, $i:ty, $sign:expr, $d:expr, $n:expr, $m:expr) => {{
            let (fd, fn_, fm) = (<$f>::from_bits($d), <$f>::from_bits($n), <$f>::from_bits($m));
            let flag = |holds: bool| if holds { <$u>::MAX } else { 0 };
            let round = |v: $f, r: Rounding| match r {
                Rounding::Nearest | Rounding::Current => v.round_ties_even(),
                Rounding::Up => v.ceil(),
                Rounding::Down => v.floor(),
                Rounding::Zero => v.trunc(),
                Rounding::Away => v,
            };
            match op {
                Fp::Add => fp::canonical(fn_ + fm),
                Fp::Sub => fp::canonical(fn_ - fm),
                Fp::Mul => fp::canonical(fn_ * fm),
                Fp::Div => fp::canonical(fn_ / fm),
                Fp::Mla => fp::canonical(fn_.mul_add(fm, fd)),
                Fp::Mls => fp::canonical((-fn_).mul_add(fm, fd)),
                Fp::Max => fp::max(fn_, fm),
                Fp::Min => fp::min(fn_, fm),
                Fp::Maxnm => fp::max_number(fn_, fm),
                Fp::Minnm => fp::min_number(fn_, fm),
                Fp::Abd => fp::canonical((fn_ - fm).abs()),
                Fp::Cmeq => flag(fn_ == fm),
                Fp::Cmge => flag(fn_ >= fm),
                Fp::Cmgt => flag(fn_ > fm),
                Fp::Acge => flag(fn_.abs() >= fm.abs()),
                Fp::Acgt => flag(fn_.abs() > fm.abs()),
                Fp::Cmeq0 => flag(fn_ == 0.0),
                Fp::Cmge0 => flag(fn_ >= 0.0),
                Fp::Cmgt0 => flag(fn_ > 0.0),
                Fp::Cmle0 => flag(fn_ <= 0.0),
                Fp::Cmlt0 => flag(fn_ < 0.0),
                Fp::Abs => $n & !($sign),
                Fp::Neg => $n ^ ($sign),
                Fp::Sqrt => fp::canonical(fn_.sqrt()),
                Fp::Rint(r) => fp::canonical(round(fn_, r)),
                Fp::FromSigned => ($n as $i as $f).to_bits(),
                Fp::FromUnsigned => ($n as $f).to_bits(),
                Fp::ToSigned(r) => (round(fn_, r) as $i) as $u,
                Fp::ToUnsigned(r) => round(fn_, r) as $u,
            }
        }};
    }
    if double {
        eval_lane!(f64, u64, i64, 1_u64 << 63, d, n, m)
    } else {
        eval_lane!(f32, u32, i32, 1_u32 << 31, d as u32, n as u32, m as u32) as u64
    }
}

/// The registers after `compiled`, and what it writes to a general register; `None` for a
/// form this does not evaluate (loads and stores, which `eval_memory` does).
pub(super) fn eval(c: &Compiled, regs: &Vregs, x: u64) -> Option<(Vregs, u64)> {
    let (d, n, m) = (regs.get(c.rd), regs.get(c.rn), regs.get(c.rm));
    let mut out = regs.clone();
    let lanes = |size: u8, q: bool| (if q { 128 } else { 64 }) / lane_bits(size);
    let value = match c.form {
        Form::Lanes { op, size, count, pick } => {
            let mut v = 0;
            for i in 0..u32::from(count) {
                let mi = pick.map_or(i, u32::from);
                v = put(v, size, i, apply(op, get(d, size, i), get(n, size, i), get(m, size, mi), lane_bits(size)));
            }
            v
        }
        Form::FpLanes { op, double, count, pick } => {
            let size = if double { 3 } else { 2 };
            let mut v = 0;
            for i in 0..u32::from(count) {
                let mi = pick.map_or(i, u32::from);
                v = put(v, size, i, apply_fp(op, get(d, size, i), get(n, size, i), get(m, size, mi), double));
            }
            v
        }
        Form::Pairs { op, size, q } => {
            let count = lanes(size, q);
            let both = |j: u32| if j < count { get(n, size, j) } else { get(m, size, j - count) };
            let mut v = 0;
            for i in 0..count {
                v = put(v, size, i, apply(op, 0, both(2 * i), both(2 * i + 1), lane_bits(size)));
            }
            v
        }
        Form::FpPairs { op, double, q } => {
            let size = if double { 3 } else { 2 };
            let count = lanes(size, q);
            let both = |j: u32| if j < count { get(n, size, j) } else { get(m, size, j - count) };
            let mut v = 0;
            for i in 0..count {
                v = put(v, size, i, apply_fp(op, 0, both(2 * i), both(2 * i + 1), double));
            }
            v
        }
        Form::PairLong { size, q, signed: s, accumulate } => {
            let bits = lane_bits(size);
            let wide = size + 1;
            let pairs = lanes(size, q) / 2;
            let ext = |i: u32| {
                let e = get(n, size, i);
                if s { signed(e, bits) as u64 } else { e }
            };
            let mut v = 0;
            for i in 0..pairs {
                let sum = ext(2 * i).wrapping_add(ext(2 * i + 1));
                let val = if accumulate { sum.wrapping_add(get(d, wide, i)) } else { sum };
                v = put(v, wide, i, val);
            }
            v
        }
        Form::Reduce { op, size, q } => {
            let mut acc = get(n, size, 0);
            for i in 1..lanes(size, q) {
                acc = apply(op, 0, acc, get(n, size, i), lane_bits(size));
            }
            u128::from(acc)
        }
        Form::FpReduce { op, double, count } => {
            let size = if double { 3 } else { 2 };
            let pair = |a, b| apply_fp(op, 0, a, b, double);
            let acc = if count == 4 {
                pair(pair(get(n, size, 0), get(n, size, 1)), pair(get(n, size, 2), get(n, size, 3)))
            } else {
                pair(get(n, size, 0), get(n, size, 1))
            };
            u128::from(acc)
        }
        Form::FpWiden { upper } => {
            let base = if upper { 2 } else { 0 };
            let mut v = 0;
            for i in 0..2_u32 {
                let f = f64::from(f32::from_bits(get(n, 2, base + i) as u32));
                v = put(v, 3, i, fp::canonical(f));
            }
            v
        }
        Form::FpNarrow { upper } => {
            let mut v = 0;
            for i in 0..2_u32 {
                let f = f64::from_bits(get(n, 3, i)) as f32;
                v = put(v, 2, i, u64::from(fp::canonical(f)));
            }
            if upper { (d & u128::from(u64::MAX)) | (v << 64) } else { v }
        }
        Form::ReduceLong { size, q, signed: s } => {
            let bits = lane_bits(size);
            let mut sum = 0_u64;
            for i in 0..lanes(size, q) {
                let e = get(n, size, i);
                sum = sum.wrapping_add(if s { signed(e, bits) as u64 } else { e });
            }
            u128::from(sum & mask(2 * bits))
        }
        Form::Table { len, keep, q } => {
            let mut v = 0;
            for i in 0..(if q { 16 } else { 8 }) {
                let j = (m >> (8 * i)) as u8;
                let byte = if u32::from(j) < 16 * u32::from(len) {
                    (regs.get((c.rn + j / 16) & 31) >> (8 * (j % 16))) as u8
                } else if keep {
                    (d >> (8 * i)) as u8
                } else {
                    0
                };
                v |= u128::from(byte) << (8 * i);
            }
            v
        }
        Form::Long { op, size, count, upper, signed: s, wide_n, pick } => {
            let (wide, bits) = (size + 1, lane_bits(size));
            let half = if upper { 8 } else { 0 } / (bits / 8);
            let extend = |v: u128, idx: u32| {
                let e = get(v, size, idx);
                if s { signed(e, bits) as u64 & mask(2 * bits) } else { e }
            };
            let mut v = 0;
            for i in 0..u32::from(count) {
                let first = if wide_n { get(n, wide, i) } else { extend(n, half + i) };
                let second = match pick {
                    Some(index) => extend(m, u32::from(index)),
                    None => extend(m, half + i),
                };
                v = put(v, wide, i, apply(op, get(d, wide, i), first, second, 2 * bits));
            }
            v
        }
        Form::Narrow { shift, size, count, upper, round, clamp } => {
            let (bits, wide_bits) = (lane_bits(size), lane_bits(size + 1));
            let src_signed = matches!(clamp, NarrowClamp::Signed | NarrowClamp::SignedToUnsigned);
            let mut v = 0;
            for i in 0..u32::from(count) {
                let raw = get(n, size + 1, i);
                let val = if src_signed { i128::from(signed(raw, wide_bits)) } else { i128::from(raw) };
                let shifted = if round { round_shr(val, shift) } else { val >> shift };
                let narrowed = match clamp {
                    NarrowClamp::Wrap => shifted as u64,
                    NarrowClamp::Signed => clamp_s(shifted, bits),
                    NarrowClamp::Unsigned | NarrowClamp::SignedToUnsigned => clamp_u(shifted, bits),
                };
                v = put(v, size, i, narrowed);
            }
            if upper { (d & u128::from(u64::MAX)) | (v << 64) } else { v }
        }
        Form::HighHalf { sub, round, size, upper } => {
            let (bits, wide) = (lane_bits(size), size + 1);
            let mut v = 0;
            for i in 0..64 / bits {
                let (a, b) = (get(n, wide, i), get(m, wide, i));
                let sum = if sub { a.wrapping_sub(b) } else { a.wrapping_add(b) };
                let sum = if round { sum.wrapping_add(1 << (bits - 1)) } else { sum };
                v = put(v, size, i, (sum & mask(2 * bits)) >> bits);
            }
            if upper { (d & u128::from(u64::MAX)) | (v << 64) } else { v }
        }
        Form::Shuffle { a, b, mask } => {
            let (a, b) = (regs.get(a), regs.get(b));
            let mut v = 0;
            for (i, &at) in mask.iter().enumerate() {
                let byte = match at {
                    0..16 => (a >> (8 * at)) as u8,
                    16..32 => (b >> (8 * (at - 16))) as u8,
                    _ => 0,
                };
                v |= u128::from(byte) << (8 * i);
            }
            v
        }
        Form::Constant { value } => value,
        Form::Bits { value, set, q } => low(if set { d | value } else { d & !value }, q),
        Form::Splat { size, q } => {
            let mut v = 0;
            for i in 0..lanes(size, q) {
                v = put(v, size, i, x);
            }
            v
        }
        Form::Insert { size, index } => put(d, size, index.into(), x),
        Form::Extract { size, index, signed: s, wide } => {
            let e = get(n, size, index.into());
            let value = match (s, wide) {
                (false, _) => e,
                (true, true) => signed(e, lane_bits(size)) as u64,
                (true, false) => signed(e, lane_bits(size)) as u64 & 0xffff_ffff,
            };
            return Some((out, value));
        }
        Form::Load(_) | Form::Store(_) => return None,
    };
    out.set(c.rd, value);
    Some((out, 0))
}

/// Registers and memory after a load or store at `addr`.
pub(super) fn eval_memory(c: &Compiled, regs: &Vregs, ram: &mut Ram, addr: u64) -> Vregs {
    let mut out = regs.clone();
    let at = |offset: u64| usize::try_from(addr - 0x1000 + offset).unwrap_or(usize::MAX);
    let read = |ram: &Ram, offset: u64, len: u32| {
        (0..len).fold(0_u128, |v, i| v | (u128::from(ram.0[at(offset + u64::from(i))]) << (8 * i)))
    };
    match c.form {
        Form::Load(Transfer::Registers { rt, registers, q }) => {
            let len = if q { 16 } else { 8 };
            for r in 0..registers {
                out.set((rt + r) & 31, read(ram, u64::from(r) * u64::from(len), len));
            }
        }
        Form::Load(Transfer::Interleaved { rt, registers, size, q }) => {
            let count = (if q { 128 } else { 64 }) / lane_bits(size);
            for r in 0..registers {
                let mut v = 0;
                for e in 0..count {
                    let offset = (u64::from(e) * u64::from(registers) + u64::from(r)) << size;
                    v = put(v, size, e, read(ram, offset, 1 << size) as u64);
                }
                out.set((rt + r) & 31, v);
            }
        }
        Form::Load(Transfer::Lane { rt, registers, size, index }) => {
            for r in 0..registers {
                let value = read(ram, u64::from(r) << size, 1 << size) as u64;
                let reg = (rt + r) & 31;
                out.set(reg, put(regs.get(reg), size, index.into(), value));
            }
        }
        Form::Load(Transfer::Replicate { rt, registers, size, q }) => {
            for r in 0..registers {
                let value = read(ram, u64::from(r) << size, 1 << size) as u64;
                let mut v = 0;
                for i in 0..(if q { 128 } else { 64 }) / lane_bits(size) {
                    v = put(v, size, i, value);
                }
                out.set((rt + r) & 31, v);
            }
        }
        Form::Store(Transfer::Registers { rt, registers, q }) => {
            let len = if q { 16 } else { 8 };
            for r in 0..registers {
                let bytes = regs.get((rt + r) & 31).to_le_bytes();
                for (i, &byte) in bytes.iter().take(len).enumerate() {
                    ram.0[at(u64::from(r) * len as u64 + i as u64)] = byte;
                }
            }
        }
        Form::Store(Transfer::Interleaved { rt, registers, size, q }) => {
            let count = (if q { 128 } else { 64 }) / lane_bits(size);
            let elem = 1_usize << size;
            for r in 0..registers {
                let reg = regs.get((rt + r) & 31);
                for e in 0..count {
                    let value = get(reg, size, e).to_le_bytes();
                    let offset = (u64::from(e) * u64::from(registers) + u64::from(r)) << size;
                    for (i, &byte) in value.iter().take(elem).enumerate() {
                        ram.0[at(offset + i as u64)] = byte;
                    }
                }
            }
        }
        Form::Store(Transfer::Lane { rt, registers, size, index }) => {
            let elem = 1_usize << size;
            for r in 0..registers {
                let value = get(regs.get((rt + r) & 31), size, index.into()).to_le_bytes();
                let offset = u64::from(r) << size;
                for (i, &byte) in value.iter().take(elem).enumerate() {
                    ram.0[at(offset + i as u64)] = byte;
                }
            }
        }
        _ => {}
    }
    out
}
