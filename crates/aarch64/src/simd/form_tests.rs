//! What `form` says an instruction computes is what the executor computes.
//!
//! `eval` is a second reading of a `Form`, written from its documentation alone, on the
//! registers as numbers. Random words of the unit run both ways from random registers.

use super::form::{form, Compiled, Form, Fp, Lane, Transfer};
use super::tests::{Ram, Random};
use super::{execute, Vregs};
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

fn low(v: u128, q: bool) -> u128 {
    if q { v } else { v & u128::from(u64::MAX) }
}

/// `op` on one lane of `bits` bits.
fn apply(op: Lane, d: u64, n: u64, m: u64, bits: u32) -> u64 {
    let (sn, sm) = (signed(n, bits), signed(m, bits));
    let all = |holds: bool| if holds { u64::MAX } else { 0 };
    let r = match op {
        Lane::Add => n.wrapping_add(m),
        Lane::Sub => n.wrapping_sub(m),
        Lane::Mul => n.wrapping_mul(m),
        Lane::Mla => d.wrapping_add(n.wrapping_mul(m)),
        Lane::Mls => d.wrapping_sub(n.wrapping_mul(m)),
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
        Lane::Sabd => (i128::from(sn) - i128::from(sm)).unsigned_abs() as u64,
        Lane::Uabd => n.abs_diff(m),
        Lane::Saba => d.wrapping_add((i128::from(sn) - i128::from(sm)).unsigned_abs() as u64),
        Lane::Uaba => d.wrapping_add(n.abs_diff(m)),
        Lane::Shadd => ((i128::from(sn) + i128::from(sm)) >> 1) as u64,
        Lane::Uhadd => ((u128::from(n) + u128::from(m)) >> 1) as u64,
        Lane::Srhadd => ((i128::from(sn) + i128::from(sm) + 1) >> 1) as u64,
        Lane::Urhadd => ((u128::from(n) + u128::from(m) + 1) >> 1) as u64,
        Lane::Abs => sn.unsigned_abs(),
        Lane::Neg => n.wrapping_neg(),
        Lane::Cnt => u64::from(n.count_ones()),
        Lane::Shl(k) => n << k,
        Lane::Ushr(k) => n.checked_shr(k.into()).unwrap_or(0),
        Lane::Sshr(k) => (sn >> u32::from(k).min(63)) as u64,
        Lane::Usra(k) => d.wrapping_add(n.checked_shr(k.into()).unwrap_or(0)),
        Lane::Ssra(k) => d.wrapping_add((sn >> u32::from(k).min(63)) as u64),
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
fn eval(c: &Compiled, regs: &Vregs, x: u64) -> Option<(Vregs, u64)> {
    let (d, n, m) = (regs.get(c.rd), regs.get(c.rn), regs.get(c.rm));
    let mut out = regs.clone();
    let lanes = |size: u8, q: bool| (if q { 128 } else { 64 }) / lane_bits(size);
    let value = match c.form {
        Form::Lanes { op, size, q } => {
            let mut v = 0;
            for i in 0..lanes(size, q) {
                v = put(v, size, i, apply(op, get(d, size, i), get(n, size, i), get(m, size, i), lane_bits(size)));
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
        Form::Long { op, size, upper, signed: s, wide_n } => {
            let (wide, bits) = (size + 1, lane_bits(size));
            let half = if upper { 8 } else { 0 } / (bits / 8);
            let extend = |v: u128, i: u32| {
                let e = get(v, size, half + i);
                if s { signed(e, bits) as u64 & mask(2 * bits) } else { e }
            };
            let mut v = 0;
            for i in 0..64 / bits {
                let first = if wide_n { get(n, wide, i) } else { extend(n, i) };
                v = put(v, wide, i, apply(op, get(d, wide, i), first, extend(m, i), 2 * bits));
            }
            v
        }
        Form::Narrow { shift, size, upper } => {
            let mut v = 0;
            for i in 0..64 / lane_bits(size) {
                v = put(v, size, i, get(n, size + 1, i) >> shift);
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
fn eval_memory(c: &Compiled, regs: &Vregs, ram: &mut Ram, addr: u64) -> Vregs {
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

#[test]
fn forms_compute_what_the_executor_does() {
    let mut random = Random(7);
    let mut described = 0_u32;
    let mut seen = std::collections::BTreeSet::new();
    for round in 0..900_000_u32 {
        let bits = random.next() as u32;
        let word = match round % 3 {
            0 => (bits & 0x7fff_ffff) | 0x0e00_0000,
            1 => (bits & 0x41ff_ffff) | 0x0c00_0000,
            // Two-register misc and across forms (`fcvtl`, `fcvtn`, `fmaxv`, `faddp` scalar).
            _ => (bits & 0x70c7_ffff) | 0x0e20_0800,
        };
        let Some(compiled) = form(word) else {
            assert!(round % 3 != 1 || super::operands(word).is_none(), "uncompiled structure transfer {word:#010x}");
            continue;
        };
        described += 1;
        seen.insert(kind(&compiled.form));
        let mut regs = Vregs::new();
        for reg in 0..32 {
            regs.set(reg, fp_or_random(&mut random, round));
        }
        let x = 0x1000 | (random.next() & 0x3f);
        let mut want = regs.clone();
        let mut ram = Ram([0; 256]);
        for (i, byte) in ram.0.iter_mut().enumerate() {
            *byte = (random.next() as u8) ^ (i as u8);
        }
        let mut want_ram = Ram(ram.0);
        let general = execute(word, &mut want, x, &mut want_ram);
        assert!(general.is_ok(), "{word:#010x}: {general:?}");
        if matches!(compiled.form, Form::Load(_) | Form::Store(_)) {
            let transfer = match compiled.form {
                Form::Load(t) | Form::Store(t) => t,
                _ => continue,
            };
            assert_eq!(u64::from(transfer.bytes()), super::transfer_bytes(word), "{word:#010x} {compiled:?}");
            let got = eval_memory(&compiled, &regs, &mut ram, x);
            assert_eq!(got, want, "{word:#010x} {compiled:?}");
            assert_eq!(ram.0, want_ram.0, "{word:#010x} {compiled:?}");
            continue;
        }
        let Some((got, value)) = eval(&compiled, &regs, x) else { continue };
        assert_eq!(got, want, "{word:#010x} {compiled:?}");
        assert_eq!(Ok(value), general, "{word:#010x} {compiled:?}");
    }
    assert!(described > 30_000, "{described}");
    // Every form, and every way of moving memory, came up.
    assert_eq!(seen.len(), KINDS, "{seen:?}");
}

const KINDS: usize = 25;

/// Edge-case floating-point bit patterns mixed with random lanes so NaNs (quiet and
/// signaling), signed zeros, infinities, ties and integer-conversion boundaries are hit.
fn fp_or_random(random: &mut Random, round: u32) -> u128 {
    const F32_EDGES: &[u32] = &[
        0x0000_0000, 0x8000_0000, 0x3f80_0000, 0xbf80_0000, 0x3fc0_0000, 0xbfc0_0000,
        0x4020_0000, 0xc020_0000, 0x7f80_0000, 0xff80_0000, 0x7fc0_0001, 0xffc0_0002,
        0x7f80_0001, 0xff80_0001, 0x4f00_0000, 0xcf00_0000, 0x4f80_0000, 0x0000_0001,
    ];
    const F64_EDGES: &[u64] = &[
        0x0000_0000_0000_0000, 0x8000_0000_0000_0000, 0x3ff0_0000_0000_0000, 0xbff0_0000_0000_0000,
        0x3ff8_0000_0000_0000, 0xbff8_0000_0000_0000, 0x4004_0000_0000_0000, 0xc004_0000_0000_0000,
        0x7ff0_0000_0000_0000, 0xfff0_0000_0000_0000, 0x7ff8_0000_0000_0001, 0xfff8_0000_0000_0002,
        0x7ff0_0000_0000_0001, 0xfff0_0000_0000_0001, 0x43e0_0000_0000_0000, 0xc3e0_0000_0000_0000,
        0x43f0_0000_0000_0000, 0x0000_0000_0000_0001,
    ];
    match round & 7 {
        0 => (0..4_u32).fold(0_u128, |v, i| {
            v | (u128::from(F32_EDGES[(random.next() as usize) % F32_EDGES.len()]) << (32 * i))
        }),
        1 => (0..2_u32).fold(0_u128, |v, i| {
            v | (u128::from(F64_EDGES[(random.next() as usize) % F64_EDGES.len()]) << (64 * i))
        }),
        _ => u128::from(random.next()) << 64 | u128::from(random.next()),
    }
}

/// The form's variant, and a transfer's.
fn kind(form: &Form) -> String {
    let name = format!("{form:?}");
    let cut = name.find([' ', '(', '{']).unwrap_or(name.len());
    match form {
        Form::Load(t) | Form::Store(t) => {
            let t = format!("{t:?}");
            format!("{} {}", &name[..cut], &t[..t.find(' ').unwrap_or(t.len())])
        }
        _ => name[..cut].to_string(),
    }
}

#[test]
fn a_shuffle_names_its_sources_and_where_bytes_come_from() {
    // `zip1 v0.16b, v1.16b, v2.16b`: bytes of `v1` and `v2` in turn.
    let shuffle = |word| match form(word) {
        Some(Compiled { form: Form::Shuffle { a, b, mask }, .. }) => Some((a, b, mask)),
        _ => None,
    };
    let (a, b, mask) = shuffle(0x4e02_3820).unwrap_or_default();
    assert_eq!((a, b), (1, 2));
    assert_eq!(&mask[..4], &[0, 16, 1, 17]);
    // `ext v0.8b, v1.8b, v2.8b, #3`: the upper half is cleared.
    let (_, _, mask) = shuffle(0x2e02_1820).unwrap_or_default();
    assert_eq!(mask.len(), 16);
    assert_eq!(&mask[..8], &[3, 4, 5, 6, 7, 16, 17, 18]);
    assert!(mask[8..].iter().all(|&at| at >= 32));
}
