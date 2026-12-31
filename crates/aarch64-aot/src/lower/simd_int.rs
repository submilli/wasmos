//! Integer Advanced SIMD lane lowerings that decompose into portable Cranelift vector IR:
//! byte products, polynomial products, saturating arithmetic, bit-scan/reverse, halving
//! subtract, rounding right shifts, saturating left shifts and per-lane shifts by register.
//!
//! Every emitted op is in the Wasm 128-bit SIMD set supported by both arm64 and x86-64
//! Cranelift backends (no `imul` on `I8X16`, no `sadd_sat`/`uadd_sat`/`ssub_sat`/`usub_sat`
//! on `I32X4`/`I64X2`, no `smax`/`smin`/`umax`/`umin` on `I64X2`).

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::types::{I16X8, I32, I32X4, I64X2, I8X16};
use cranelift_codegen::ir::{InstBuilder, Type, Value};

use super::Lower;

/// The signed minimum of a lane of `bits` bits, as low bits of a `u64`.
const fn smin_val(bits: u32) -> u64 {
    1_u64.wrapping_shl(bits.saturating_sub(1))
}

/// The signed maximum of a lane of `bits` bits.
const fn smax_val(bits: u32) -> u64 {
    smin_val(bits).wrapping_sub(1)
}

/// The unsigned maximum of a lane of `bits` bits.
const fn umax_val(bits: u32) -> u64 {
    if bits >= 64 { u64::MAX } else { 1_u64.wrapping_shl(bits).wrapping_sub(1) }
}

/// Reverse of each 4-bit nibble, in the low nibble.
const REV_LO: [u8; 16] = [0x0, 0x8, 0x4, 0xc, 0x2, 0xa, 0x6, 0xe, 0x1, 0x9, 0x5, 0xd, 0x3, 0xb, 0x7, 0xf];
/// Reverse of each 4-bit nibble, in the high nibble.
const REV_HI: [u8; 16] = [0x00, 0x80, 0x40, 0xc0, 0x20, 0xa0, 0x60, 0xe0, 0x10, 0x90, 0x50, 0xd0, 0x30, 0xb0, 0x70, 0xf0];
/// Leading zeros of a 4-bit nibble (`0..=4`).
const CLZ4: [u8; 16] = [4, 3, 2, 2, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0];

impl Lower<'_, '_, '_, '_> {
    /// Lane product: `I8X16` widens through `I16X8` because x86-64 has no 8-bit vector `imul`.
    pub(super) fn mul_lanes(&mut self, ty: Type, n: Value, m: Value) -> Value {
        if ty != I8X16 {
            return self.cx.builder.ins().imul(n, m);
        }
        let n_lo = self.cx.builder.ins().uwiden_low(n);
        let m_lo = self.cx.builder.ins().uwiden_low(m);
        let p_lo = self.cx.builder.ins().imul(n_lo, m_lo);
        let n_hi = self.cx.builder.ins().uwiden_high(n);
        let m_hi = self.cx.builder.ins().uwiden_high(m);
        let p_hi = self.cx.builder.ins().imul(n_hi, m_hi);
        let (p_lo, p_hi) = (self.bytes(p_lo), self.bytes(p_hi));
        self.shuffle(p_lo, p_hi, [0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30])
    }

    /// Carryless product of 8-bit polynomials in `I8X16` (`pmul`) or zero-extended in `I16X8`
    /// (`pmull`/`pmull2`). Only bits `0..8` of `m` can be set in either form.
    pub(super) fn pmul_lanes(&mut self, ty: Type, n: Value, m: Value) -> Value {
        let bits = ty.lane_bits();
        let top = self.cx.builder.ins().iconst(I32, i64::from(bits.wrapping_sub(1)));
        let mut acc = self.splat_const(ty, 0);
        for k in 0..8_u32 {
            let to_top = bits.wrapping_sub(1).wrapping_sub(k);
            let shifted_m = if to_top == 0 {
                m
            } else {
                let c = self.cx.builder.ins().iconst(I32, i64::from(to_top));
                self.cx.builder.ins().ishl(m, c)
            };
            let mask = self.cx.builder.ins().sshr(shifted_m, top);
            let term_n = if k == 0 {
                n
            } else {
                let c = self.cx.builder.ins().iconst(I32, i64::from(k));
                self.cx.builder.ins().ishl(n, c)
            };
            let masked = self.cx.builder.ins().band(term_n, mask);
            acc = self.cx.builder.ins().bxor(acc, masked);
        }
        acc
    }

    /// `|n - m|` for any integer vector type, avoiding `smax`/`umax` on `I64X2`.
    pub(super) fn abs_diff(&mut self, ty: Type, signed: bool, n: Value, m: Value) -> Value {
        if ty == I64X2 {
            let cc = if signed { IntCC::SignedGreaterThan } else { IntCC::UnsignedGreaterThan };
            let gt = self.cx.builder.ins().icmp(cc, n, m);
            let high = self.cx.builder.ins().bitselect(gt, n, m);
            let low = self.cx.builder.ins().bitselect(gt, m, n);
            return self.cx.builder.ins().isub(high, low);
        }
        let (high, low) = if signed {
            (self.cx.builder.ins().smax(n, m), self.cx.builder.ins().smin(n, m))
        } else {
            (self.cx.builder.ins().umax(n, m), self.cx.builder.ins().umin(n, m))
        };
        self.cx.builder.ins().isub(high, low)
    }

    /// Halving subtract `(n - m) >> 1` without overflow: `((n ^ m) >> 1) - (~n & m)`.
    pub(super) fn hsub(&mut self, signed: bool, n: Value, m: Value) -> Value {
        let one = self.cx.builder.ins().iconst(I32, 1);
        let differ = self.cx.builder.ins().bxor(n, m);
        let half = if signed { self.cx.builder.ins().sshr(differ, one) } else { self.cx.builder.ins().ushr(differ, one) };
        let borrow = self.cx.builder.ins().band_not(m, n);
        self.cx.builder.ins().isub(half, borrow)
    }

    /// Signed saturating add on any integer vector type.
    pub(super) fn sqadd(&mut self, ty: Type, n: Value, m: Value) -> Value {
        if matches!(ty, I8X16 | I16X8) {
            return self.cx.builder.ins().sadd_sat(n, m);
        }
        let zero = self.splat_const(ty, 0);
        let max = self.splat_const(ty, smax_val(ty.lane_bits()));
        let sum = self.cx.builder.ins().iadd(n, m);
        let from_n = self.cx.builder.ins().bxor(n, sum);
        let from_m = self.cx.builder.ins().bxor(m, sum);
        let both = self.cx.builder.ins().band(from_n, from_m);
        let ovf = self.cx.builder.ins().icmp(IntCC::SignedLessThan, both, zero);
        let sign = self.cx.builder.ins().icmp(IntCC::SignedLessThan, n, zero);
        let sat = self.cx.builder.ins().bxor(sign, max);
        self.cx.builder.ins().bitselect(ovf, sat, sum)
    }

    /// Unsigned saturating add on any integer vector type.
    pub(super) fn uqadd(&mut self, ty: Type, n: Value, m: Value) -> Value {
        if matches!(ty, I8X16 | I16X8) {
            return self.cx.builder.ins().uadd_sat(n, m);
        }
        let sum = self.cx.builder.ins().iadd(n, m);
        let ovf = self.cx.builder.ins().icmp(IntCC::UnsignedLessThan, sum, n);
        self.cx.builder.ins().bor(sum, ovf)
    }

    /// Signed saturating subtract on any integer vector type.
    pub(super) fn sqsub(&mut self, ty: Type, n: Value, m: Value) -> Value {
        if matches!(ty, I8X16 | I16X8) {
            return self.cx.builder.ins().ssub_sat(n, m);
        }
        let zero = self.splat_const(ty, 0);
        let max = self.splat_const(ty, smax_val(ty.lane_bits()));
        let diff = self.cx.builder.ins().isub(n, m);
        let nm = self.cx.builder.ins().bxor(n, m);
        let nd = self.cx.builder.ins().bxor(n, diff);
        let both = self.cx.builder.ins().band(nm, nd);
        let ovf = self.cx.builder.ins().icmp(IntCC::SignedLessThan, both, zero);
        let sign = self.cx.builder.ins().icmp(IntCC::SignedLessThan, n, zero);
        let sat = self.cx.builder.ins().bxor(sign, max);
        self.cx.builder.ins().bitselect(ovf, sat, diff)
    }

    /// Unsigned saturating subtract on any integer vector type.
    pub(super) fn uqsub(&mut self, ty: Type, n: Value, m: Value) -> Value {
        if matches!(ty, I8X16 | I16X8) {
            return self.cx.builder.ins().usub_sat(n, m);
        }
        let diff = self.cx.builder.ins().isub(n, m);
        let ok = self.cx.builder.ins().icmp(IntCC::UnsignedGreaterThanOrEqual, n, m);
        self.cx.builder.ins().band(diff, ok)
    }

    /// Saturating `abs` or `neg`: overflows only at `MIN`, which becomes `MIN - 1 = MAX`.
    pub(super) fn sqabs_or_neg(&mut self, ty: Type, abs: bool, n: Value) -> Value {
        let min = self.splat_const(ty, smin_val(ty.lane_bits()));
        let val = if abs { self.cx.builder.ins().iabs(n) } else { self.cx.builder.ins().ineg(n) };
        let is_min = self.cx.builder.ins().icmp(IntCC::Equal, n, min);
        self.cx.builder.ins().iadd(val, is_min)
    }

    /// `suqadd`: signed `d` + unsigned `n`, clamped to signed range.
    pub(super) fn suqadd(&mut self, ty: Type, d: Value, n: Value) -> Value {
        let sign = self.splat_const(ty, smin_val(ty.lane_bits()));
        let shifted = self.cx.builder.ins().bxor(d, sign);
        let added = self.uqadd(ty, shifted, n);
        self.cx.builder.ins().bxor(added, sign)
    }

    /// `usqadd`: unsigned `d` + signed `n`, clamped to unsigned range.
    pub(super) fn usqadd(&mut self, ty: Type, d: Value, n: Value) -> Value {
        let zero = self.splat_const(ty, 0);
        let neg_n = self.cx.builder.ins().ineg(n);
        let pos = self.uqadd(ty, d, n);
        let neg = self.uqsub(ty, d, neg_n);
        let is_neg = self.cx.builder.ins().icmp(IntCC::SignedLessThan, n, zero);
        self.cx.builder.ins().bitselect(is_neg, neg, pos)
    }

    /// `sqdmulh` / `sqrdmulh` on `I16X8` or `I32X4`.
    pub(super) fn sqdmulh(&mut self, ty: Type, round: bool, n: Value, m: Value) -> Value {
        if ty == I16X8 {
            if round {
                return self.cx.builder.ins().sqmul_round_sat(n, m);
            }
            let fifteen = self.cx.builder.ins().iconst(I32, 15);
            let n_lo = self.cx.builder.ins().swiden_low(n);
            let m_lo = self.cx.builder.ins().swiden_low(m);
            let p_lo = self.cx.builder.ins().imul(n_lo, m_lo);
            let s_lo = self.cx.builder.ins().sshr(p_lo, fifteen);
            let n_hi = self.cx.builder.ins().swiden_high(n);
            let m_hi = self.cx.builder.ins().swiden_high(m);
            let p_hi = self.cx.builder.ins().imul(n_hi, m_hi);
            let s_hi = self.cx.builder.ins().sshr(p_hi, fifteen);
            return self.cx.builder.ins().snarrow(s_lo, s_hi);
        }
        // `I32X4`: widen to `I64X2`, multiply, optionally add 2^30, shift right by 31,
        // clamp `0x8000_0000` (only from `i32::MIN * i32::MIN`) to `0x7fff_ffff`.
        let thirty_one = self.cx.builder.ins().iconst(I32, 31);
        let half = self.splat_const(I64X2, 1 << 30);
        let ovf_val = self.splat_const(I64X2, 1 << 31);
        let n_lo = self.cx.builder.ins().swiden_low(n);
        let m_lo = self.cx.builder.ins().swiden_low(m);
        let lo = self.sqdmulh_32_half(n_lo, m_lo, round, thirty_one, half, ovf_val);
        let n_hi = self.cx.builder.ins().swiden_high(n);
        let m_hi = self.cx.builder.ins().swiden_high(m);
        let hi = self.sqdmulh_32_half(n_hi, m_hi, round, thirty_one, half, ovf_val);
        let packed = self.shuffle(lo, hi, [0, 1, 2, 3, 8, 9, 10, 11, 16, 17, 18, 19, 24, 25, 26, 27]);
        self.as_lanes(packed, 2)
    }

    fn sqdmulh_32_half(
        &mut self,
        n_wide: Value,
        m_wide: Value,
        round: bool,
        thirty_one: Value,
        half: Value,
        ovf_val: Value,
    ) -> Value {
        let mut p = self.cx.builder.ins().imul(n_wide, m_wide);
        if round {
            p = self.cx.builder.ins().iadd(p, half);
        }
        let s = self.cx.builder.ins().sshr(p, thirty_one);
        let ovf = self.cx.builder.ins().icmp(IntCC::Equal, s, ovf_val);
        let clamped = self.cx.builder.ins().iadd(s, ovf);
        self.bytes(clamped)
    }

    /// `sqdmull` on widened lanes (`I32X4` or `I64X2`): overflows only to `wide_MIN`.
    pub(super) fn sqdmull(&mut self, ty: Type, n: Value, m: Value) -> Value {
        let one = self.cx.builder.ins().iconst(I32, 1);
        let prod = self.cx.builder.ins().imul(n, m);
        let doubled = self.cx.builder.ins().ishl(prod, one);
        let min = self.splat_const(ty, smin_val(ty.lane_bits()));
        let ovf = self.cx.builder.ins().icmp(IntCC::Equal, doubled, min);
        self.cx.builder.ins().iadd(doubled, ovf)
    }

    /// Bit-reverse each byte of `n` (`I8X16`) via two 4-bit nibble `swizzle` lookups.
    pub(super) fn rbit_bytes(&mut self, n: Value) -> Value {
        let four = self.cx.builder.ins().iconst(I32, 4);
        let low_mask = self.splat_const(I8X16, 0x0f);
        let lo = self.cx.builder.ins().band(n, low_mask);
        let hi = self.cx.builder.ins().ushr(n, four);
        let rev_hi = self.vector_const(u128::from_le_bytes(REV_HI));
        let rev_lo = self.vector_const(u128::from_le_bytes(REV_LO));
        let a = self.cx.builder.ins().swizzle(rev_hi, lo);
        let b = self.cx.builder.ins().swizzle(rev_lo, hi);
        self.cx.builder.ins().bor(a, b)
    }

    /// Count leading zeros of each lane (`I8X16`, `I16X8` or `I32X4`).
    pub(super) fn clz_lanes(&mut self, ty: Type, n: Value) -> Value {
        let bytes = self.bytes(n);
        let four = self.cx.builder.ins().iconst(I32, 4);
        let low_mask = self.splat_const(I8X16, 0x0f);
        let zero8 = self.splat_const(I8X16, 0);
        let clz4 = self.vector_const(u128::from_le_bytes(CLZ4));
        let hi = self.cx.builder.ins().ushr(bytes, four);
        let lo = self.cx.builder.ins().band(bytes, low_mask);
        let hi_c = self.cx.builder.ins().swizzle(clz4, hi);
        let lo_c = self.cx.builder.ins().swizzle(clz4, lo);
        let hi_zero = self.cx.builder.ins().icmp(IntCC::Equal, hi, zero8);
        let add_lo = self.cx.builder.ins().band(lo_c, hi_zero);
        let c8 = self.cx.builder.ins().iadd(hi_c, add_lo);
        if ty == I8X16 {
            return c8;
        }
        let eight = self.cx.builder.ins().iconst(I32, 8);
        let mask16 = self.splat_const(I16X8, 0xff);
        let eight16 = self.splat_const(I16X8, 8);
        let c16_in = self.as_lanes(c8, 1);
        let hi8 = self.cx.builder.ins().ushr(c16_in, eight);
        let lo8 = self.cx.builder.ins().band(c16_in, mask16);
        let hi8_zero = self.cx.builder.ins().icmp(IntCC::Equal, hi8, eight16);
        let add8 = self.cx.builder.ins().band(lo8, hi8_zero);
        let c16 = self.cx.builder.ins().iadd(hi8, add8);
        if ty == I16X8 {
            return c16;
        }
        let sixteen = self.cx.builder.ins().iconst(I32, 16);
        let mask32 = self.splat_const(I32X4, 0xffff);
        let sixteen32 = self.splat_const(I32X4, 16);
        let c16_bytes = self.bytes(c16);
        let c32_in = self.as_lanes(c16_bytes, 2);
        let hi16 = self.cx.builder.ins().ushr(c32_in, sixteen);
        let lo16 = self.cx.builder.ins().band(c32_in, mask32);
        let hi16_zero = self.cx.builder.ins().icmp(IntCC::Equal, hi16, sixteen32);
        let add16 = self.cx.builder.ins().band(lo16, hi16_zero);
        self.cx.builder.ins().iadd(hi16, add16)
    }

    /// Count leading sign bits (`cls`): `clz(n ^ (n >>_s 1)) - 1`.
    pub(super) fn cls_lanes(&mut self, ty: Type, n: Value) -> Value {
        let one = self.cx.builder.ins().iconst(I32, 1);
        let shifted = self.cx.builder.ins().sshr(n, one);
        let differs = self.cx.builder.ins().bxor(n, shifted);
        let zeros = self.clz_lanes(ty, differs);
        let one_v = self.splat_const(ty, 1);
        self.cx.builder.ins().isub(zeros, one_v)
    }

    /// Rounding right shift by `1..=width`: `(n >> k) + ((n >> (k - 1)) & 1)`, overflow-free.
    pub(super) fn round_shift_right(&mut self, n: Value, places: u8, signed: bool) -> Value {
        let ty = self.cx.builder.func.dfg.value_type(n);
        let base = self.shift_right(n, places, signed);
        let one = self.splat_const(ty, 1);
        let pre = if places <= 1 {
            n
        } else {
            let k = self.cx.builder.ins().iconst(I32, i64::from(places.wrapping_sub(1)));
            self.cx.builder.ins().ushr(n, k)
        };
        let round_bit = self.cx.builder.ins().band(pre, one);
        self.cx.builder.ins().iadd(base, round_bit)
    }

    /// Saturating left shift by immediate `k` (`0..width`): `sqshl`, `uqshl`, `sqshlu`.
    pub(super) fn sat_shift_left(&mut self, ty: Type, n: Value, places: u8, signed_in: bool, signed_out: bool) -> Value {
        let bits = ty.lane_bits();
        let zero = self.splat_const(ty, 0);
        if !signed_out {
            let src = if signed_in {
                let non_neg = self.cx.builder.ins().icmp(IntCC::SignedGreaterThanOrEqual, n, zero);
                self.cx.builder.ins().band(n, non_neg)
            } else {
                n
            };
            if places == 0 {
                return src;
            }
            let k = self.cx.builder.ins().iconst(I32, i64::from(places));
            let shifted = self.cx.builder.ins().ishl(src, k);
            let limit = self.splat_const(ty, umax_val(bits).wrapping_shr(places.into()));
            let ovf = self.cx.builder.ins().icmp(IntCC::UnsignedGreaterThan, src, limit);
            return self.cx.builder.ins().bor(shifted, ovf);
        }
        if places == 0 {
            return n;
        }
        let k = self.cx.builder.ins().iconst(I32, i64::from(places));
        let shifted = self.cx.builder.ins().ishl(n, k);
        let back = self.cx.builder.ins().sshr(shifted, k);
        let ovf = self.cx.builder.ins().icmp(IntCC::NotEqual, back, n);
        let sign = self.cx.builder.ins().icmp(IntCC::SignedLessThan, n, zero);
        let smax = self.splat_const(ty, smax_val(bits));
        let sat = self.cx.builder.ins().bxor(sign, smax);
        self.cx.builder.ins().bitselect(ovf, sat, shifted)
    }

    /// Vector barrel shift left/right by the low `log2(bits)` bits of each lane of `amt`.
    fn barrel_shift(&mut self, ty: Type, mut v: Value, amt: Value, left: bool, signed: bool) -> Value {
        let zero = self.splat_const(ty, 0);
        let stages = ty.lane_bits().trailing_zeros();
        for stage in 0..stages {
            let step = 1_u32.wrapping_shl(stage);
            let bit_mask = self.splat_const(ty, u64::from(step));
            let has = self.cx.builder.ins().band(amt, bit_mask);
            let take = self.cx.builder.ins().icmp(IntCC::NotEqual, has, zero);
            let c = self.cx.builder.ins().iconst(I32, i64::from(step));
            let moved = if left {
                self.cx.builder.ins().ishl(v, c)
            } else if signed {
                self.cx.builder.ins().sshr(v, c)
            } else {
                self.cx.builder.ins().ushr(v, c)
            };
            v = self.cx.builder.ins().bitselect(take, moved, v);
        }
        v
    }

    /// Per-lane shift by the signed low byte of `m` (`ushl`, `sshl`, `urshl`, `srshl`,
    /// `uqshl`, `sqshl`, `uqrshl`, `sqrshl`).
    pub(super) fn shift_by_reg(&mut self, ty: Type, n: Value, m: Value, signed: bool, round: bool, saturate: bool) -> Value {
        let bits = ty.lane_bits();
        let zero = self.splat_const(ty, 0);
        let width_v = self.splat_const(ty, u64::from(bits));
        // Sign-extend the low byte of each lane of `m`.
        let s = if bits == 8 {
            m
        } else {
            let up = self.cx.builder.ins().iconst(I32, i64::from(bits.wrapping_sub(8)));
            let top = self.cx.builder.ins().ishl(m, up);
            self.cx.builder.ins().sshr(top, up)
        };
        let is_right = self.cx.builder.ins().icmp(IntCC::SignedLessThan, s, zero);

        // Right-shift path (`s < 0`, shift right by `r = -s` in `1..=128`).
        let r = self.cx.builder.ins().ineg(s);
        let right_res = if round {
            let one_v = self.splat_const(ty, 1);
            let one = self.cx.builder.ins().iconst(I32, 1);
            let rm1 = self.cx.builder.ins().isub(r, one_v);
            let pre = self.barrel_shift(ty, n, rm1, false, signed);
            let base = if signed { self.cx.builder.ins().sshr(pre, one) } else { self.cx.builder.ins().ushr(pre, one) };
            let bit = self.cx.builder.ins().band(pre, one_v);
            let rounded = self.cx.builder.ins().iadd(base, bit);
            let too_big = self.cx.builder.ins().icmp(IntCC::UnsignedGreaterThan, r, width_v);
            self.cx.builder.ins().band_not(rounded, too_big)
        } else {
            let moved = self.barrel_shift(ty, n, r, false, signed);
            let ge_w = self.cx.builder.ins().icmp(IntCC::UnsignedGreaterThanOrEqual, r, width_v);
            if signed {
                let top = self.cx.builder.ins().iconst(I32, i64::from(bits.wrapping_sub(1)));
                let sign = self.cx.builder.ins().sshr(n, top);
                self.cx.builder.ins().bitselect(ge_w, sign, moved)
            } else {
                self.cx.builder.ins().band_not(moved, ge_w)
            }
        };

        // Left-shift path (`s >= 0`, shift left by `s` in `0..=127`).
        let shifted = self.barrel_shift(ty, n, s, true, false);
        let ge_w = self.cx.builder.ins().icmp(IntCC::UnsignedGreaterThanOrEqual, s, width_v);
        let left_res = if !saturate {
            self.cx.builder.ins().band_not(shifted, ge_w)
        } else {
            let back = self.barrel_shift(ty, shifted, s, false, signed);
            let lost = self.cx.builder.ins().icmp(IntCC::NotEqual, back, n);
            let nz = self.cx.builder.ins().icmp(IntCC::NotEqual, n, zero);
            let far = self.cx.builder.ins().band(ge_w, nz);
            let ovf = self.cx.builder.ins().bor(lost, far);
            if signed {
                let sign = self.cx.builder.ins().icmp(IntCC::SignedLessThan, n, zero);
                let smax = self.splat_const(ty, smax_val(bits));
                let sat = self.cx.builder.ins().bxor(sign, smax);
                self.cx.builder.ins().bitselect(ovf, sat, shifted)
            } else {
                self.cx.builder.ins().bor(shifted, ovf)
            }
        };
        self.cx.builder.ins().bitselect(is_right, right_res, left_res)
    }
}
