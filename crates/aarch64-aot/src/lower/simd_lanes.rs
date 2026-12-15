//! The forms of Advanced SIMD that combine lanes across a register (`simd`): pairwise
//! operations, reductions, widening and narrowing, and table lookups.

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::{InstBuilder, Value};
use wasmos_aarch64::simd::Lane;

use super::simd::{lane_type, vector_type};
use super::Lower;

/// Bytes of a lane of `size`.
const fn lane_bytes(size: u8) -> u8 {
    1_u8.wrapping_shl(size as u32 & 3)
}

/// Byte `at` of a vector as its lane and its byte in the lane.
fn split(at: u8, bytes: u8) -> (u8, u8) {
    (at.checked_div(bytes).unwrap_or(0), at.checked_rem(bytes).unwrap_or(0))
}

/// Lanes of `1 << size` bytes in a register of sixteen bytes, or of eight.
const fn count(size: u8, q: bool) -> u8 {
    let bytes: u8 = if q { 16 } else { 8 };
    bytes.wrapping_shr(size as u32 & 3)
}

impl Lower<'_, '_, '_, '_> {
    /// Lane `i` of the result from lanes `2i` and `2i + 1` of `rn` followed by `rm`.
    pub(super) fn pairs(&mut self, op: Lane, size: u8, q: bool, rn: u8, rm: u8) -> Value {
        let (lanes, bytes) = (count(size, q), lane_bytes(size));
        // The byte of `n:m` (each `lanes` lanes long) that byte `k` of lane `i` of the
        // sequence of all their lanes is.
        let source = |i: u8, k: u8| {
            let (register, lane) = if i < lanes { (0, i) } else { (16, i.wrapping_sub(lanes)) };
            lane.wrapping_mul(bytes).wrapping_add(k).wrapping_add(register)
        };
        let mask = |odd: u8| {
            let mut mask = [32_u8; 16];
            for (at, byte) in mask.iter_mut().enumerate().take(usize::from(lanes.wrapping_mul(bytes))) {
                let (i, k) = split(at as u8, bytes);
                *byte = source(i.wrapping_mul(2).wrapping_add(odd), k);
            }
            mask
        };
        let (n, m) = (self.v(rn), self.v(rm));
        let evens = self.shuffle(n, m, mask(0));
        let odds = self.shuffle(n, m, mask(1));
        let (first, second) = (self.as_lanes(evens, size), self.as_lanes(odds, size));
        let value = self.lane(op, vector_type(size), first, first, second);
        self.bytes(value)
    }

    /// The first `lanes` lanes of `size` of `value` combined by `op`, in lane 0 of the result,
    /// as the halves of what is left are combined until one lane is.
    pub(super) fn reduce(&mut self, op: Lane, size: u8, lanes: u8, value: Value) -> Value {
        let mut value = value;
        let mut left = lanes;
        while left > 1 {
            let half = left / 2;
            let down = half.wrapping_mul(lane_bytes(size));
            let mut mask = [32_u8; 16];
            for (at, byte) in mask.iter_mut().enumerate() {
                let from = (at as u8).wrapping_add(down);
                if from < 16 {
                    *byte = from;
                }
            }
            let upper = self.shuffle(value, value, mask);
            let (a, b) = (self.as_lanes(value, size), self.as_lanes(upper, size));
            let combined = self.lane(op, vector_type(size), a, a, b);
            value = self.bytes(combined);
            left = half;
        }
        value
    }

    /// The sum of the lanes of `rn`, extended to twice their size, in lane 0.
    pub(super) fn reduce_long(&mut self, size: u8, q: bool, signed: bool, rn: u8) -> Value {
        let n = self.typed(rn, size);
        let low = if signed { self.cx.builder.ins().swiden_low(n) } else { self.cx.builder.ins().uwiden_low(n) };
        let (sum, lanes) = if q {
            let high = if signed { self.cx.builder.ins().swiden_high(n) } else { self.cx.builder.ins().uwiden_high(n) };
            (self.cx.builder.ins().iadd(low, high), count(size, q) / 2)
        } else {
            (low, count(size, q))
        };
        let wide = size.wrapping_add(1);
        let sum = self.bytes(sum);
        let total = self.reduce(Lane::Add, wide, lanes, sum);
        self.only_lane(total, wide)
    }

    /// Lane 0 of `value`, of `size`, in a register otherwise clear.
    fn only_lane(&mut self, value: Value, size: u8) -> Value {
        let typed = self.as_lanes(value, size);
        let lane = self.cx.builder.ins().extractlane(typed, 0);
        let lane = if size == 3 { lane } else { self.cx.builder.ins().uextend(lane_type(3), lane) };
        let vector = self.cx.builder.ins().scalar_to_vector(vector_type(3), lane);
        self.bytes(vector)
    }

    /// The lanes of one half of `reg` as lanes of twice the size, extended.
    fn widen_half(&mut self, reg: u8, size: u8, upper: bool, signed: bool) -> Value {
        let n = self.typed(reg, size);
        let ins = self.cx.builder.ins();
        match (upper, signed) {
            (false, false) => ins.uwiden_low(n),
            (false, true) => ins.swiden_low(n),
            (true, false) => ins.uwiden_high(n),
            (true, true) => ins.swiden_high(n),
        }
    }

    #[allow(clippy::too_many_arguments, reason = "the fields of one form")]
    pub(super) fn long(&mut self, op: Lane, size: u8, upper: bool, signed: bool, wide_n: bool, rd: u8, rn: u8, rm: u8) -> Value {
        let wide = size.wrapping_add(1);
        let n = if wide_n { self.typed(rn, wide) } else { self.widen_half(rn, size, upper, signed) };
        // A shift reads no second register.
        let m = if matches!(op, Lane::Shl(_)) { n } else { self.widen_half(rm, size, upper, signed) };
        let d = self.typed(rd, wide);
        let value = self.lane(op, vector_type(wide), d, n, m);
        self.bytes(value)
    }

    /// The lanes of `rn`, of twice `size`, shifted right and cut to `size`.
    pub(super) fn narrow_lanes(&mut self, shift: u8, size: u8, upper: bool, rd: u8, rn: u8) -> Value {
        let wide = self.typed(rn, size.wrapping_add(1));
        let shifted = if shift == 0 { wide } else { self.shift_right(wide, shift, false) };
        let shifted = self.bytes(shifted);
        let bytes = lane_bytes(size);
        let mut mask = [32_u8; 16];
        let (narrowed, kept): (u8, u8) = if upper { (8, 0) } else { (0, 8) };
        for j in 0..8_u8 {
            let (i, k) = split(j, bytes);
            if let Some(byte) = mask.get_mut(usize::from(narrowed.wrapping_add(j))) {
                *byte = i.wrapping_mul(bytes).wrapping_mul(2).wrapping_add(k);
            }
            if upper {
                if let Some(byte) = mask.get_mut(usize::from(kept.wrapping_add(j))) {
                    *byte = j.wrapping_add(16);
                }
            }
        }
        let d = if upper { self.v(rd) } else { shifted };
        self.shuffle(shifted, d, mask)
    }

    /// `tbl` and `tbx`: a lookup of each byte of `rm` in the table of `len` registers from
    /// `rn` on, one register at a time. A lookup past a register gives zero, so what a byte
    /// picks in one is all it gets.
    #[allow(clippy::too_many_arguments, reason = "the fields of one form")]
    pub(super) fn table(&mut self, len: u8, keep: bool, q: bool, rd: u8, rn: u8, rm: u8) -> Value {
        let indices = self.v(rm);
        let mut result = self.vector_const(0);
        for k in 0..len {
            let table = self.v(rn.wrapping_add(k) & 31);
            // A byte before this register's part of the table wraps to past it.
            let offset = self.vector_const(u128::from_le_bytes([k.wrapping_mul(16); 16]));
            let local = self.cx.builder.ins().isub(indices, offset);
            let picked = self.cx.builder.ins().swizzle(table, local);
            result = self.cx.builder.ins().bor(result, picked);
        }
        if keep {
            let end = self.vector_const(u128::from_le_bytes([len.wrapping_mul(16); 16]));
            let inside = self.cx.builder.ins().icmp(IntCC::UnsignedLessThan, indices, end);
            let d = self.v(rd);
            result = self.cx.builder.ins().bitselect(inside, result, d);
        }
        self.half(result, q)
    }
}
