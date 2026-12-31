//! `crc32b/h/w/x` and `crc32cb/h/w/x` lowered directly to Cranelift IR.
//!
//! Each byte is split into four 2-bit chunks, and each chunk indexes a 4-entry (16-byte)
//! constant vector via `I8X16` `swizzle`. That gives 4 parallel `swizzle`s for `crc32b`,
//! 8 for `crc32h`, 16 for `crc32w`, and two `crc32w` steps for `crc32x`, with no memory
//! accesses, no host calls, and full support on both arm64 and x86-64 hosts (and inside
//! regions of generated code).

use cranelift_codegen::ir::types::{I32, I32X4, I8X16};
use cranelift_codegen::ir::{InstBuilder, Value};
use wasmos_aarch64::{CRC32C_POLY, CRC32_POLY};

use super::Lower;
use crate::decode::{Inst, Op};

/// Feeds `val` (at byte position 0) through `bytes` zero-data byte steps of CRC with `poly`.
const fn crc_bytes(val: u32, bytes: u32, poly: u32) -> u32 {
    let mut c = val;
    let mut bit = 0_u32;
    let total = bytes.wrapping_mul(8);
    while bit < total {
        c = (c >> 1) ^ (poly & 0_u32.wrapping_sub(c & 1));
        bit = bit.wrapping_add(1);
    }
    c
}

/// 16-byte `swizzle` table for 2-bit chunk `chunk` (`0..4`, bits `2*chunk..2*chunk+2`)
/// shifted through `bytes` (`1..=4`) bytes of CRC with `poly`.
const fn table_2bit(bytes: u32, chunk: u32, poly: u32) -> u128 {
    let shift = chunk.wrapping_mul(2);
    let e0 = crc_bytes(0, bytes, poly) as u128;
    let e1 = crc_bytes(1_u32.wrapping_shl(shift), bytes, poly) as u128;
    let e2 = crc_bytes(2_u32.wrapping_shl(shift), bytes, poly) as u128;
    let e3 = crc_bytes(3_u32.wrapping_shl(shift), bytes, poly) as u128;
    e0 | (e1 << 32) | (e2 << 64) | (e3 << 96)
}

/// Byte-lane offsets `[0, 1, 2, 3]` repeated across all four 32-bit lanes.
const LANE_OFFSETS: u128 = u128::from_le_bytes([0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3]);

impl Lower<'_, '_, '_, '_> {
    /// Lowers `crc32b/h/w/x` and `crc32cb/h/w/x`.
    pub(super) fn crc32(&mut self, inst: &Inst) {
        let poly = if inst.op == Op::Crc32c { CRC32C_POLY } else { CRC32_POLY };
        let acc = self.r(inst.rn, false);
        let result = if inst.size == 3 {
            let data = self.x(inst.rm);
            let lo = self.cx.builder.ins().ireduce(I32, data);
            let hi_64 = self.cx.builder.ins().ushr_imm_u(data, 32);
            let hi = self.cx.builder.ins().ireduce(I32, hi_64);
            let mid = self.crc32_word(acc, lo, 2, poly);
            self.crc32_word(mid, hi, 2, poly)
        } else {
            let data = self.r(inst.rm, false);
            self.crc32_word(acc, data, inst.size, poly)
        };
        self.set_r(inst.rd, result);
    }

    /// Computes 1, 2 or 4 bytes (`size` = 0, 1 or 2) of CRC32/CRC32C on `acc` and `data`.
    fn crc32_word(&mut self, acc: Value, data: Value, size: u8, poly: u32) -> Value {
        let x = self.cx.builder.ins().bxor(acc, data);
        // Replicate each byte of `x` across its 32-bit lane: `[b0*4, b1*4, b2*4, b3*4]`.
        let vec = self.cx.builder.ins().scalar_to_vector(I32X4, x);
        let vec_bytes = self.bytes(vec);
        let rep = self.shuffle(vec_bytes, vec_bytes, [0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3]);

        let two = self.cx.builder.ins().iconst(I32, 2);
        let four = self.cx.builder.ins().iconst(I32, 4);
        let mask = self.splat_const(I8X16, 0x0c);
        let offs = self.vector_const(LANE_OFFSETS);

        let sh_l2 = self.cx.builder.ins().ishl(rep, two);
        let sh_r2 = self.cx.builder.ins().ushr(rep, two);
        let sh_r4 = self.cx.builder.ins().ushr(rep, four);
        let m0 = self.cx.builder.ins().band(sh_l2, mask);
        let m1 = self.cx.builder.ins().band(rep, mask);
        let m2 = self.cx.builder.ins().band(sh_r2, mask);
        let m3 = self.cx.builder.ins().band(sh_r4, mask);
        let idx = [
            self.cx.builder.ins().bor(m0, offs),
            self.cx.builder.ins().bor(m1, offs),
            self.cx.builder.ins().bor(m2, offs),
            self.cx.builder.ins().bor(m3, offs),
        ];

        match size {
            0 => {
                let top = self.cx.builder.ins().ushr_imm_u(acc, 8);
                let r = self.crc32_lookup(&idx, 1, 0, poly);
                self.cx.builder.ins().bxor(top, r)
            }
            1 => {
                let top = self.cx.builder.ins().ushr_imm_u(acc, 16);
                let r0 = self.crc32_lookup(&idx, 2, 0, poly);
                let r1 = self.crc32_lookup(&idx, 1, 1, poly);
                let both = self.cx.builder.ins().bxor(r0, r1);
                self.cx.builder.ins().bxor(top, both)
            }
            _ => {
                let r0 = self.crc32_lookup(&idx, 4, 0, poly);
                let r1 = self.crc32_lookup(&idx, 3, 1, poly);
                let r2 = self.crc32_lookup(&idx, 2, 2, poly);
                let r3 = self.crc32_lookup(&idx, 1, 3, poly);
                let a = self.cx.builder.ins().bxor(r0, r1);
                let b = self.cx.builder.ins().bxor(r2, r3);
                self.cx.builder.ins().bxor(a, b)
            }
        }
    }

    fn crc32_lookup(&mut self, idx: &[Value; 4], bytes: u32, lane: u8, poly: u32) -> Value {
        let t0 = self.vector_const(table_2bit(bytes, 0, poly));
        let t1 = self.vector_const(table_2bit(bytes, 1, poly));
        let t2 = self.vector_const(table_2bit(bytes, 2, poly));
        let t3 = self.vector_const(table_2bit(bytes, 3, poly));
        let p0 = self.cx.builder.ins().swizzle(t0, idx[0]);
        let p1 = self.cx.builder.ins().swizzle(t1, idx[1]);
        let p2 = self.cx.builder.ins().swizzle(t2, idx[2]);
        let p3 = self.cx.builder.ins().swizzle(t3, idx[3]);
        let a = self.cx.builder.ins().bxor(p0, p1);
        let b = self.cx.builder.ins().bxor(p2, p3);
        let sum = self.cx.builder.ins().bxor(a, b);
        let lanes = self.as_lanes(sum, 2);
        self.cx.builder.ins().extractlane(lanes, lane)
    }
}
