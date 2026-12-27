//! Loads and stores of Advanced SIMD structures (`simd`): `ld1`..`ld4`, `st1`..`st4`, their
//! single-lane forms, and `ld1r`..`ld4r`. Memory is accessed first, the base register is
//! written back next and the loaded registers last, as the reference executor does; a fault
//! leaves every register as it was.

use cranelift_codegen::ir::types::{I64, I64X2, I8X16};
use cranelift_codegen::ir::{InstBuilder, MemFlagsData, Value};
use wasmos_aarch64::simd::Transfer;
use wasmtime_environ::WasmResult;

use super::mem::Place;
use super::simd::{lane_type, vector_type};
use super::Lower;
use crate::decode::{Inst, Mode, ZR};

/// Marker in a 64-byte source map for a byte that is cleared to zero.
const NONE: u8 = 0xff;

/// Byte maps for an interleaved transfer of `registers` (`2..=4`) registers with elements of
/// `1 << size` bytes (`16` bytes per register if `q`, `8` otherwise).
///
/// For loads, entry `r` gives for each byte of register `r` its offset in the memory transfer
/// (`0..64`), or [`NONE`] for cleared upper bytes. For stores, entry `c` gives for each byte
/// of memory chunk `c` (`c * 16..c * 16 + 16`) its source byte `r * 16 + b` in the source
/// registers, or [`NONE`] past the end of the transfer.
fn interleave_masks(registers: u8, size: u8, q: bool, load: bool) -> [[u8; 16]; 4] {
    let mut masks = [[NONE; 16]; 4];
    let shift = u32::from(size & 3);
    let elem_bytes = 1_u8.wrapping_shl(shift);
    let reg_bytes: u8 = if q { 16 } else { 8 };
    let elems = reg_bytes.wrapping_shr(shift);
    for r in 0..registers {
        for e in 0..elems {
            let mem_base = e.wrapping_mul(registers).wrapping_add(r).wrapping_mul(elem_bytes);
            let reg_base = e.wrapping_mul(elem_bytes);
            for b in 0..elem_bytes {
                let mem_byte = mem_base.wrapping_add(b);
                let reg_byte = reg_base.wrapping_add(b);
                let (dst_vec, dst_byte, src_byte) = if load {
                    (usize::from(r), usize::from(reg_byte), mem_byte)
                } else {
                    (
                        usize::from(mem_byte.wrapping_shr(4)),
                        usize::from(mem_byte & 15),
                        r.wrapping_shl(4).wrapping_add(reg_byte),
                    )
                };
                if let Some(slot) = masks.get_mut(dst_vec).and_then(|mask| mask.get_mut(dst_byte)) {
                    *slot = src_byte;
                }
            }
        }
    }
    masks
}

impl Lower<'_, '_, '_, '_> {
    /// The address `inst` accesses and what it writes back to its base register.
    fn simd_place(&mut self, inst: &Inst) -> (Value, Option<Value>) {
        let base = self.x(inst.rn);
        if inst.mode != Mode::Post {
            return (base, None);
        }
        let step = if inst.rm == ZR { self.iconst(inst.imm as u64) } else { self.x(inst.rm) };
        (base, Some(self.cx.builder.ins().iadd(base, step)))
    }

    /// Loads `total` bytes (a multiple of 8, up to 64) as 16-byte chunks, using an 8-byte load
    /// for a trailing half-chunk (`24` bytes) so nothing past `total` is touched.
    fn load_chunks(&mut self, flags: MemFlagsData, addr: Value, total: u8) -> Vec<Value> {
        let count = total.saturating_add(15).wrapping_shr(4);
        let mut chunks = Vec::with_capacity(usize::from(count));
        for c in 0..count {
            let offset = c.wrapping_mul(16);
            let chunk = if offset.wrapping_add(16) <= total {
                self.cx.builder.ins().load(I8X16, flags, addr, i32::from(offset))
            } else {
                let low = self.cx.builder.ins().load(I64, flags, addr, i32::from(offset));
                let vector = self.cx.builder.ins().scalar_to_vector(I64X2, low);
                self.bytes(vector)
            };
            chunks.push(chunk);
        }
        chunks
    }

    /// Stores `chunks` covering `total` bytes (a multiple of 8, up to 64), using an 8-byte
    /// store for a trailing half-chunk (`24` bytes).
    fn store_chunks(&mut self, flags: MemFlagsData, addr: Value, total: u8, chunks: &[Value]) {
        for (c, &chunk) in chunks.iter().enumerate() {
            let offset = (c as u8).wrapping_mul(16);
            if offset.wrapping_add(16) <= total {
                self.cx.builder.ins().store(flags, chunk, addr, i32::from(offset));
            } else {
                let lanes = self.as_lanes(chunk, 3);
                let low = self.cx.builder.ins().extractlane(lanes, 0);
                self.cx.builder.ins().store(flags, low, addr, i32::from(offset));
            }
        }
    }

    /// Builds one 16-byte vector from up to four 16-byte `sources`: byte `i` is byte
    /// `want[i] % 16` of `sources[want[i] / 16]`, or zero where `want[i] >= 64`.
    fn gather(&mut self, sources: &[Value], want: [u8; 16]) -> Value {
        let mut used = [0_u8; 4];
        let mut count = 0_usize;
        for &at in &want {
            if at < 64 {
                let src = at.wrapping_shr(4);
                if !used.get(..count).is_some_and(|seen| seen.contains(&src)) {
                    if let Some(slot) = used.get_mut(count) {
                        *slot = src;
                        count = count.saturating_add(1);
                    }
                }
            }
        }
        let pick_pair = |this: &mut Self, first: u8, second: u8| {
            let mask = want.map(|at| {
                if at >= 64 {
                    32
                } else if at.wrapping_shr(4) == first {
                    at & 15
                } else if at.wrapping_shr(4) == second {
                    16 | (at & 15)
                } else {
                    32
                }
            });
            let a = sources.get(usize::from(first)).copied().unwrap_or_else(|| this.vector_const(0));
            let b = sources.get(usize::from(second)).copied().unwrap_or(a);
            this.shuffle(a, b, mask)
        };
        let [s0, s1, s2, s3] = used;
        match count {
            0 => self.vector_const(0),
            1 => pick_pair(self, s0, s0),
            2 => pick_pair(self, s0, s1),
            3 => {
                let low = pick_pair(self, s0, s1);
                let high = pick_pair(self, s2, s2);
                self.cx.builder.ins().bor(low, high)
            }
            _ => {
                let low = pick_pair(self, s0, s1);
                let high = pick_pair(self, s2, s3);
                self.cx.builder.ins().bor(low, high)
            }
        }
    }

    pub(super) fn simd_load(&mut self, inst: &Inst, transfer: Transfer) -> WasmResult<()> {
        let (base, back) = self.simd_place(inst);
        let place = Place { index: base, offset: 0, back: None };
        let total = transfer.bytes();
        let (addr, flags) = self.access(inst, &place, total)?;
        let mut loaded = Vec::with_capacity(4);
        match transfer {
            Transfer::Registers { rt, registers, q } => {
                for number in 0..registers {
                    let value = if q {
                        self.cx.builder.ins().load(I8X16, flags, addr, i32::from(number).wrapping_mul(16))
                    } else {
                        let low = self.cx.builder.ins().load(I64, flags, addr, i32::from(number).wrapping_mul(8));
                        let vector = self.cx.builder.ins().scalar_to_vector(I64X2, low);
                        self.bytes(vector)
                    };
                    loaded.push((rt.wrapping_add(number) & 31, value));
                }
            }
            Transfer::Interleaved { rt, registers, size, q } => {
                let chunks = self.load_chunks(flags, addr, total);
                let masks = interleave_masks(registers, size, q, true);
                for (number, &mask) in masks.iter().enumerate().take(usize::from(registers)) {
                    let value = self.gather(&chunks, mask);
                    loaded.push((rt.wrapping_add(number as u8) & 31, value));
                }
            }
            Transfer::Lane { rt, registers, size, index } => {
                for number in 0..registers {
                    let offset = i32::from(number).wrapping_shl(u32::from(size));
                    let lane = self.cx.builder.ins().load(lane_type(size), flags, addr, offset);
                    let reg = rt.wrapping_add(number) & 31;
                    let d = self.typed(reg, size);
                    let value = self.cx.builder.ins().insertlane(d, lane, index);
                    loaded.push((reg, self.bytes(value)));
                }
            }
            Transfer::Replicate { rt, registers, size, q } => {
                for number in 0..registers {
                    let offset = i32::from(number).wrapping_shl(u32::from(size));
                    let lane = self.cx.builder.ins().load(lane_type(size), flags, addr, offset);
                    let vector = self.cx.builder.ins().splat(vector_type(size), lane);
                    let vector = self.bytes(vector);
                    loaded.push((rt.wrapping_add(number) & 31, self.half(vector, q)));
                }
            }
        }
        if let Some(back) = back {
            self.set_x(inst.rn, back);
        }
        for (reg, value) in loaded {
            self.set_v(reg, value);
        }
        Ok(())
    }

    pub(super) fn simd_store(&mut self, inst: &Inst, transfer: Transfer) -> WasmResult<()> {
        let (base, back) = self.simd_place(inst);
        let place = Place { index: base, offset: 0, back: None };
        let total = transfer.bytes();
        let (addr, flags) = self.access(inst, &place, total)?;
        let multi_store = match transfer {
            Transfer::Registers { registers, .. } | Transfer::Lane { registers, .. } => registers > 1,
            Transfer::Interleaved { .. } => total > 16,
            Transfer::Replicate { .. } => false,
        };
        if multi_store {
            self.whole_store(&place, addr, flags, total);
        }
        match transfer {
            Transfer::Registers { rt, registers, q } => {
                for number in 0..registers {
                    let reg = rt.wrapping_add(number) & 31;
                    if q {
                        let value = self.v(reg);
                        self.cx.builder.ins().store(flags, value, addr, i32::from(number).wrapping_mul(16));
                    } else {
                        let lanes = self.typed(reg, 3);
                        let low = self.cx.builder.ins().extractlane(lanes, 0);
                        self.cx.builder.ins().store(flags, low, addr, i32::from(number).wrapping_mul(8));
                    }
                }
            }
            Transfer::Interleaved { rt, registers, size, q } => {
                let mut regs = Vec::with_capacity(usize::from(registers));
                for number in 0..registers {
                    regs.push(self.v(rt.wrapping_add(number) & 31));
                }
                let masks = interleave_masks(registers, size, q, false);
                let count = usize::from(total.saturating_add(15).wrapping_shr(4));
                let mut chunks = Vec::with_capacity(count);
                for &mask in masks.iter().take(count) {
                    chunks.push(self.gather(&regs, mask));
                }
                self.store_chunks(flags, addr, total, &chunks);
            }
            Transfer::Lane { rt, registers, size, index } => {
                for number in 0..registers {
                    let reg = rt.wrapping_add(number) & 31;
                    let lanes = self.typed(reg, size);
                    let lane = self.cx.builder.ins().extractlane(lanes, index);
                    let offset = i32::from(number).wrapping_shl(u32::from(size));
                    self.cx.builder.ins().store(flags, lane, addr, offset);
                }
            }
            // No store replicates (`form`).
            Transfer::Replicate { .. } => return self.execute(inst),
        }
        if let Some(back) = back {
            self.set_x(inst.rn, back);
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    #[test]
    fn interleave_load_and_store_masks_are_inverses() {
        for registers in 2..=4_u8 {
            for q in [false, true] {
                for size in 0..=3_u8 {
                    if size == 3 && !q {
                        continue;
                    }
                    let total = usize::from(registers) * if q { 16 } else { 8 };
                    let load = interleave_masks(registers, size, q, true);
                    let store = interleave_masks(registers, size, q, false);
                    let mem: Vec<u8> = (0..total).map(|i| (i as u8).wrapping_add(1)).collect();
                    let mut regs = [[0_u8; 16]; 4];
                    for r in 0..usize::from(registers) {
                        for i in 0..16 {
                            let at = load[r][i];
                            regs[r][i] = if at < 64 { mem[usize::from(at)] } else { 0 };
                        }
                        if !q {
                            assert_eq!(&regs[r][8..], &[0; 8]);
                        }
                    }
                    let mut roundtrip = vec![0_u8; total];
                    for (at, out) in roundtrip.iter_mut().enumerate() {
                        let src = store[at / 16][at % 16];
                        assert!(src < 64, "r={registers} q={q} size={size} at={at}");
                        *out = regs[usize::from(src >> 4)][usize::from(src & 15)];
                    }
                    assert_eq!(roundtrip, mem, "r={registers} q={q} size={size}");
                }
            }
        }
    }
}
