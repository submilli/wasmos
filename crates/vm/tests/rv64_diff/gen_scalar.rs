//! Scalar RV64IMAFDC instruction emitters for `rv64_diff::gen`.

use super::asm::*;
use super::gen::ModelScope;
use super::state::{Rng, S_ADDR, S_ATOMIC, S_PCBASE, S_SCRATCH, T_TMP, WORK_GPRS};

pub(super) fn emit_int_op(code: &mut CodeBuf, rng: &mut Rng) {
    let rd = if rng.coin(1, 16) { 0 } else { rng.pick(&WORK_GPRS) };
    let rs1 = rng.pick(&WORK_GPRS);
    let rs2 = rng.pick(&WORK_GPRS);
    let imm = rng.range_i32(-2048, 2047);
    let sh6 = rng.below(64) as i32;
    let sh5 = rng.below(32) as i32;
    let word = match rng.below(29) {
        0 => lui(rd, rng.next_u64() as u32 & 0xf_ffff),
        1 => {
            // Position-independent `auipc`: subtract `S_PCBASE` so result is relative to function start.
            let imm20 = (rng.range_i32(-16, 16) as u32) & 0xf_ffff;
            code.emit32(auipc(T_TMP, imm20));
            sub(rd, T_TMP, S_PCBASE)
        }
        2 => addi(rd, rs1, imm),
        3 => i_type(0x13, 2, rd, rs1, imm),               // slti
        4 => i_type(0x13, 3, rd, rs1, imm),               // sltiu
        5 => i_type(0x13, 4, rd, rs1, imm),               // xori
        6 => i_type(0x13, 6, rd, rs1, imm),               // ori
        7 => i_type(0x13, 7, rd, rs1, imm),               // andi
        8 => i_type(0x13, 1, rd, rs1, sh6),               // slli
        9 => i_type(0x13, 5, rd, rs1, sh6),               // srli
        10 => i_type(0x13, 5, rd, rs1, 0x400 | sh6),      // srai
        11 => r_type(0x33, 0, 0, rd, rs1, rs2),           // add
        12 => r_type(0x33, 0, 0x20, rd, rs1, rs2),        // sub
        13 => r_type(0x33, 1, 0, rd, rs1, rs2),           // sll
        14 => r_type(0x33, 2, 0, rd, rs1, rs2),           // slt
        15 => r_type(0x33, 3, 0, rd, rs1, rs2),           // sltu
        16 => r_type(0x33, 4, 0, rd, rs1, rs2),           // xor
        17 => r_type(0x33, 5, 0, rd, rs1, rs2),           // srl
        18 => r_type(0x33, 5, 0x20, rd, rs1, rs2),        // sra
        19 => r_type(0x33, 6, 0, rd, rs1, rs2),           // or
        20 => r_type(0x33, 7, 0, rd, rs1, rs2),           // and
        21 => i_type(0x1b, 0, rd, rs1, imm),              // addiw
        22 => r_type(0x1b, 1, 0, rd, rs1, sh5 as u8),     // slliw
        23 => r_type(0x1b, 5, 0, rd, rs1, sh5 as u8),     // srliw
        24 => r_type(0x1b, 5, 0x20, rd, rs1, sh5 as u8),  // sraiw
        25 => r_type(0x3b, 0, 0, rd, rs1, rs2),           // addw
        26 => r_type(0x3b, 0, 0x20, rd, rs1, rs2),        // subw
        27 => r_type(0x3b, 1, 0, rd, rs1, rs2),           // sllw
        _ => {
            if rng.coin(1, 2) {
                r_type(0x3b, 5, 0, rd, rs1, rs2) // srlw
            } else {
                r_type(0x3b, 5, 0x20, rd, rs1, rs2) // sraw
            }
        }
    };
    code.emit32(word);
}

pub(super) fn emit_compressed_op(code: &mut CodeBuf, rng: &mut Rng) {
    let rd = rng.pick(&WORK_GPRS); // non-zero, != sp
    let rs2 = rng.pick(&WORK_GPRS);
    let rdp = (8 + rng.below(8)) as u8;
    let rs2p = (8 + rng.below(8)) as u8;
    let imm6 = rng.range_i32(-32, 31) as i8;
    let sh6 = rng.below(64) as i8;
    let sp_off8 = (16 + rng.below(12) * 8) as u16; // 16..=104 (within 128 B frame, skips ra & sig_out)
    let sp_off4 = (16 + rng.below(24) * 4) as u16;
    match rng.below(18) {
        0 => drop(code.emit16(c_nop())),
        1 => drop(code.emit16(c_ci(0, 1, rd, imm6))),  // c.addi
        2 => drop(code.emit16(c_ci(1, 1, rd, imm6))),  // c.addiw
        3 => drop(code.emit16(c_ci(2, 1, rd, imm6))),  // c.li
        4 => {
            let nz = if imm6 == 0 { 1 } else { imm6 };
            code.emit16(c_ci(3, 1, rd, nz)); // c.lui
        }
        5 => drop(code.emit16(c_cb_imm(0, rdp, sh6))),  // c.srli
        6 => drop(code.emit16(c_cb_imm(1, rdp, sh6))),  // c.srai
        7 => drop(code.emit16(c_cb_imm(2, rdp, imm6))), // c.andi
        8 => drop(code.emit16(c_alu(false, rng.below(4) as u16, rdp, rs2p))), // c.sub/xor/or/and
        9 => drop(code.emit16(c_alu(true, rng.below(2) as u16, rdp, rs2p))),  // c.subw/addw
        10 => drop(code.emit16(c_ci(0, 2, rd, sh6))),   // c.slli
        11 => drop(code.emit16(c_cr(false, rd, rs2))),  // c.mv
        12 => drop(code.emit16(c_cr(true, rd, rs2))),   // c.add
        13 => drop(code.emit16(c_lwsp(rd, sp_off4))),   // c.lwsp
        14 => drop(code.emit16(c_ldsp(3, rd, sp_off8))), // c.ldsp
        15 => drop(code.emit16(c_swsp(rs2, sp_off4))),  // c.swsp
        16 => drop(code.emit16(c_sdsp(7, rs2, sp_off8))), // c.sdsp
        _ => {
            // Compressed `r'` memory access (`c.lw`/`c.ld`/`c.sw`/`c.sd`/`c.fld`/`c.fsd`) via `x8`.
            code.emit32(add(T_TMP, 8, 0));
            code.emit32(addi(8, S_SCRATCH, 0));
            let uimm8 = (rng.below(16) * 8) as u16;
            let srcp = (9 + rng.below(7)) as u8; // `x9..x15` (`!= x8`, which temporarily holds `S_SCRATCH`)
            let frp = (8 + rng.below(8)) as u8;
            let kind = rng.below(6);
            match kind {
                0 => drop(code.emit16(c_mem32(2, rdp, 8, uimm8 & 0x7c))),  // c.lw
                1 => drop(code.emit16(c_mem64(3, rdp, 8, uimm8))),         // c.ld
                2 => drop(code.emit16(c_mem32(6, srcp, 8, uimm8 & 0x7c))), // c.sw
                3 => drop(code.emit16(c_mem64(7, srcp, 8, uimm8))),        // c.sd
                4 => drop(code.emit16(c_mem64(1, frp, 8, uimm8))),         // c.fld
                _ => drop(code.emit16(c_mem64(5, frp, 8, uimm8))),         // c.fsd
            }
            if !(matches!(kind, 0 | 1) && rdp == 8) {
                code.emit32(add(8, T_TMP, 0));
            }
        }
    }
}

pub(super) fn emit_diamond_branch(code: &mut CodeBuf, rng: &mut Rng) {
    let rs1 = rng.pick(&WORK_GPRS);
    let rs2 = rng.pick(&WORK_GPRS);
    if rng.coin(1, 3) {
        let rs1p = (8 + rng.below(8)) as u8;
        let bnez = rng.coin(1, 2);
        let br = code.emit16(0);
        emit_int_op(code, rng);
        emit_compressed_op(code, rng);
        let target = code.len();
        code.patch_cb(br, bnez, rs1p, target);
    } else {
        let f3 = rng.pick(&[0_u32, 1, 4, 5, 6, 7]);
        let br = code.emit32(0);
        emit_int_op(code, rng);
        let skip = code.emit32(0);
        let else_lbl = code.len();
        emit_int_op(code, rng);
        let end_lbl = code.len();
        code.patch_b(br, f3, rs1, rs2, else_lbl);
        code.patch_j(skip, 0, end_lbl);
    }
}

pub(super) fn emit_mul_div_op(code: &mut CodeBuf, rng: &mut Rng) {
    let rd = rng.pick(&WORK_GPRS);
    let rs1 = rng.pick(&WORK_GPRS);
    // Frequently supply 0 or -1 in `T_TMP` to hit RISC-V division-by-zero and signed-overflow cases.
    let rs2 = if rng.coin(1, 4) {
        let special = if rng.coin(1, 2) { 0 } else { -1 };
        code.emit32(addi(T_TMP, 0, special));
        T_TMP
    } else {
        rng.pick(&WORK_GPRS)
    };
    let word = match rng.below(13) {
        0 => r_type(0x33, 0, 1, rd, rs1, rs2), // mul
        1 => r_type(0x33, 1, 1, rd, rs1, rs2), // mulh
        2 => r_type(0x33, 2, 1, rd, rs1, rs2), // mulhsu
        3 => r_type(0x33, 3, 1, rd, rs1, rs2), // mulhu
        4 => r_type(0x33, 4, 1, rd, rs1, rs2), // div
        5 => r_type(0x33, 5, 1, rd, rs1, rs2), // divu
        6 => r_type(0x33, 6, 1, rd, rs1, rs2), // rem
        7 => r_type(0x33, 7, 1, rd, rs1, rs2), // remu
        8 => r_type(0x3b, 0, 1, rd, rs1, rs2), // mulw
        9 => r_type(0x3b, 4, 1, rd, rs1, rs2), // divw
        10 => r_type(0x3b, 5, 1, rd, rs1, rs2), // divuw
        11 => r_type(0x3b, 6, 1, rd, rs1, rs2), // remw
        _ => r_type(0x3b, 7, 1, rd, rs1, rs2),  // remuw
    };
    code.emit32(word);
}

pub(super) fn emit_scalar_mem_op(code: &mut CodeBuf, rng: &mut Rng) {
    let reg = rng.pick(&WORK_GPRS);
    // Offsets `0..=240` inside the 256-byte scratch region (aligned AND misaligned!).
    let off = rng.range_i32(0, 240);
    let word = match rng.below(12) {
        0 => i_type(0x03, 0, reg, S_SCRATCH, off), // lb
        1 => i_type(0x03, 1, reg, S_SCRATCH, off), // lh
        2 => i_type(0x03, 2, reg, S_SCRATCH, off), // lw
        3 => i_type(0x03, 3, reg, S_SCRATCH, off), // ld
        4 => i_type(0x03, 4, reg, S_SCRATCH, off), // lbu
        5 => i_type(0x03, 5, reg, S_SCRATCH, off), // lhu
        6 => i_type(0x03, 6, reg, S_SCRATCH, off), // lwu
        7 => s_type(0x23, 0, S_SCRATCH, reg, off), // sb
        8 => s_type(0x23, 1, S_SCRATCH, reg, off), // sh
        9 => s_type(0x23, 2, S_SCRATCH, reg, off), // sw
        10 => s_type(0x23, 3, S_SCRATCH, reg, off), // sd
        _ => FENCE,
    };
    code.emit32(word);
}

pub(super) fn emit_atomic_op(code: &mut CodeBuf, rng: &mut Rng) {
    let dbl = rng.coin(1, 2);
    let step = if dbl { 8 } else { 4 };
    let slots = if dbl { 16 } else { 32 };
    let off = (rng.below(slots) * step) as i32;
    let rd = rng.pick(&WORK_GPRS);
    let rs2 = rng.pick(&WORK_GPRS);
    code.emit32(addi(S_ADDR, S_ATOMIC, off));
    match rng.below(4) {
        // 1. All 9 `amo*` operations (.w and .d)
        0 | 1 => {
            let f5 = rng.pick(&[0x01, 0x00, 0x04, 0x0c, 0x08, 0x10, 0x14, 0x18, 0x1c]);
            code.emit32(amo(f5, dbl, rd, S_ADDR, rs2));
        }
        // 2. Compiler-shaped `lr` -> forward branch -> `sc` -> `bnez retry` (`docs/arch.md` §8.4)
        2 => {
            let retry = code.len();
            code.emit32(amo(0x02, dbl, T_TMP, S_ADDR, 0)); // lr.{w,d}
            let br = code.emit32(0);
            code.emit32(amo(0x03, dbl, T_TMP, S_ADDR, rs2)); // sc.{w,d}
            let retry_br = code.emit32(0);
            code.patch_b(retry_br, 1, T_TMP, 0, retry); // bne T_TMP, x0, retry
            code.emit32(addi(rd, 0, 11));
            let skip = code.emit32(0);
            let taken = code.len();
            code.emit32(addi(rd, 0, 7));
            let done = code.len();
            code.patch_b(br, 0, T_TMP, rs2, taken);
            code.patch_j(skip, 0, done);
        }
        // 3. `sc` without matching reservation (mismatched address or second `sc`) -> fails (1)
        _ => {
            if rng.coin(1, 2) {
                code.emit32(amo(0x02, dbl, T_TMP, S_ADDR, 0)); // lr at `off`
                let other_off = (((off as usize / step + 1) % slots) * step) as i32;
                code.emit32(addi(S_ADDR, S_ATOMIC, other_off));
                code.emit32(amo(0x03, dbl, rd, S_ADDR, rs2)); // sc at `other_off` -> fails
            } else {
                code.emit32(amo(0x03, dbl, rd, S_ADDR, rs2)); // sc with no prior lr -> fails
            }
        }
    }
}

pub(super) fn emit_float_op(code: &mut CodeBuf, rng: &mut Rng, scope: ModelScope) {
    let fmt = rng.below(2) as u32; // 0 = single, 1 = double
    let fd = rng.below(32) as u8;
    let fs1 = rng.below(32) as u8;
    let fs2 = rng.below(32) as u8;
    let fs3 = rng.below(32) as u8;
    let rd = rng.pick(&WORK_GPRS);
    let rs1 = rng.pick(&WORK_GPRS);
    // Arithmetic rounding mode: RNE (0) or DYN (7, with frm == 0) for ReferenceModels;
    // any mode when testing WasmOsOnly (where non-RNE arithmetic modes are ignored on both sides).
    let arith_rm = match scope {
        ModelScope::ReferenceModels => rng.pick(&[0_u32, 7]),
        ModelScope::WasmOsOnly => rng.pick(&[0_u32, 1, 2, 3, 4, 7]),
    };

    let word = match rng.below(18) {
        0 => op_fp(0x00, fmt, arith_rm, fd, fs1, fs2), // fadd
        1 => op_fp(0x01, fmt, arith_rm, fd, fs1, fs2), // fsub
        2 => op_fp(0x02, fmt, arith_rm, fd, fs1, fs2), // fmul
        3 => op_fp(0x03, fmt, arith_rm, fd, fs1, fs2), // fdiv
        4 => op_fp(0x0b, fmt, arith_rm, fd, fs1, 0),   // fsqrt
        5 => {
            let opc = rng.pick(&[0x43, 0x47, 0x4b, 0x4f]);
            fma(opc, fmt, arith_rm, fd, fs1, fs2, fs3) // fmadd/fmsub/fnmsub/fnmadd
        }
        6 => op_fp(0x04, fmt, rng.below(3) as u32, fd, fs1, fs2), // fsgnj/fsgnjn/fsgnjx
        7 => op_fp(0x04, fmt, rng.below(3) as u32, fd, fs1, fs1), // fmv/fneg/fabs
        8 => op_fp(0x05, fmt, rng.below(2) as u32, fd, fs1, fs2), // fmin/fmax
        9 => op_fp(0x14, fmt, rng.below(3) as u32, rd, fs1, fs2), // fle/flt/feq
        10 => op_fp(0x1c, fmt, 1, rd, fs1, 0),                    // fclass
        11 => op_fp(0x1c, fmt, 0, rd, fs1, 0),                    // fmv.x.{w,d}
        12 => op_fp(0x1e, fmt, 0, fd, rs1, 0),                    // fmv.{w,d}.x
        13 => {
            // `fcvt.{w,wu,l,lu}.{s,d}` obeys static rounding modes 0..=4 on ALL 5 engines!
            let kind = rng.below(4) as u8;
            let cvt_rm = rng.pick(&[0_u32, 1, 2, 3, 4]);
            op_fp(0x18, fmt, cvt_rm, rd, fs1, kind)
        }
        14 => {
            let kind = rng.below(4) as u8;
            op_fp(0x1a, fmt, arith_rm, fd, rs1, kind) // fcvt.{s,d}.{w,wu,l,lu}
        }
        15 => {
            if fmt == 0 {
                op_fp(0x08, 0, arith_rm, fd, fs1, 1) // fcvt.s.d
            } else {
                op_fp(0x08, 1, arith_rm, fd, fs1, 0) // fcvt.d.s
            }
        }
        16 => {
            let off = (rng.below(30) * 8) as i32;
            if rng.coin(1, 2) {
                fload(fmt, fd, S_SCRATCH, off)
            } else {
                fstore(fmt, fs2, S_SCRATCH, off)
            }
        }
        _ => {
            if scope == ModelScope::WasmOsOnly {
                let c_op = rng.pick(&[1_u32, 2, 3, 5, 6, 7]);
                let c_num = rng.pick(&[1_u32, 2, 3]);
                let src = if c_op >= 5 { rng.below(32) as u8 } else { rs1 };
                csr(c_op, c_num, src, rd)
            } else {
                op_fp(0x05, fmt, 0, fd, fs1, fs2)
            }
        }
    };
    code.emit32(word);
}
