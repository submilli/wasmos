//! Message-passing (`MP`) and store-buffering (`SB`) AArch64 multi-vCPU worker routines
//! (`SUB-2926`).

use wasmos_aarch64::encode::asm;

use super::{
    BarrierKind, COND_EQ, COND_HS, COND_LO, COND_LS, COND_NE, DMB_ISH, DSB_ISH, cmp_imm, cmp_reg,
    emit_mov64, ldaddal_x, ldapr_x, ldar_x, lsl_x, lsr_x, stlr_x,
};

/// Emits the initial 2-process spin handshake on `[x0 + 0]` so both vCPUs are actively executing
/// on parallel host workers before round 1 begins.
fn emit_start_handshake(w: &mut Vec<u32>) {
    w.push(asm::movz(2, 1, 0));
    w.push(ldaddal_x(2, 3, 0));
    let spin = w.len();
    w.push(asm::ldr(3, 0, 0));
    w.push(cmp_imm(3, 2));
    let back = spin as i32 - w.len() as i32;
    w.push(asm::b_cond(COND_NE, back));
    w.push(ldaddal_x(asm::ZR, 3, 0));
}

/// Position-independent worker `fn(shm: *mut u8, role: u64) -> u64` for Message Passing (`MP`).
///
/// Uses a 128-slot ring of 256-byte-spaced cache lines (`shm + 0x1000 + (i & 127) * 256`) with a
/// 64-round sliding window so the Consumer holds each data slot Modified in its own L1 cache
/// (`str xzr`) while Producer streams `str data; stlr/dmb flag`.
pub fn message_passing_worker(iters: u64, kind: BarrierKind) -> Vec<u32> {
    let mut w = Vec::new();
    emit_start_handshake(&mut w);

    // x9 = &flag (shm + 0x100), x10 = &ack (shm + 0x200), x11 = &data[0] (shm + 0x1000),
    // x12 = i (1..=iters), x13 = iters, x14 = violations.
    w.push(asm::add_imm(9, 0, 0x100, false));
    w.push(asm::add_imm(10, 0, 0x200, false));
    w.push(asm::add_imm(11, 0, 1, true)); // + 0x1000
    w.push(asm::movz(12, 1, 0));
    emit_mov64(&mut w, 13, iters);
    w.push(asm::movz(14, 0, 0));

    let branch_consumer = w.len();
    w.push(0); // patched to `cbnz x1, consumer`

    // --- Producer (role == 0) ---
    let prod_round = w.len();
    let wait_ack = w.len();
    match kind {
        BarrierKind::AcqRel => w.push(ldar_x(2, 10)),
        BarrierKind::Ldapr => w.push(ldapr_x(2, 10)),
        BarrierKind::Dmb => w.extend([asm::ldr(2, 10, 0), DMB_ISH]),
        BarrierKind::Dsb => w.extend([asm::ldr(2, 10, 0), DSB_ISH]),
    }
    w.push(asm::sub_reg(3, 12, 2)); // i - ack
    w.push(cmp_imm(3, 64));
    let back_ack = wait_ack as i32 - w.len() as i32;
    w.push(asm::b_cond(COND_HS, back_ack));

    // slot_ptr = x11 + ((i & 127) << 8)
    w.push(asm::and_imm(4, 12, 0x7f).unwrap());
    w.push(lsl_x(4, 4, 8));
    w.push(asm::add_reg(4, 11, 4));
    w.push(asm::str(12, 4, 0)); // plain data store: data[slot] = i
    match kind {
        BarrierKind::AcqRel | BarrierKind::Ldapr => w.push(stlr_x(12, 9)),
        BarrierKind::Dmb => w.extend([DMB_ISH, asm::str(12, 9, 0)]),
        BarrierKind::Dsb => w.extend([DSB_ISH, asm::str(12, 9, 0)]),
    }
    w.push(asm::add_imm(12, 12, 1, false));
    w.push(cmp_reg(12, 13));
    let back_prod = prod_round as i32 - w.len() as i32;
    w.push(asm::b_cond(COND_LS, back_prod));
    w.push(asm::movz(0, 0, 0));
    w.push(asm::RET);

    // --- Consumer (role == 1) ---
    let consumer = w.len();
    w[branch_consumer] = asm::cbz(true, true, 1, consumer as i32 - branch_consumer as i32);

    let cons_round = w.len();
    let wait_flag = w.len();
    match kind {
        BarrierKind::AcqRel => w.push(ldar_x(2, 9)),
        BarrierKind::Ldapr => w.push(ldapr_x(2, 9)),
        BarrierKind::Dmb | BarrierKind::Dsb => w.push(asm::ldr(2, 9, 0)),
    }
    w.push(cmp_reg(2, 12));
    let back_flag = wait_flag as i32 - w.len() as i32;
    w.push(asm::b_cond(COND_LO, back_flag));
    match kind {
        BarrierKind::Dmb => w.push(DMB_ISH),
        BarrierKind::Dsb => w.push(DSB_ISH),
        BarrierKind::AcqRel | BarrierKind::Ldapr => {}
    }

    w.push(asm::and_imm(4, 12, 0x7f).unwrap());
    w.push(lsl_x(4, 4, 8));
    w.push(asm::add_reg(4, 11, 4));
    w.push(asm::ldr(5, 4, 0)); // plain data load: got = data[slot]
    w.push(cmp_reg(5, 12));
    w.push(asm::b_cond(COND_EQ, 2));
    w.push(asm::add_imm(14, 14, 1, false));
    w.push(asm::str(asm::ZR, 4, 0)); // clear slot to 0, pulling cache line Modified into Consumer L1
    match kind {
        BarrierKind::AcqRel | BarrierKind::Ldapr => w.push(stlr_x(12, 10)),
        BarrierKind::Dmb => w.extend([DMB_ISH, asm::str(12, 10, 0)]),
        BarrierKind::Dsb => w.extend([DSB_ISH, asm::str(12, 10, 0)]),
    }
    w.push(asm::add_imm(12, 12, 1, false));
    w.push(cmp_reg(12, 13));
    let back_cons = cons_round as i32 - w.len() as i32;
    w.push(asm::b_cond(COND_LS, back_cons));
    w.push(asm::mov_reg(0, 14));
    w.push(asm::RET);
    w
}

/// Position-independent worker `fn(shm: *mut u8, role: u64) -> u64` for Store Buffering (`SB`).
///
/// On round `i` (`1..=iters`), Side 0 writes `x = i` and reads `r0 = y`; Side 1 writes `y = i`
/// and reads `r1 = x` (on distinct 256-byte cache lines). Under sequential consistency for
/// `stlr`+`ldar`, `dmb ish`, and `dsb ish`, `(r0 != i && r1 != i)` is forbidden.
pub fn store_buffering_worker(iters: u64, kind: BarrierKind) -> Vec<u32> {
    let mut w = Vec::new();
    emit_start_handshake(&mut w);

    // x8 = &enter0 (+0x100), x9 = &enter1 (+0x200), x10 = &obs0 (+0x300),
    // x11 = &done0 (+0x400), x12 = &done1 (+0x500),
    // x13 = &x (+0x1000), x14 = &y (+0x1100),
    // x15 = i (1..=iters), x6 = iters, x7 = violations.
    w.push(asm::add_imm(8, 0, 0x100, false));
    w.push(asm::add_imm(9, 0, 0x200, false));
    w.push(asm::add_imm(10, 0, 0x300, false));
    w.push(asm::add_imm(11, 0, 0x400, false));
    w.push(asm::add_imm(12, 0, 0x500, false));
    w.push(asm::add_imm(13, 0, 1, true)); // + 0x1000
    w.push(asm::add_imm(14, 13, 0x100, false)); // + 0x1100
    w.push(asm::movz(15, 1, 0));
    emit_mov64(&mut w, 6, iters);
    w.push(asm::movz(7, 0, 0));

    let branch_side1 = w.len();
    w.push(0); // patched to `cbnz x1, side1`

    // --- Side 0 (role == 0) ---
    let s0_round = w.len();
    w.push(asm::movz(2, 1, 0));
    w.push(ldaddal_x(2, 3, 8)); // enter0 += 1
    let s0_wait_enter = w.len();
    w.push(asm::ldr(3, 9, 0));
    w.push(cmp_reg(3, 15));
    let back = s0_wait_enter as i32 - w.len() as i32;
    w.push(asm::b_cond(COND_LO, back));
    w.push(ldaddal_x(asm::ZR, 3, 9));

    // Small skew sweep: `(i & 7)` iterations.
    w.push(asm::and_imm(2, 15, 7).unwrap());
    w.push(asm::cbz(false, true, 2, 3));
    w.push(asm::sub_imm(2, 2, 1, false));
    w.push(asm::b(-2));

    // Litmus step: store x = i, load r0 = y.
    match kind {
        BarrierKind::AcqRel | BarrierKind::Ldapr => {
            w.push(stlr_x(15, 13));
            w.push(ldar_x(5, 14));
        }
        BarrierKind::Dmb => w.extend([asm::str(15, 13, 0), DMB_ISH, asm::ldr(5, 14, 0)]),
        BarrierKind::Dsb => w.extend([asm::str(15, 13, 0), DSB_ISH, asm::ldr(5, 14, 0)]),
    }

    w.push(asm::str(5, 10, 0)); // obs0 = r0
    w.push(asm::movz(2, 1, 0));
    w.push(ldaddal_x(2, 3, 11)); // done0 += 1
    let s0_wait_done = w.len();
    w.push(asm::ldr(3, 12, 0));
    w.push(cmp_reg(3, 15));
    let back = s0_wait_done as i32 - w.len() as i32;
    w.push(asm::b_cond(COND_LO, back));
    w.push(ldaddal_x(asm::ZR, 3, 12));

    w.push(asm::add_imm(15, 15, 1, false));
    w.push(cmp_reg(15, 6));
    let back = s0_round as i32 - w.len() as i32;
    w.push(asm::b_cond(COND_LS, back));
    w.push(asm::movz(0, 0, 0));
    w.push(asm::RET);

    // --- Side 1 (role == 1) ---
    let side1 = w.len();
    w[branch_side1] = asm::cbz(true, true, 1, side1 as i32 - branch_side1 as i32);

    let s1_round = w.len();
    w.push(asm::movz(2, 1, 0));
    w.push(ldaddal_x(2, 3, 9)); // enter1 += 1
    let s1_wait_enter = w.len();
    w.push(asm::ldr(3, 8, 0));
    w.push(cmp_reg(3, 15));
    let back = s1_wait_enter as i32 - w.len() as i32;
    w.push(asm::b_cond(COND_LO, back));
    w.push(ldaddal_x(asm::ZR, 3, 8));

    // Small skew sweep: `((i >> 3) & 7)` iterations.
    w.push(lsr_x(2, 15, 3));
    w.push(asm::and_imm(2, 2, 7).unwrap());
    w.push(asm::cbz(false, true, 2, 3));
    w.push(asm::sub_imm(2, 2, 1, false));
    w.push(asm::b(-2));

    // Litmus step: store y = i, load r1 = x.
    match kind {
        BarrierKind::AcqRel | BarrierKind::Ldapr => {
            w.push(stlr_x(15, 14));
            w.push(ldar_x(5, 13));
        }
        BarrierKind::Dmb => w.extend([asm::str(15, 14, 0), DMB_ISH, asm::ldr(5, 13, 0)]),
        BarrierKind::Dsb => w.extend([asm::str(15, 14, 0), DSB_ISH, asm::ldr(5, 13, 0)]),
    }

    let s1_wait_done = w.len();
    w.push(asm::ldr(3, 11, 0));
    w.push(cmp_reg(3, 15));
    let back = s1_wait_done as i32 - w.len() as i32;
    w.push(asm::b_cond(COND_LO, back));
    w.push(ldaddal_x(asm::ZR, 3, 11));

    w.push(asm::ldr(4, 10, 0)); // r0 = obs0
    w.push(cmp_reg(4, 15));
    w.push(asm::b_cond(COND_EQ, 4));
    w.push(cmp_reg(5, 15));
    w.push(asm::b_cond(COND_EQ, 2));
    w.push(asm::add_imm(7, 7, 1, false));

    w.push(asm::movz(2, 1, 0));
    w.push(ldaddal_x(2, 3, 12)); // done1 += 1

    w.push(asm::add_imm(15, 15, 1, false));
    w.push(cmp_reg(15, 6));
    let back = s1_round as i32 - w.len() as i32;
    w.push(asm::b_cond(COND_LS, back));
    w.push(asm::mov_reg(0, 7));
    w.push(asm::RET);
    w
}
