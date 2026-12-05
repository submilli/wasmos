//! Fuzz target for `wasmos_rv64::decode` and `wasmos_rv64::decode::vector`.

use wasmos_rv64::decode::{decode, vector, Inst, Op};

use crate::check;

pub fn fuzz_decode(data: &[u8]) {
    // 1. Check sub-2-byte slices always return `None`.
    check(decode(&[]).is_none(), "empty slice must decode to None");
    if let Some(one) = data.get(..1) {
        check(decode(one).is_none(), "1-byte slice must decode to None");
    }

    // 2. Sweep every byte offset through `decode` and verify framing, register bounds,
    //    `uses_defs` x0 exclusion, trailing-byte independence, and RVV sub-decoder agreement.
    for offset in 0..data.len() {
        let Some(slice) = data.get(offset..) else { break };
        verify_slice(slice);
    }

    // 3. Also test truncated 2-byte and 3-byte prefixes explicitly.
    for win_len in [2_usize, 3] {
        for chunk in data.chunks(win_len) {
            verify_slice(chunk);
        }
    }

    // 4. Directly fuzz RVV sub-decoders on every 4-byte window.
    for win in data.windows(4) {
        let Some((&b0, &b1, &b2, &b3)) =
            win.first().zip(win.get(1)).zip(win.get(2)).zip(win.get(3)).map(|(((a, b), c), d)| (a, b, c, d))
        else {
            continue;
        };
        let word = u32::from_le_bytes([b0, b1, b2, b3]);
        verify_vector_subdecoders(word);
    }
}

fn verify_slice(slice: &[u8]) {
    let decoded = decode(slice);
    if slice.len() < 2 {
        check(decoded.is_none(), "<2 byte slice decoded to Some");
        return;
    }
    let first = slice.first().copied().unwrap_or(0);
    let is_32bit = (first & 3) == 3;

    if is_32bit && slice.len() < 4 {
        check(decoded.is_none(), "truncated 32-bit encoding must decode to None");
        return;
    }

    let Some(inst) = decoded else {
        check(false, "sufficiently long slice must decode to Some(Inst)");
        return;
    };

    let expected_len: u8 = if is_32bit { 4 } else { 2 };
    check(inst.len == expected_len, "Inst::len must match Quadrant bits");

    // Trailing-byte independence: decoding the exact `inst.len` prefix or the prefix followed
    // by different trailing bytes must produce the exact same `Inst`.
    let exact_len = usize::from(inst.len);
    if let Some(exact) = slice.get(..exact_len) {
        check(decode(exact) == Some(inst), "decode(exact prefix) differed from decode(slice)");
        let mut padded = [0xa5_u8; 8];
        if let Some(dst) = padded.get_mut(..exact_len) {
            dst.copy_from_slice(exact);
        }
        check(decode(&padded) == Some(inst), "decode depended on bytes past Inst::len");
    }

    verify_inst_invariants(&inst);
}

fn verify_inst_invariants(inst: &Inst) {
    check(inst.rd < 32, "Inst::rd >= 32");
    check(inst.rs1 < 32, "Inst::rs1 >= 32");
    check(inst.rs2 < 32, "Inst::rs2 >= 32");
    check(inst.rs3 < 32, "Inst::rs3 >= 32");
    check(inst.rm < 8, "Inst::rm >= 8");
    check(matches!(inst.len, 2 | 4), "Inst::len not in {2, 4}");

    let (uses, defs) = inst.uses_defs();
    check((uses & 1) == 0, "x0 appeared in uses_defs().0");
    check((defs & 1) == 0, "x0 appeared in uses_defs().1");

    // Touch `shape()` and `csr_writes()` on every decoded instruction.
    let _ = inst.shape();
    if matches!(inst.op, Op::Csrrw | Op::Csrrwi) {
        check(inst.csr_writes(), "csrrw/csrrwi must report csr_writes() == true");
    }

    // Vector `Op` variants keep the 32-bit instruction word in `imm` and must agree with
    // `decode::vector`.
    match inst.op {
        Op::Vload | Op::Vstore => {
            let ok = u32::try_from(inst.imm).ok().and_then(vector::mem).is_some();
            check(ok, "Vload/Vstore Inst::imm rejected by decode::vector::mem");
        }
        Op::Vsetvli | Op::Vsetivli | Op::Vsetvl => {
            let ok = u32::try_from(inst.imm).ok().and_then(vector::vset).is_some();
            check(ok, "Vset* Inst::imm rejected by decode::vector::vset");
        }
        Op::Vv | Op::Vx | Op::Vf | Op::VtoX | Op::VtoF => {
            let ok = u32::try_from(inst.imm).ok().and_then(vector::arith).is_some();
            check(ok, "OP-V Inst::imm rejected by decode::vector::arith");
        }
        _ => {}
    }
}

fn verify_vector_subdecoders(word: u32) {
    if let Some(arith) = vector::arith(word) {
        check(arith.vd < 32, "VArith::vd >= 32");
        check(arith.vs2 < 32, "VArith::vs2 >= 32");
        check(arith.rs1 < 32, "VArith::rs1 >= 32");
        let simm = arith.simm();
        check((-16..=15).contains(&simm), "VArith::simm out of 5-bit signed range");
    }
    if let Some(mem) = vector::mem(word) {
        check(mem.vd < 32, "VMem::vd >= 32");
        check(mem.rs1 < 32, "VMem::rs1 >= 32");
        check(mem.rs2 < 32, "VMem::rs2 >= 32");
        check((1..=8).contains(&mem.nf), "VMem::nf out of 1..=8");
        check(matches!(mem.eew, 1 | 2 | 4 | 8), "VMem::eew not in {1, 2, 4, 8}");
    }
    if let Some(vset) = vector::vset(word) {
        match vset {
            vector::Vset::Vli { vtype } => check(vtype < (1 << 11), "Vli vtype >= 2048"),
            vector::Vset::Vivli { vtype } => check(vtype < (1 << 10), "Vivli vtype >= 1024"),
            vector::Vset::Vl => {}
        }
    }
}
