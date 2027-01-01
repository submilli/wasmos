//! Positive and negative mutation tests for the independent native region verifier
//! (`verify::regions`).
#![allow(clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use wasmos_aarch64::decode::{decode_word, Op};
use wasmos_aarch64::encode::asm;
use wasmos_aarch64::Cpu;

use super::{verify_region, Why};
use crate::native::buffer::Blob;
use crate::native::{build_region, Host, RegionVm};
use crate::region::discover;

const HOST: Host = Host { address_bits: 38, lse: true };
const HOST_NO_LSE: Host = Host { address_bits: 38, lse: false };
const BASE: u64 = 0x100_0000;

fn vm() -> RegionVm {
    RegionVm {
        table: 0x60,
        table_base: 0,
        table_slots: 1 << 16,
        memory: 0x40,
        memory_base: 8,
        store: 0x48,
        epoch: 0x50,
        deadline: 0x10,
        stack_limit: 0x18,
        func_ref_code: 8,
        func_ref_vmctx: 24,
    }
}

fn build(words: &[u32]) -> Blob {
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let region = discover(BASE, 256, &mut |addr, buf| {
        let Some(off) = addr.checked_sub(BASE).and_then(|o| usize::try_from(o).ok()) else { return false };
        match bytes.get(off..off + buf.len()) {
            Some(src) => {
                buf.copy_from_slice(src);
                true
            }
            None => false,
        }
    })
    .unwrap_or_else(|| panic!("discover failed"));
    build_region(&region, Cpu::LAYOUT, vm(), HOST).unwrap_or_else(|e| panic!("build_region failed: {e:?}"))
}

#[test]
fn emitter_regions_across_forms_pass_verifier() {
    // 1. Simple leaf: `add x0, x0, #1; ret`
    let leaf = build(&[0x9100_0400, 0xd65f_03c0]);
    assert_eq!(verify_region(&leaf, vm(), Cpu::LAYOUT, HOST), Ok(()));

    // 2. Tight loop with flags and epoch poll: `subs x0, x0, #1; b.ne -4; ret`
    let loop_blob = build(&[0xf100_0400, 0x54ff_ffe1, 0xd65f_03c0]);
    assert_eq!(verify_region(&loop_blob, vm(), Cpu::LAYOUT, HOST), Ok(()));

    // 3. Multi-entry call + memory + whole_store (`stp x0, x1, [sp, #-16]!; bl +16; ldp x0, x1, [sp], #16; ret`)
    let call_mem = build(&[
        0xa9bf_07e0, // stp x0, x1, [sp, #-16]!
        0x9400_0004, // bl +16 (outside)
        0xa8c1_07e0, // ldp x0, x1, [sp], #16
        0xd65f_03c0, // ret
    ]);
    assert_eq!(verify_region(&call_mem, vm(), Cpu::LAYOUT, HOST), Ok(()));

    // 4. Scalar FP + callee-saved d8..d9 (`fadd d8, d0, d1; fmov d0, d8; ret`)
    let fp_blob = build(&[0x1e61_2808, 0x1e60_4100, 0xd65f_03c0]);
    assert_eq!(verify_region(&fp_blob, vm(), Cpu::LAYOUT, HOST), Ok(()));

    // 5. Uses all 28+ integer registers so callee-saved x19..x28 and Hart spill slots are exercised.
    let mut wide = Vec::new();
    for r in 0..31_u32 {
        wide.push(0x9100_0400 | (r << 5) | r); // add xr, xr, #1
    }
    wide.push(0xd65f_03c0);
    let wide_blob = build(&wide);
    assert_eq!(verify_region(&wide_blob, vm(), Cpu::LAYOUT, HOST), Ok(()));

    // 6. `dc zva` + `mrs tpidr_el0` + `msr tpidr_el0` + `dmb`/`dsb` + `ldar`/`stlr`/`ldapr`
    let sys_blob = build(&[
        0xd50b_7420, // dc zva, x0
        0xd503_3bbf, // dmb ish
        0xd503_3b9f, // dsb ish
        0xc89f_fc01, // stlr x1, [x0]
        0xc8df_fc02, // ldar x2, [x0]
        0xf8bf_c003, // ldapr x3, [x0]
        0xd53b_d041, // mrs x1, tpidr_el0
        0xd51b_d041, // msr tpidr_el0, x1
        0xd65f_03c0, // ret
    ]);
    assert_eq!(verify_region(&sys_blob, vm(), Cpu::LAYOUT, HOST), Ok(()));
    assert_eq!(verify_region(&sys_blob, vm(), Cpu::LAYOUT, HOST_NO_LSE), Ok(()));

    // Corrupting a barrier inside a region to `isb`, `sb`, or `wfi` is refused by the region verifier.
    let dmb_idx = sys_blob
        .words
        .iter()
        .position(|&w| w == 0xd503_3bbf)
        .unwrap_or_else(|| panic!("expected dmb ish in region"));
    for forbidden in [0xd503_3fdf_u32, 0xd503_30ff, 0xd503_207f, 0xd503_31ff] {
        let mut bad = sys_blob.clone();
        bad.words[dmb_idx] = forbidden;
        assert_eq!(
            verify_region(&bad, vm(), Cpu::LAYOUT, HOST).map_err(|r| r.why),
            Err(Why::Instruction),
            "{forbidden:#010x}"
        );
    }
}

#[test]
fn verifier_refuses_corrupted_region_blobs() {
    let base = build(&[
        0xa9bf_07e0, // stp x0, x1, [sp, #-16]!
        0xf940_0002, // ldr x2, [x0]
        0x1e61_2808, // fadd d8, d0, d1
        0xd65f_03c0, // ret
    ]);

    // 1. Touching platform register x18.
    let mut bad = base.clone();
    bad.words[0] = asm::mov_reg(18, 0);
    assert_eq!(verify_region(&bad, vm(), Cpu::LAYOUT, HOST).map_err(|r| r.why), Err(Why::Register));

    // 2. Missing Trap::Memory on a guest linear-memory access.
    let mut bad = base.clone();
    bad.traps.clear();
    assert_eq!(verify_region(&bad, vm(), Cpu::LAYOUT, HOST).map_err(|r| r.why), Err(Why::TrapSite));

    // 3. Removing the stack-limit check before pushing the frame.
    let mut bad = base.clone();
    let idx = bad
        .words
        .iter()
        .position(|&w| decode_word(w).op == Op::Tbnz)
        .unwrap_or_else(|| panic!("expected stack check tbnz"));
    bad.words[idx] = asm::add_imm(11, 11, 0, false);
    assert_eq!(verify_region(&bad, vm(), Cpu::LAYOUT, HOST).map_err(|r| r.why), Err(Why::Stack));

    // 4. Corrupting the `regions` table slot mask (`and x9, x9, #mask` -> wider mask).
    let mut bad = base.clone();
    let idx = bad
        .words
        .iter()
        .position(|&w| {
            let i = decode_word(w);
            i.op == Op::And && i.rd == 9 && i.imm as u64 == 0xffff
        })
        .unwrap_or_else(|| panic!("expected table slot mask"));
    bad.words[idx] = asm::and_imm(9, 9, 0x1_ffff).unwrap_or(0);
    assert_eq!(verify_region(&bad, vm(), Cpu::LAYOUT, HOST).map_err(|r| r.why), Err(Why::Access));

    // 5. Removing null-check on `VMFuncRef` before `ldr x10, [x9, #wasm_call]`.
    let mut bad = base.clone();
    let idx = bad
        .words
        .iter()
        .position(|&w| {
            let i = decode_word(w);
            i.op == Op::Cbz && i.rd == 9
        })
        .unwrap_or_else(|| panic!("expected funcref cbz"));
    bad.words[idx] = asm::add_imm(9, 9, 0, false);
    assert_eq!(verify_region(&bad, vm(), Cpu::LAYOUT, HOST).map_err(|r| r.why), Err(Why::Access));

    // 6. Dropping FPCR restore before return/tail-call.
    let mut bad = base.clone();
    let msrs: Vec<usize> = bad
        .words
        .iter()
        .enumerate()
        .filter(|(_, &w)| decode_word(w).op == Op::Msr)
        .map(|(i, _)| i)
        .collect();
    assert!(msrs.len() >= 2, "expected guest and host FPCR msr");
    let last_msr = msrs[msrs.len() - 1];
    bad.words[last_msr] = asm::mov_reg(11, 11);
    assert_eq!(verify_region(&bad, vm(), Cpu::LAYOUT, HOST).map_err(|r| r.why), Err(Why::Instruction));

    // 7. Arbitrary `br` on an unverified register.
    let mut bad = base;
    bad.words[0] = asm::br(5);
    assert_eq!(verify_region(&bad, vm(), Cpu::LAYOUT, HOST).map_err(|r| r.why), Err(Why::Indirect));
}

#[test]
fn region_without_lse_avoids_stsetb_and_refuses_lse_ops() {
    use crate::native::{RegionNotBuilt, Skip};

    // Multi-element store (`stp`) builds on both LSE and non-LSE hosts.
    let stp_words = [
        0xa9bf_07e0_u32, // stp x0, x1, [sp, #-16]!
        0xa8c1_07e0,     // ldp x0, x1, [sp], #16
        0xd65f_03c0,     // ret
    ];
    let bytes: Vec<u8> = stp_words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let region = discover(BASE, 256, &mut |addr, buf| {
        let Some(off) = addr.checked_sub(BASE).and_then(|o| usize::try_from(o).ok()) else { return false };
        match bytes.get(off..off + buf.len()) {
            Some(src) => {
                buf.copy_from_slice(src);
                true
            }
            None => false,
        }
    })
    .unwrap_or_else(|| panic!("discover failed"));

    let with_lse = build_region(&region, Cpu::LAYOUT, vm(), HOST).unwrap_or_else(|e| panic!("+lse: {e:?}"));
    let without_lse = build_region(&region, Cpu::LAYOUT, vm(), HOST_NO_LSE).unwrap_or_else(|e| panic!("-lse: {e:?}"));
    assert!(with_lse.words.iter().any(|&w| decode_word(w).op == Op::Ldset), "expected stsetb probe with LSE");
    assert!(without_lse.words.iter().all(|&w| decode_word(w).op != Op::Ldset), "unexpected stsetb probe without LSE");
    assert_eq!(verify_region(&without_lse, vm(), Cpu::LAYOUT, HOST_NO_LSE), Ok(()));
    assert_eq!(verify_region(&with_lse, vm(), Cpu::LAYOUT, HOST_NO_LSE).map_err(|r| r.why), Err(Why::Instruction));

    // A region with a guest LSE atomic (`ldadd x1, x2, [x0]`) is declined when `lse` is false.
    let lse_words = [0xf821_0002_u32, 0xd65f_03c0];
    let lse_bytes: Vec<u8> = lse_words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let lse_region = discover(BASE, 256, &mut |addr, buf| {
        let Some(off) = addr.checked_sub(BASE).and_then(|o| usize::try_from(o).ok()) else { return false };
        match lse_bytes.get(off..off + buf.len()) {
            Some(src) => {
                buf.copy_from_slice(src);
                true
            }
            None => false,
        }
    })
    .unwrap_or_else(|| panic!("discover lse failed"));
    let built_lse = build_region(&lse_region, Cpu::LAYOUT, vm(), HOST).unwrap_or_else(|e| panic!("+lse: {e:?}"));
    assert_eq!(verify_region(&built_lse, vm(), Cpu::LAYOUT, HOST), Ok(()));
    assert_eq!(verify_region(&built_lse, vm(), Cpu::LAYOUT, HOST_NO_LSE).map_err(|r| r.why), Err(Why::Instruction));
    assert_eq!(
        build_region(&lse_region, Cpu::LAYOUT, vm(), HOST_NO_LSE),
        Err(RegionNotBuilt::Skip(Skip::LseAtomics))
    );
}
