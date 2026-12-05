//! The V extension in the interpreter: `vset*`, loads and stores of each kind, integer,
//! fixed-point and floating-point arithmetic, masks, reductions and permutations. The
//! expected values are worked out from the V specification, version 1.0, for VLEN = 128.

// A failed step in a test should stop it with a message; addresses are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing, clippy::unwrap_used)]

mod common;

use common::*;
use wasmos_rv64::vector::VILL;
use wasmos_rv64::{run, Cpu, Event, Fault};

const DATA: u64 = BASE + 0x1000;
const OUT: u64 = BASE + 0x1800;

// `vtype` values: element width and LMUL.
const E8: u32 = 0 << 3;
const E16: u32 = 1 << 3;
const E32: u32 = 2 << 3;
const E64: u32 = 3 << 3;
const M1: u32 = 0;
const M2: u32 = 1;
const M8: u32 = 3;
const MF2: u32 = 7;
const MF8: u32 = 5;

// `funct3` of OP-V.
const IVV: u32 = 0;
const FVV: u32 = 1;
const MVV: u32 = 2;
const IVI: u32 = 3;
const IVX: u32 = 4;
const FVF: u32 = 5;
const MVX: u32 = 6;

fn vsetvli(rd: u8, rs1: u8, vtype: u32) -> u32 {
    (vtype << 20) | (u32::from(rs1) << 15) | (7 << 12) | (u32::from(rd) << 7) | 0x57
}

fn vsetivli(rd: u8, avl: u32, vtype: u32) -> u32 {
    (3 << 30) | (vtype << 20) | (avl << 15) | (7 << 12) | (u32::from(rd) << 7) | 0x57
}

/// An OP-V instruction; `vm` is 1 for unmasked.
fn op(funct6: u32, vm: u32, vs2: u32, rs1: u32, funct3: u32, vd: u32) -> u32 {
    (funct6 << 26) | (vm << 25) | (vs2 << 20) | (rs1 << 15) | (funct3 << 12) | (vd << 7) | 0x57
}

/// An unmasked vector load (`store` false) or store; `width` is the `funct3` width code.
fn mem(store: bool, nf: u32, mop: u32, rs2: u32, rs1: u8, width: u32, vd: u32) -> u32 {
    let opcode = if store { 0x27 } else { 0x07 };
    ((nf - 1) << 29) | (mop << 26) | (1 << 25) | (rs2 << 20) | (u32::from(rs1) << 15) | (width << 12) | (vd << 7) | opcode
}

const W8: u32 = 0;
const W32: u32 = 6;
const W64: u32 = 7;

fn vle(width: u32, vd: u32, rs1: u8) -> u32 {
    mem(false, 1, 0, 0, rs1, width, vd)
}

fn vse(width: u32, vs3: u32, rs1: u8) -> u32 {
    mem(true, 1, 0, 0, rs1, width, vs3)
}

fn csrr(rd: u8, csr: u32) -> u32 {
    (csr << 20) | (2 << 12) | (u32::from(rd) << 7) | 0x73
}

/// Runs `program` with `a1 = DATA`, `a2 = OUT` and memory at `DATA` holding `data`.
fn exec(program: &[u32], data: &[u8], setup: impl FnOnce(&mut Cpu)) -> (Cpu, Ram) {
    let bytes: Vec<u8> = program.iter().flat_map(|w| w.to_le_bytes()).collect();
    let (mut cpu, mut ram) = machine(&bytes);
    ram.poke(DATA, data);
    cpu.set_x(A1, DATA);
    cpu.set_x(A2, OUT);
    setup(&mut cpu);
    let event = run(&mut cpu, &mut ram, program.len() as u64);
    assert_eq!(event, Event::Budget, "program stopped early at {:#x}", cpu.pc());
    (cpu, ram)
}

fn reg(cpu: &Cpu, n: u8) -> Vec<u8> {
    cpu.vregs().reg(n).to_vec()
}

fn words32(bytes: &[u8]) -> Vec<u32> {
    bytes.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect()
}

fn bytes32(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn bytes_f32(values: &[f32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_bits().to_le_bytes()).collect()
}

#[test]
fn vsetvli_sets_vl_to_avl_up_to_vlmax() {
    let program = [vsetvli(A0, A1, E8 | M1), vsetvli(T0, A2, E32 | M2), vsetvli(T1, 0, E16 | M8)];
    let (cpu, _) = exec(&program, &[], |cpu| {
        cpu.set_x(A1, 100);
        cpu.set_x(A2, 5);
    });
    assert_eq!(cpu.x(A0), 16);
    assert_eq!(cpu.x(T0), 5);
    // `rs1 = x0` and `rd != x0`: VLMAX.
    assert_eq!(cpu.x(T1), 64);
    assert_eq!(cpu.vregs().vtype(), u64::from(E16 | M8));
}

#[test]
fn an_unsupported_vtype_sets_vill_and_then_arithmetic_is_illegal() {
    // SEW = 64 with LMUL = 1/8 is more than LMUL * ELEN.
    let (cpu, _) = exec(&[vsetivli(A0, 4, E64 | MF8)], &[], |_| {});
    assert_eq!((cpu.x(A0), cpu.vregs().vtype(), cpu.vregs().vl()), (0, VILL, 0));
    let (mut cpu, mut ram) = machine(&[vsetivli(0, 4, E64 | MF8), op(0, 1, 1, 2, IVV, 3)].iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<_>>());
    assert_eq!(run(&mut cpu, &mut ram, 2), Event::Fault(Fault::Illegal));
    assert_eq!(cpu.pc(), BASE + 4);
}

#[test]
fn unit_stride_load_add_store() {
    let data: Vec<u8> = (1..=16).collect();
    let program = [vsetivli(0, 16, E8 | M1), vle(W8, 1, A1), op(0x00, 1, 1, 1, IVV, 2), vse(W8, 2, A2)];
    let (_, ram) = exec(&program, &data, |_| {});
    let expected: Vec<u8> = (1..=16).map(|x: u8| x * 2).collect();
    assert_eq!(ram.peek(OUT, 16), expected);
}

#[test]
fn masked_add_leaves_inactive_and_tail_elements_alone() {
    // v0 = mask of elements equal to 3 or more (vmsleu.vi v0, v1, 2 gives the others).
    let data = bytes32(&[1, 2, 3, 4]);
    let program = [
        vsetivli(0, 3, E32 | M1),
        vle(W32, 1, A1),
        op(0x1c, 1, 1, 2, IVI, 0), // vmsleu.vi v0, v1, 2: elements <= 2
        op(0x00, 0, 1, 5, IVI, 3), // vadd.vi v3, v1, 5, v0.t
    ];
    let (cpu, _) = exec(&program, &data, |_| {});
    // Element 2 (3 > 2) is inactive, element 3 is past vl: both keep 0.
    assert_eq!(words32(&reg(&cpu, 3)), vec![6, 7, 0, 0]);
    assert_eq!(reg(&cpu, 0)[0] & 0b111, 0b011);
}

#[test]
fn widening_multiply_and_narrowing_clip_with_saturation() {
    let data: Vec<u8> = vec![200, 3, 255, 16];
    let program = [
        vsetivli(0, 4, E8 | MF2),
        vle(W8, 1, A1),
        op(0x38, 1, 1, 1, MVV, 2), // vwmulu.vv v2, v1, v1: e16
        op(0x2e, 1, 2, 1, IVI, 4), // vnclipu.wi v4, v2, 1
        csrr(A0, 0x009),           // vxsat
    ];
    let (cpu, _) = exec(&program, &data, |_| {});
    let wide: Vec<u16> = reg(&cpu, 2).chunks(2).take(4).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    assert_eq!(wide, vec![40000, 9, 65025, 256]);
    // 40000 >> 1 = 20000 and 65025 >> 1 (rounded up) = 32513 saturate to 255; 9 >> 1 rounds
    // to nearest-up (vxrm 0): 5; 256 >> 1 = 128.
    assert_eq!(&reg(&cpu, 4)[..4], &[255, 5, 255, 128]);
    assert_eq!(cpu.x(A0), 1);
}

#[test]
fn reductions_sum_and_maximum() {
    let data = bytes32(&[5, 9, 2, 7]);
    let program = [
        vsetivli(0, 4, E32 | M1),
        vle(W32, 1, A1),
        op(0x17, 1, 0, 10, IVI, 2),  // vmv.v.i v2, 10
        op(0x00, 1, 1, 2, MVV, 3),   // vredsum.vs v3, v1, v2
        op(0x06, 1, 1, 2, MVV, 4),   // vredmaxu.vs v4, v1, v2
    ];
    let (cpu, _) = exec(&program, &data, |_| {});
    assert_eq!(words32(&reg(&cpu, 3))[0], 33);
    assert_eq!(words32(&reg(&cpu, 4))[0], 10);
}

#[test]
fn floating_point_add_fma_and_canonical_nan() {
    let data = bytes_f32(&[1.5, -2.0, f32::INFINITY, 0.25]);
    let program = [
        vsetivli(0, 4, E32 | M1),
        vle(W32, 1, A1),
        op(0x00, 1, 1, 1, FVV, 2),  // vfadd.vv v2, v1, v1
        op(0x02, 1, 2, 2, FVV, 3),  // vfsub.vv v3, v2, v2: inf - inf is NaN
        op(0x2c, 1, 1, 11, FVF, 2), // vfmacc.vf v2, fa1, v1: v2 += fa1 * v1
        op(0x10, 1, 2, 0, FVV, 10), // vfmv.f.s fa0, v2
    ];
    let (cpu, _) = exec(&program, &data, |cpu| cpu.set_f(11, 0xffff_ffff_0000_0000 | u64::from(2.0_f32.to_bits())));
    let sums: Vec<f32> = words32(&reg(&cpu, 2)).into_iter().map(f32::from_bits).collect();
    assert_eq!(sums, vec![6.0, -8.0, f32::INFINITY, 1.0]);
    assert_eq!(words32(&reg(&cpu, 3))[2], 0x7fc0_0000);
    assert_eq!(cpu.f(10), 0xffff_ffff_0000_0000 | u64::from(6.0_f32.to_bits()));
}

#[test]
fn conversions_round_to_even_or_toward_zero_and_saturate() {
    let data = bytes_f32(&[2.5, -2.7, 3.0e9, f32::NAN]);
    let program = [
        vsetivli(0, 4, E32 | M1),
        vle(W32, 1, A1),
        op(0x12, 1, 1, 0x01, FVV, 2), // vfcvt.x.f.v
        op(0x12, 1, 1, 0x07, FVV, 3), // vfcvt.rtz.x.f.v
        op(0x12, 1, 1, 0x00, FVV, 4), // vfcvt.xu.f.v
    ];
    let (cpu, _) = exec(&program, &data, |_| {});
    let max = i32::MAX as u32;
    assert_eq!(words32(&reg(&cpu, 2)), vec![2, (-3_i32) as u32, max, max]);
    assert_eq!(words32(&reg(&cpu, 3)), vec![2, (-2_i32) as u32, max, max]);
    assert_eq!(words32(&reg(&cpu, 4)), vec![2, 0, 3_000_000_000, u32::MAX]);
}

#[test]
fn narrowing_round_to_odd_and_estimates() {
    let data: Vec<u8> = [1.0_f64 + f64::EPSILON, 1.0].iter().flat_map(|v| v.to_bits().to_le_bytes()).collect();
    let estimates = bytes_f32(&[1.0, 4.0]);
    let program = [
        vsetivli(0, 2, E32 | MF2),
        vle(W64, 2, A1),
        op(0x12, 1, 2, 0x15, FVV, 4), // vfncvt.rod.f.f.w v4, v2
        vsetivli(0, 2, E32 | M1),
        vle(W32, 5, A2),
        op(0x13, 1, 5, 0x05, FVV, 6), // vfrec7.v
        op(0x13, 1, 5, 0x04, FVV, 7), // vfrsqrt7.v
    ];
    let (cpu, _) = {
        let bytes: Vec<u8> = program.iter().flat_map(|w| w.to_le_bytes()).collect();
        let (mut cpu, mut ram) = machine(&bytes);
        ram.poke(DATA, &data);
        ram.poke(OUT, &estimates);
        cpu.set_x(A1, DATA);
        cpu.set_x(A2, OUT);
        assert_eq!(run(&mut cpu, &mut ram, program.len() as u64), Event::Budget);
        (cpu, ram)
    };
    let narrowed = words32(&reg(&cpu, 4));
    // Inexact: toward zero gives 1.0, then the lowest bit is set.
    assert_eq!(narrowed[0], 1.0_f32.to_bits() | 1);
    assert_eq!(narrowed[1], 1.0_f32.to_bits());
    assert_eq!(f32::from_bits(words32(&reg(&cpu, 6))[0]), 0.996_093_75);
    assert_eq!(f32::from_bits(words32(&reg(&cpu, 7))[1]), 255.0 / 512.0);
}

#[test]
fn masks_count_find_and_index() {
    let data = vec![0b1010_0100_u8, 0, 0, 0];
    let program = [
        vsetivli(0, 8, E8 | M1),
        vle(W8, 1, A1),
        op(0x10, 1, 1, 0x10, MVV, A0 as u32), // vcpop.m a0, v1
        op(0x10, 1, 1, 0x11, MVV, T0 as u32), // vfirst.m t0, v1
        op(0x14, 1, 1, 0x10, MVV, 2),         // viota.m v2, v1
        op(0x14, 1, 0, 0x11, MVV, 3),         // vid.v v3
        op(0x14, 1, 1, 0x01, MVV, 4),         // vmsbf.m v4, v1
    ];
    let (cpu, _) = exec(&program, &data, |_| {});
    assert_eq!(cpu.x(A0), 3);
    assert_eq!(cpu.x(T0), 2);
    assert_eq!(&reg(&cpu, 2)[..8], &[0, 0, 0, 1, 1, 1, 2, 2]);
    assert_eq!(&reg(&cpu, 3)[..8], &[0, 1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(reg(&cpu, 4)[0], 0b0000_0011);
}

#[test]
fn slides_gather_and_compress() {
    let data: Vec<u8> = (10..26).collect();
    let indices: Vec<u8> = vec![3, 0, 15, 200, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0];
    let program = [
        vsetivli(0, 16, E8 | M1),
        vle(W8, 1, A1),
        vle(W8, 2, A2),
        op(0x0e, 1, 1, 2, IVI, 3),           // vslideup.vi v3, v1, 2
        op(0x0f, 1, 1, 14, IVI, 4),          // vslidedown.vi v4, v1, 14
        op(0x0c, 1, 1, 2, IVV, 5),           // vrgather.vv v5, v1, v2
        op(0x0e, 1, 1, A0 as u32, MVX, 6),   // vslide1up.vx v6, v1, a0
        op(0x17, 1, 1, 2, MVV, 7),           // vcompress.vm v7, v1, v2
    ];
    let (cpu, _) = {
        let bytes: Vec<u8> = program.iter().flat_map(|w| w.to_le_bytes()).collect();
        let (mut cpu, mut ram) = machine(&bytes);
        ram.poke(DATA, &data);
        ram.poke(OUT, &indices);
        cpu.set_x(A1, DATA);
        cpu.set_x(A2, OUT);
        cpu.set_x(A0, 99);
        assert_eq!(run(&mut cpu, &mut ram, program.len() as u64), Event::Budget);
        (cpu, ram)
    };
    assert_eq!(&reg(&cpu, 3)[..4], &[0, 0, 10, 11]);
    assert_eq!(&reg(&cpu, 4)[..3], &[24, 25, 0]);
    assert_eq!(&reg(&cpu, 5)[..5], &[13, 10, 25, 0, 11]);
    assert_eq!(&reg(&cpu, 6)[..3], &[99, 10, 11]);
    // The mask in v2 is 0b0000_0011, 0b0000_0000, ...: bits 0, 1 (from byte 0 = 3).
    assert_eq!(&reg(&cpu, 7)[..2], &[10, 11]);
}

#[test]
fn strided_indexed_and_segment_accesses() {
    let data: Vec<u8> = (0..64).collect();
    let program = [
        vsetivli(0, 4, E8 | M1),
        mem(false, 1, 2, T0 as u32, A1, W8, 1), // vlse8.v v1, (a1), t0 = 3
        vle(W8, 2, A1),                            // indices 0, 1, 2, 3
        op(0x25, 1, 2, 2, IVI, 2),                 // vsll.vi v2, v2, 2: 0, 4, 8, 12
        mem(false, 1, 1, 2, A1, W8, 3),         // vluxei8.v v3, (a1), v2
        mem(false, 2, 0, 0, A1, W8, 4),         // vlseg2e8.v v4, (a1): v4 even, v5 odd
        mem(true, 1, 2, T0 as u32, A2, W8, 1),  // vsse8.v v1, (a2), t0
    ];
    let (cpu, ram) = exec(&program, &data, |cpu| cpu.set_x(T0, 3));
    assert_eq!(&reg(&cpu, 1)[..4], &[0, 3, 6, 9]);
    assert_eq!(&reg(&cpu, 3)[..4], &[0, 4, 8, 12]);
    assert_eq!(&reg(&cpu, 4)[..4], &[0, 2, 4, 6]);
    assert_eq!(&reg(&cpu, 5)[..4], &[1, 3, 5, 7]);
    assert_eq!(ram.peek(OUT, 10), vec![0, 0, 0, 3, 0, 0, 6, 0, 0, 9]);
}

#[test]
fn a_faulting_load_changes_nothing_and_fault_only_first_shortens_vl() {
    // Readable memory ends 4 bytes into the vector.
    let bytes: Vec<u8> = [vsetivli(0, 16, E8 | M1), vle(W8, 1, A1)].iter().flat_map(|w| w.to_le_bytes()).collect();
    let (mut cpu, mut ram) = machine(&bytes);
    ram.read = BASE..RAM_END - 4;
    cpu.set_x(A1, RAM_END - 8);
    assert_eq!(run(&mut cpu, &mut ram, 2), Event::Fault(Fault::Load { addr: RAM_END - 4 }));
    assert_eq!(reg(&cpu, 1), vec![0; 16]);

    let ff = mem(false, 1, 0, 0x10, A1, W8, 1); // vle8ff.v
    let bytes: Vec<u8> = [vsetivli(0, 16, E8 | M1), ff, csrr(A0, 0xc20)].iter().flat_map(|w| w.to_le_bytes()).collect();
    let (mut cpu, mut ram) = machine(&bytes);
    ram.read = BASE..RAM_END - 4;
    cpu.set_x(A1, RAM_END - 8);
    assert_eq!(run(&mut cpu, &mut ram, 3), Event::Budget);
    assert_eq!(cpu.x(A0), 4);
}

#[test]
fn whole_register_moves_loads_and_vlenb() {
    let data: Vec<u8> = (0..32).collect();
    let program = [
        mem(false, 2, 0, 8, A1, W8, 2), // vl2re8.v v2, (a1): no vtype needed
        op(0x27, 1, 2, 1, IVI, 4),         // vmv2r.v v4, v2
        csrr(A0, 0xc22),                   // vlenb
        vsetvli(0, 0, E64 | M1),
        op(0x10, 1, 5, 0, MVV, T0 as u32), // vmv.x.s t0, v5
    ];
    let (cpu, _) = exec(&program, &data, |_| {});
    assert_eq!(reg(&cpu, 5), (16..32).collect::<Vec<u8>>());
    assert_eq!(cpu.x(A0), 16);
    assert_eq!(cpu.x(T0), u64::from_le_bytes([16, 17, 18, 19, 20, 21, 22, 23]));
}

#[test]
fn integer_scalar_forms_and_division_by_zero() {
    let data = bytes32(&[7, 0x8000_0000, 9, 4]);
    let program = [
        vsetivli(0, 4, E32 | M1),
        vle(W32, 1, A1),
        op(0x21, 1, 1, A0 as u32, MVX, 2), // vdiv.vx v2, v1, a0 = 0
        op(0x21, 1, 1, T0 as u32, MVX, 3), // vdiv.vx v3, v1, t0 = -1
        op(0x03, 1, 1, A0 as u32, IVX, 4), // vrsub.vx v4, v1, a0: 0 - v1
        op(0x21, 1, 1, 31, IVI, 5),        // vsadd.vi v5, v1, -1
    ];
    let (cpu, _) = exec(&program, &data, |cpu| {
        cpu.set_x(A0, 0);
        cpu.set_x(T0, u64::MAX);
    });
    assert_eq!(words32(&reg(&cpu, 2)), vec![u32::MAX; 4]);
    assert_eq!(words32(&reg(&cpu, 3)), vec![(-7_i32) as u32, 0x8000_0000, (-9_i32) as u32, (-4_i32) as u32]);
    assert_eq!(words32(&reg(&cpu, 4)), vec![(-7_i32) as u32, 0x8000_0000, (-9_i32) as u32, (-4_i32) as u32]);
    // The most negative value minus 1 saturates.
    assert_eq!(words32(&reg(&cpu, 5)), vec![6, 0x8000_0000, 8, 3]);
}

#[test]
fn vector_csrs_read_and_write() {
    let program = [
        vsetivli(0, 3, E16 | M2),
        csrr(A0, 0xc20),
        csrr(T0, 0xc21),
        (0x00a << 20) | (2 << 15) | (5 << 12) | 0x73, // csrrwi x0, vxrm, 2
        csrr(T1, 0x00f),                              // vcsr
    ];
    let (cpu, _) = exec(&program, &[], |_| {});
    assert_eq!(cpu.x(A0), 3);
    assert_eq!(cpu.x(T0), u64::from(E16 | M2));
    assert_eq!(cpu.x(T1), 2 << 1);
}

#[test]
fn unary_float_estimates_work_above_lmul_one() {
    // `vfrec7.v` (`vs1` field = 5) at LMUL = 2 and `vfrsqrt7.v` (`vs1` field = 4) at LMUL = 8:
    // the `vs1` field is a unary sub-opcode, not a source register group.
    let f64_inputs: Vec<u8> = [1.0_f64, 2.0, 4.0, 8.0]
        .iter()
        .flat_map(|v| v.to_bits().to_le_bytes())
        .collect();
    let program_m2 = [
        vsetivli(0, 4, E64 | M2),
        vle(W64, 2, A1),
        op(0x13, 1, 2, 0x05, FVV, 8), // vfrec7.v v8, v2 (m2)
    ];
    let (cpu, _) = exec(&program_m2, &f64_inputs, |_| {});
    assert_eq!(u64::from_le_bytes(reg(&cpu, 8)[..8].try_into().unwrap()), 0.996_093_75_f64.to_bits());

    let f32_inputs = bytes_f32(&[4.0; 32]);
    let program_m8 = [
        vsetvli(T0, 0, E32 | M8),
        vle(W32, 0, A1),
        op(0x13, 1, 0, 0x04, FVV, 8), // vfrsqrt7.v v8, v0 (m8, 32 elements)
    ];
    let (cpu, _) = exec(&program_m8, &f32_inputs, |_| {});
    assert_eq!(f32::from_bits(words32(&reg(&cpu, 8))[0]), 255.0 / 512.0);
    assert_eq!(f32::from_bits(words32(&reg(&cpu, 15))[3]), 255.0 / 512.0);
}
