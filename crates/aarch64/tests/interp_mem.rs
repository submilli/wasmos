//! Loads and stores that a stub cannot run natively: literals, the stack pointer as a base
//! and as an operand, and accesses that fault, which must leave everything as it was.

#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{at, literal, Machine, BASE, BRK, DATA, NOP, RAM_END, SP, STACK_TOP};
use wasmos_aarch64::{Event, Fault};

const LDR_X: u32 = 0x5800_0000;
const LDR_W: u32 = 0x1800_0000;
const LDRSW: u32 = 0x9800_0000;
const LDR_S: u32 = 0x1c00_0000;
const LDR_D: u32 = 0x5c00_0000;
const LDR_Q: u32 = 0x9c00_0000;

#[test]
fn literal_loads_are_relative_to_the_instruction() {
    // ldr x0, .+16; ldr w1, .+12; ldrsw x2, .+8; brk; then the data.
    let program = [literal(LDR_X, 0, 16), literal(LDR_W, 1, 12), literal(LDRSW, 2, 8), BRK, 0x8765_4321, 0xfedc_ba98];
    assert_eq!(&program[..3], &[0x5800_0080, 0x1800_0061, 0x9800_0042]);
    let mut m = Machine::new(&program);
    m.set_x(1, u64::MAX);
    assert_eq!(m.go(), Event::Brk);
    assert_eq!(m.x(0), 0xfedc_ba98_8765_4321);
    assert_eq!(m.x(1), 0x8765_4321);
    assert_eq!(m.x(2), 0xffff_ffff_8765_4321);

    // Backwards: nop; data; ldr x3, .-4 reads the data word and the instruction itself.
    let mut m = Machine::new(&[NOP, 0x1122_3344, literal(LDR_X, 3, -4)]);
    m.cpu.set_pc(at(2));
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!(m.x(3), u64::from(literal(LDR_X, 3, -4)) << 32 | 0x1122_3344);
}

#[test]
fn literal_loads_fill_vector_registers() {
    // ldr s3, .+16; ldr d4, .+12; ldr q5, .+8; brk; sixteen bytes of data.
    let program = [literal(LDR_S, 3, 16), literal(LDR_D, 4, 12), literal(LDR_Q, 5, 8), BRK, 0x0403_0201, 0x0807_0605, 0x0c0b_0a09, 0x100f_0e0d];
    let mut m = Machine::new(&program);
    for reg in 3..6 {
        m.cpu.vregs_mut().set(reg, u128::MAX);
    }
    assert_eq!(m.go(), Event::Brk);
    // The bits above what is loaded are cleared.
    assert_eq!(m.cpu.vregs().get(3), 0x0403_0201);
    assert_eq!(m.cpu.vregs().get(4), 0x0807_0605_0403_0201);
    assert_eq!(m.cpu.vregs().get(5), 0x100f_0e0d_0c0b_0a09_0807_0605_0403_0201);
}

#[test]
fn a_literal_is_data_that_is_read_not_fetched() {
    let mut m = Machine::new(&[literal(LDR_X, 0, 0x800)]);
    m.ram.poke_u64(BASE + 0x800, 0x1234_5678_9abc_def0);
    // The literal is outside what may be executed and inside what may be read.
    m.ram.exec = BASE..BASE + 0x100;
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!(m.x(0), 0x1234_5678_9abc_def0);

    // And the other way round, it faults as a load.
    let mut m = Machine::new(&[literal(LDR_X, 0, 0x800)]);
    m.ram.read = BASE..BASE + 0x100;
    m.set_x(0, 9);
    assert_eq!(m.run(1), Event::Fault(Fault::Load { addr: BASE + 0x800 }));
    assert_eq!((m.cpu.pc(), m.x(0), m.cpu.instret()), (BASE, 9, 0));
}

#[test]
fn the_stack_pointer_is_an_operand_of_add_and_sub() {
    // sub sp, sp, #32; add sp, sp, #16; mov x29, sp
    let mut m = Machine::new(&[0xd100_83ff, 0x9100_43ff, 0x9100_03fd]);
    assert_eq!(m.run(3), Event::Budget);
    assert_eq!((m.sp(), m.x(29)), (STACK_TOP - 16, STACK_TOP - 16));

    // mov sp, x0; add sp, x1, #8
    let mut m = Machine::new(&[0x9100_001f, 0x9100_203f]);
    m.set_x(0, 0x1_0000_1000);
    m.set_x(1, 0x7000);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!(m.sp(), 0x1_0000_1000);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!(m.sp(), 0x7008);

    // add wsp, w1, #8 writes 32 bits and clears the rest.
    let mut m = Machine::new(&[0x1100_203f]);
    m.set_x(1, 0xffff_ffff_ffff_fffc);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!(m.sp(), 4);

    // add sp, sp, x1, lsl #3; add x2, sp, w1, sxtw; sub sp, sp, x1
    let mut m = Machine::new(&[0x8b21_6fff, 0x8b21_c3e2, 0xcb21_63ff]);
    m.set_x(1, 0x1_ffff_fffe);
    assert_eq!(m.run(3), Event::Budget);
    let moved = STACK_TOP.wrapping_add(0x1_ffff_fffe << 3);
    assert_eq!(m.x(2), moved.wrapping_sub(2));
    assert_eq!(m.sp(), moved.wrapping_sub(0x1_ffff_fffe));

    // and sp, x0, #0xfffffffffffffff0; orr wsp, w0, #1
    let mut m = Machine::new(&[0x927c_ec1f, 0x3200_001f]);
    m.set_x(0, 0xabcd_0000_1234_567f);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!(m.sp(), 0xabcd_0000_1234_5670);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!(m.sp(), 0x1234_567f);
}

#[test]
fn comparisons_read_the_stack_pointer_and_write_the_zero_register() {
    // cmp sp, #16; adds x0, sp, #1
    let mut m = Machine::new(&[0xf100_43ff, 0xb100_07e0]);
    m.set_x(SP, 16);
    assert_eq!(m.run(1), Event::Budget);
    // Equal: Z and C.
    assert_eq!((m.cpu.flags(), m.sp()), (0b0110, 16));
    m.set_x(SP, u64::MAX);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!((m.x(0), m.cpu.flags(), m.sp()), (0, 0b0110, u64::MAX));
}

#[test]
fn the_stack_is_pushed_and_popped() {
    // str x0, [sp, #-16]!; stp x29, x30, [sp, #-32]!; str x2, [sp, #8];
    let push = [0xf81f_0fe0, 0xa9be_7bfd, 0xf900_07e2];
    // ldr x3, [sp, #8]; ldr w4, [sp, x5, lsl #2]; ldp x29, x30, [sp], #32; ldr x1, [sp], #16
    let pop = [0xf940_07e3, 0xb865_7be4, 0xa8c2_7bfd, 0xf841_07e1];
    let mut m = Machine::new(&[push.as_slice(), pop.as_slice()].concat());
    m.set_x(0, 0xa0a0);
    m.set_x(2, 0xc2c2_c2c2_d3d3_d3d3);
    m.set_x(29, 0xf9f9);
    m.set_x(30, 0xfefe);
    assert_eq!(m.run(3), Event::Budget);
    assert_eq!(m.sp(), STACK_TOP - 48);
    assert_eq!(m.ram.peek_u64(STACK_TOP - 16), 0xa0a0);
    assert_eq!(m.ram.peek_u64(STACK_TOP - 48), 0xf9f9);
    // Storing x2 at +8 replaced the saved x30.
    assert_eq!(m.ram.peek_u64(STACK_TOP - 40), 0xc2c2_c2c2_d3d3_d3d3);

    m.set_x(29, 0);
    m.set_x(30, 0);
    m.set_x(5, 3);
    assert_eq!(m.run(4), Event::Budget);
    assert_eq!(m.x(3), 0xc2c2_c2c2_d3d3_d3d3);
    assert_eq!(m.x(4), 0xc2c2_c2c2);
    assert_eq!((m.x(29), m.x(30), m.x(1)), (0xf9f9, 0xc2c2_c2c2_d3d3_d3d3, 0xa0a0));
    assert_eq!(m.sp(), STACK_TOP);

    // str xzr, [sp, #8] stores zero: register 31 is the zero register as data.
    let mut m = Machine::new(&[0xf900_07ff]);
    m.ram.poke_u64(STACK_TOP + 8, u64::MAX);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!((m.ram.peek_u64(STACK_TOP + 8), m.sp()), (0, STACK_TOP));
}

#[test]
fn writeback_happens_after_the_access_and_before_the_register_is_loaded() {
    // ldr x0, [x1, #8]!
    let mut m = Machine::new(&[0xf840_8c20]);
    m.ram.poke_u64(DATA + 8, 0x1111);
    m.set_x(1, DATA);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!((m.x(0), m.x(1)), (0x1111, DATA + 8));

    // ldr q0, [x1], #16 reads at the base and then moves it.
    let mut m = Machine::new(&[0x3cc1_0420]);
    m.ram.poke(DATA, &[0xab; 16]);
    m.set_x(1, DATA);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!((m.cpu.vregs().get(0), m.x(1)), (u128::from_le_bytes([0xab; 16]), DATA + 16));

    // The architecture leaves a load into its own base register to the implementation.
    // Here the loaded value is what the register ends with: ldr x1, [x1, #8]!
    let mut m = Machine::new(&[0xf840_8c21]);
    m.ram.poke_u64(DATA + 8, 0x2222);
    m.set_x(1, DATA);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!(m.x(1), 0x2222);
    // ldr x1, [x1], #8
    let mut m = Machine::new(&[0xf840_8421]);
    m.ram.poke_u64(DATA, 0x3333);
    m.set_x(1, DATA);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!(m.x(1), 0x3333);
    // And a store of its own base stores the value from before: str x1, [x1, #-8]!
    let mut m = Machine::new(&[0xf81f_8c21]);
    m.set_x(1, DATA + 8);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!((m.ram.peek_u64(DATA), m.x(1)), (DATA + 8, DATA));
}

#[test]
fn a_load_or_store_may_be_at_any_alignment() {
    // ldr x0, [x1]; str x0, [x1]
    let mut m = Machine::new(&[0xf940_0020, 0xf900_0020]);
    m.ram.poke_u64(DATA + 3, 0x0102_0304_0506_0708);
    m.set_x(1, DATA + 3);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!(m.x(0), 0x0102_0304_0506_0708);
    m.set_x(1, DATA + 0x21);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!(m.ram.peek_u64(DATA + 0x21), 0x0102_0304_0506_0708);

    // The ordered forms must be aligned to their access size: ldar x0, [x1]; stlr x0, [x1]
    let mut m = Machine::new(&[0xc8df_fc20, 0xc89f_fc20]);
    m.ram.poke_u64(DATA + 8, 0x1122_3344_5566_7788);
    m.set_x(1, DATA + 5);
    assert_eq!(m.run(1), Event::Fault(Fault::Misaligned { addr: DATA + 5 }));
    m.set_x(1, DATA + 8);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!(m.x(0), 0x1122_3344_5566_7788);
    m.set_x(1, DATA + 0x31);
    assert_eq!(m.run(1), Event::Fault(Fault::Misaligned { addr: DATA + 0x31 }));
    m.set_x(1, DATA + 0x30);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!(m.ram.peek_u64(DATA + 0x30), 0x1122_3344_5566_7788);
}

#[test]
fn an_instruction_that_cannot_be_fetched_is_a_fault() {
    let mut m = Machine::new(&[NOP, NOP]);
    m.ram.exec = BASE..BASE + 4;
    assert_eq!(m.go(), Event::Fault(Fault::Fetch { addr: at(1) }));
    assert_eq!((m.cpu.pc(), m.cpu.instret()), (at(1), 1));

    // An address that is not a multiple of four is refused before it is fetched.
    let mut m = Machine::new(&[NOP]);
    m.cpu.set_pc(BASE + 2);
    assert_eq!(m.go(), Event::Fault(Fault::Misaligned { addr: BASE + 2 }));
    assert_eq!((m.cpu.pc(), m.cpu.instret()), (BASE + 2, 0));

    // The last instruction of memory runs; the one after it is not there.
    let mut m = Machine::new(&[]);
    m.ram.poke(RAM_END - 4, &NOP.to_le_bytes());
    m.cpu.set_pc(RAM_END - 4);
    assert_eq!(m.go(), Event::Fault(Fault::Fetch { addr: RAM_END }));
    assert_eq!(m.cpu.instret(), 1);
}

#[test]
fn a_load_that_faults_changes_no_register() {
    // ldr x0, [x1, #8]!
    let mut m = Machine::new(&[0xf840_8c20]);
    m.ram.read = BASE..DATA;
    m.set_x(0, 5);
    m.set_x(1, DATA);
    assert_eq!(m.run(1), Event::Fault(Fault::Load { addr: DATA + 8 }));
    assert_eq!((m.x(0), m.x(1), m.cpu.pc(), m.cpu.instret()), (5, DATA, BASE, 0));
    assert_eq!(m.run(1), Event::Fault(Fault::Load { addr: DATA + 8 }));

    // A pair whose second register is past what may be read: ldp x2, x3, [x1], #16
    let mut m = Machine::new(&[0xa8c1_0c22]);
    m.ram.read = BASE..DATA + 8;
    m.ram.poke_u64(DATA, 0x7777);
    m.set_x(1, DATA);
    m.set_x(2, 2);
    m.set_x(3, 3);
    assert_eq!(m.run(1), Event::Fault(Fault::Load { addr: DATA + 8 }));
    assert_eq!((m.x(1), m.x(2), m.x(3)), (DATA, 2, 3));

    // ldp q0, q1, [x1] with only the first register readable.
    let mut m = Machine::new(&[0xad40_0420]);
    m.ram.read = BASE..DATA + 16;
    m.ram.poke(DATA, &[0xee; 16]);
    m.set_x(1, DATA);
    m.cpu.vregs_mut().set(0, 1);
    m.cpu.vregs_mut().set(1, 2);
    assert_eq!(m.run(1), Event::Fault(Fault::Load { addr: DATA + 16 }));
    assert_eq!((m.cpu.vregs().get(0), m.cpu.vregs().get(1)), (1, 2));
}

#[test]
fn a_store_that_faults_changes_no_memory_and_no_register() {
    // str x0, [x1]
    let mut m = Machine::new(&[0xf900_0020]);
    m.ram.write = BASE..DATA;
    m.set_x(0, 0x5555);
    m.set_x(1, DATA - 4);
    assert_eq!(m.run(1), Event::Fault(Fault::Store { addr: DATA }));
    assert_eq!((m.ram.peek_u64(DATA - 4), m.cpu.pc()), (0, BASE));

    // stp x2, x3, [x1, #-16]! with only the first register writable.
    let mut m = Machine::new(&[0xa9bf_0c22]);
    m.ram.write = BASE..DATA + 8;
    m.set_x(1, DATA + 16);
    m.set_x(2, 0x2222);
    m.set_x(3, 0x3333);
    assert_eq!(m.run(1), Event::Fault(Fault::Store { addr: DATA + 8 }));
    assert_eq!((m.ram.peek_u64(DATA), m.ram.peek_u64(DATA + 8), m.x(1)), (0, 0, DATA + 16));

    // An address outside memory altogether, for a store and for a load.
    let mut m = Machine::new(&[0xf900_0020, 0xf940_0020]);
    m.set_x(1, 0xffff_ffff_ffff_fff8);
    assert_eq!(m.run(1), Event::Fault(Fault::Store { addr: 0xffff_ffff_ffff_fff8 }));
    m.cpu.set_pc(at(1));
    assert_eq!(m.run(1), Event::Fault(Fault::Load { addr: 0xffff_ffff_ffff_fff8 }));
}

#[test]
fn a_pair_of_vector_registers_is_stored_in_one_access() {
    // stp q0, q1, [x1] with only the first register writable: nothing is stored, as in
    // translated code, and the instruction faults at the second.
    let mut m = Machine::new(&[0xad00_0420]);
    m.ram.write = BASE..DATA + 16;
    m.set_x(1, DATA);
    m.cpu.vregs_mut().set(0, u128::from_le_bytes([0x11; 16]));
    m.cpu.vregs_mut().set(1, u128::from_le_bytes([0x22; 16]));
    assert_eq!(m.run(1), Event::Fault(Fault::Store { addr: DATA + 16 }));
    assert_eq!(m.ram.peek(DATA, 32), [0_u8; 32]);
    assert_eq!(m.cpu.pc(), BASE);

    // With both writable it stores both.
    m.ram.write = BASE..RAM_END;
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!(m.ram.peek(DATA, 32), [[0x11_u8; 16], [0x22; 16]].concat());
}

#[test]
fn dc_zva_zeroes_the_block_around_its_address() {
    // dc zva, x1
    let mut m = Machine::new(&[0xd50b_7421]);
    m.ram.poke(DATA, &[0xff; 192]);
    m.set_x(1, DATA + 64 + 37);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!(m.ram.peek(DATA, 192), [[0xff_u8; 64], [0; 64], [0xff; 64]].concat());
    assert_eq!(m.x(1), DATA + 64 + 37);

    // A block that is not all writable is not zeroed at all.
    let mut m = Machine::new(&[0xd50b_7421]);
    m.ram.poke(DATA, &[0xff; 64]);
    m.ram.write = BASE..DATA + 32;
    m.set_x(1, DATA + 8);
    assert_eq!(m.run(1), Event::Fault(Fault::Store { addr: DATA + 32 }));
    assert_eq!(m.ram.peek(DATA, 64), [0xff_u8; 64]);
}
