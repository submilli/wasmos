//! Control flow: branches, calls and returns, the addresses `adr` and `adrp` form, the
//! budget, and leaving the code. None of it can be compared with hardware from a stub
//! (`tests/native/README.md`), so it is checked here against the architecture's definition.

#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{adr, adrp, at, b, b_cond, bl, cbz, movz, tbz, Machine, BASE, BRK, NOP};
use wasmos_aarch64::{Event, Fault};

const LR: u8 = 30;

#[test]
fn b_and_bl_are_relative_to_themselves() {
    let mut m = Machine::new(&[b(8), BRK, movz(0, 1), bl(8), BRK, movz(1, 2), BRK]);
    assert_eq!(m.go(), Event::Brk);
    assert_eq!(m.cpu.pc(), at(6));
    assert_eq!((m.x(0), m.x(1)), (1, 2));
    // The link register is the instruction after the call.
    assert_eq!(m.x(LR), at(4));
    assert_eq!(m.cpu.instret(), 4);
}

#[test]
fn a_branch_goes_backwards() {
    let mut m = Machine::new(&[b(12), movz(0, 7), BRK, b(-8)]);
    assert_eq!(m.go(), Event::Brk);
    assert_eq!((m.cpu.pc(), m.x(0)), (at(2), 7));

    let mut m = Machine::new(&[b(8), BRK, bl(-4)]);
    assert_eq!(m.go(), Event::Brk);
    assert_eq!((m.cpu.pc(), m.x(LR)), (at(1), at(3)));
}

/// Whether condition `cond` holds, as the architecture defines the sixteen.
fn holds(cond: u32, n: bool, z: bool, c: bool, v: bool) -> bool {
    match cond {
        0 => z,
        1 => !z,
        2 => c,
        3 => !c,
        4 => n,
        5 => !n,
        6 => v,
        7 => !v,
        8 => c && !z,
        9 => !c || z,
        10 => n == v,
        11 => n != v,
        12 => !z && n == v,
        13 => z || n != v,
        _ => true,
    }
}

#[test]
fn every_condition_is_taken_under_exactly_its_flags() {
    for cond in 0..16 {
        for flags in 0..16_u8 {
            let mut m = Machine::new(&[b_cond(cond, 12)]);
            m.cpu.set_flags(flags);
            assert_eq!(m.run(1), Event::Budget);
            let taken = holds(cond, flags & 8 != 0, flags & 4 != 0, flags & 2 != 0, flags & 1 != 0);
            assert_eq!(m.cpu.pc(), if taken { at(3) } else { at(1) }, "condition {cond} under NZCV {flags:04b}");
            assert_eq!(m.cpu.flags(), flags);
        }
    }
}

#[test]
fn cbz_and_cbnz_test_the_width_they_name() {
    // Zero in the low half only.
    let half = 0x0000_0001_0000_0000;
    for (wide, nonzero, value, taken) in [
        (true, false, 0, true),
        (true, false, half, false),
        (false, false, half, true),
        (false, false, 1, false),
        (true, true, half, true),
        (true, true, 0, false),
        (false, true, half, false),
        (false, true, 0xffff_ffff_0000_0001, true),
    ] {
        let mut m = Machine::new(&[cbz(wide, nonzero, 3, 8)]);
        m.set_x(3, value);
        assert_eq!(m.run(1), Event::Budget);
        assert_eq!(m.cpu.pc(), if taken { at(2) } else { at(1) }, "wide {wide}, cbnz {nonzero}, {value:#x}");
        assert_eq!(m.x(3), value);
    }
    // Register 31 is the zero register.
    let mut m = Machine::new(&[cbz(true, false, 31, 8)]);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!(m.cpu.pc(), at(2));
}

#[test]
fn tbz_and_tbnz_test_one_bit_of_all_64() {
    for (bit, value) in [(0, 1_u64), (5, 1 << 5), (31, 1 << 31), (33, 1 << 33), (63, 1 << 63)] {
        for (nonzero, set) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut m = Machine::new(&[tbz(nonzero, 4, bit, 8)]);
            // Every other bit is the opposite, so only the tested one decides.
            m.set_x(4, if set { value } else { !value });
            assert_eq!(m.run(1), Event::Budget);
            assert_eq!(m.cpu.pc(), if set == nonzero { at(2) } else { at(1) }, "bit {bit}, tbnz {nonzero}, set {set}");
        }
    }
    // tbz w0, #5, .+8 and tbnz w0, #31, .-4 as an assembler writes them.
    assert_eq!(tbz(false, 0, 5, 8), 0x3628_0040);
    assert_eq!(tbz(true, 0, 31, -4), 0x37ff_ffe0);
    let mut m = Machine::new(&[NOP, tbz(true, 0, 31, -4)]);
    m.set_x(0, 0x8000_0000);
    assert_eq!(m.run(2), Event::Budget);
    assert_eq!(m.cpu.pc(), at(0));
}

#[test]
fn br_blr_and_ret_go_where_a_register_says() {
    // br x1
    let mut m = Machine::new(&[0xd61f_0020]);
    m.set_x(1, at(5));
    m.set_x(LR, 0x1234);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!((m.cpu.pc(), m.x(LR)), (at(5), 0x1234));

    // blr x1
    let mut m = Machine::new(&[NOP, 0xd63f_0020]);
    m.set_x(1, at(9));
    assert_eq!(m.run(2), Event::Budget);
    assert_eq!((m.cpu.pc(), m.x(LR)), (at(9), at(2)));

    // blr x30: the target is read before the link register is written.
    let mut m = Machine::new(&[0xd63f_03c0]);
    m.set_x(LR, at(7));
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!((m.cpu.pc(), m.x(LR)), (at(7), at(1)));

    // ret, and ret x2
    let mut m = Machine::new(&[0xd65f_03c0]);
    m.set_x(LR, at(3));
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!((m.cpu.pc(), m.x(LR)), (at(3), at(3)));
    let mut m = Machine::new(&[0xd65f_0040]);
    m.set_x(2, at(4));
    m.set_x(LR, at(3));
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!(m.cpu.pc(), at(4));
}

#[test]
fn a_call_and_its_return_run_a_function() {
    // bl f; brk; f: mov x0, #9; ret
    let mut m = Machine::new(&[bl(8), BRK, movz(0, 9), 0xd65f_03c0]);
    assert_eq!(m.go(), Event::Brk);
    assert_eq!((m.cpu.pc(), m.x(0), m.cpu.instret()), (at(1), 9, 3));
}

#[test]
fn adr_and_adrp_form_addresses_from_the_program_counter() {
    let mut m = Machine::new(&[NOP, NOP, adr(0, 0x1234), adr(1, -4), adr(2, 0), adr(3, 0xf_ffff), adr(4, -0x10_0000)]);
    assert_eq!(m.run(7), Event::Budget);
    assert_eq!(m.x(0), at(2) + 0x1234);
    assert_eq!(m.x(1), at(3) - 4);
    assert_eq!(m.x(2), at(4));
    assert_eq!(m.x(3), at(5) + 0xf_ffff);
    assert_eq!(m.x(4), at(6) - 0x10_0000);
    // adr x0, .+0x1234 as an assembler writes it.
    assert_eq!(adr(0, 0x1234), 0x1000_91a0);

    // The low twelve bits of the instruction's own address are dropped.
    let mut m = Machine::new(&[NOP, adrp(0, 5), adrp(1, -3), adrp(2, 0), adrp(3, 0xf_ffff)]);
    assert_eq!(m.run(5), Event::Budget);
    assert_eq!(m.x(0), BASE + 0x5000);
    assert_eq!(m.x(1), BASE - 0x3000);
    assert_eq!(m.x(2), BASE);
    assert_eq!(m.x(3), BASE + 0xffff_f000);

    // On another page, and far backwards: the offset is 21 bits of pages, signed.
    let mut m = Machine::new(&[]);
    m.ram.poke(BASE + 0x2ffc, &adrp(5, -0x10_0000).to_le_bytes());
    m.cpu.set_pc(BASE + 0x2ffc);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!(m.x(5), (BASE + 0x2000).wrapping_sub(0x1_0000_0000));
}

#[test]
fn the_budget_counts_instructions() {
    let program = [movz(0, 1), movz(1, 2), movz(2, 3), BRK];
    let mut m = Machine::new(&program);
    assert_eq!(m.run(0), Event::Budget);
    assert_eq!((m.cpu.pc(), m.cpu.instret()), (at(0), 0));
    assert_eq!(m.run(2), Event::Budget);
    assert_eq!((m.cpu.pc(), m.cpu.instret()), (at(2), 2));
    assert_eq!((m.x(0), m.x(1), m.x(2)), (1, 2, 0));
    // It resumes where it stopped.
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!((m.x(2), m.cpu.instret()), (3, 3));
    assert_eq!(m.go(), Event::Brk);
    assert_eq!(m.cpu.instret(), 3);

    // A loop uses the budget up: b .
    let mut m = Machine::new(&[b(0)]);
    assert_eq!(m.run(1000), Event::Budget);
    assert_eq!((m.cpu.pc(), m.cpu.instret()), (at(0), 1000));
}

#[test]
fn control_that_leaves_the_code_stops_the_executor() {
    // A return to the caller that entered the code.
    let outside = BASE - 0x800;
    let mut m = Machine::above(BASE, &[movz(0, 4), 0xd65f_03c0]);
    m.set_x(LR, outside);
    assert_eq!(m.go(), Event::Outside { target: outside });
    assert_eq!((m.cpu.pc(), m.x(0), m.cpu.instret()), (outside, 4, 2));
    // It stays there until the caller moves it.
    assert_eq!(m.go(), Event::Outside { target: outside });
    assert_eq!(m.cpu.instret(), 2);
    m.cpu.set_pc(at(0));
    assert_eq!(m.run(1), Event::Budget);

    // A call of something that is not AArch64 code: the link register says where to go on.
    let mut m = Machine::above(BASE, &[NOP, 0xd63f_0020, BRK]);
    m.set_x(1, 0x4000);
    assert_eq!(m.go(), Event::Outside { target: 0x4000 });
    assert_eq!(m.x(LR), at(2));
    m.cpu.set_pc(m.x(LR));
    assert_eq!(m.go(), Event::Brk);

    // Outside comes before the budget: nothing is executed there.
    let mut m = Machine::above(BASE, &[NOP]);
    m.cpu.set_pc(8);
    assert_eq!(m.run(0), Event::Outside { target: 8 });

    // A direct branch below the code.
    let mut m = Machine::above(BASE, &[b(-16)]);
    assert_eq!(m.go(), Event::Outside { target: BASE - 16 });

    // With a code base of zero every address is code, and one with nothing there faults.
    let mut m = Machine::new(&[b(-16)]);
    assert_eq!(m.go(), Event::Fault(Fault::Fetch { addr: BASE - 16 }));
    assert_eq!(m.cpu.pc(), BASE - 16);
}
