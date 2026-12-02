//! The resumable `run` interface: what stops it, and the state it stops in.

// A failed step in a test should stop it with a message; addresses are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects)]

mod common;

use common::{add, addi, b_type, beq, blt, bne, jal, jalr, ld, machine, sd, words};
use common::{A0, A1, A2, BASE, EBREAK, ECALL, RA, RAM_END, RET, SP, T0, T1};
use wasmos_rv64::{run, Cpu, Event, Fault};

/// `a0 = 100 + 99 + ... + 1`, then `ecall`: 2 + 3 * 100 + 1 instructions.
fn sum_program() -> Vec<u8> {
    words(&[
        addi(A0, 0, 0),
        addi(A1, 0, 100),
        add(A0, A0, A1), // loop:
        addi(A1, A1, -1),
        bne(A1, 0, -8),
        ECALL,
    ])
}

#[test]
fn a_loop_runs_to_its_ecall() {
    let (mut cpu, mut ram) = machine(&sum_program());
    assert_eq!(run(&mut cpu, &mut ram, u64::MAX), Event::Ecall);
    assert_eq!(cpu.x(A0), 5050);
    assert_eq!(cpu.instret(), 303);
    // A system call returns to the instruction after the `ecall`.
    assert_eq!(cpu.pc(), BASE + 24);
}

#[test]
fn an_exhausted_budget_stops_between_instructions_and_run_resumes() {
    let (mut cpu, mut ram) = machine(&sum_program());
    assert_eq!(run(&mut cpu, &mut ram, 0), Event::Budget);
    assert_eq!((cpu.instret(), cpu.pc()), (0, BASE));

    let mut slices = 0;
    let event = loop {
        match run(&mut cpu, &mut ram, 10) {
            Event::Budget => {
                slices += 1;
                assert_eq!(cpu.instret(), slices * 10);
            }
            other => break other,
        }
    };
    assert_eq!(event, Event::Ecall);
    assert_eq!((slices, cpu.instret(), cpu.x(A0)), (30, 303, 5050));
}

#[test]
fn run_continues_after_an_ecall() {
    // ecall; addi a0, a0, 1; ecall
    let (mut cpu, mut ram) = machine(&words(&[ECALL, addi(A0, A0, 1), ECALL]));
    assert_eq!(run(&mut cpu, &mut ram, 100), Event::Ecall);
    assert_eq!((cpu.pc(), cpu.instret()), (BASE + 4, 1));
    // The caller writes the result where the system call left it.
    cpu.set_x(A0, 41);
    assert_eq!(run(&mut cpu, &mut ram, 100), Event::Ecall);
    assert_eq!((cpu.x(A0), cpu.pc(), cpu.instret()), (42, BASE + 12, 3));
}

#[test]
fn ebreak_stops_at_its_own_address() {
    let (mut cpu, mut ram) = machine(&words(&[addi(A0, 0, 1), EBREAK]));
    assert_eq!(run(&mut cpu, &mut ram, 100), Event::Ebreak);
    assert_eq!((cpu.pc(), cpu.instret()), (BASE + 4, 1));
    // Still there if nobody moves the hart on.
    assert_eq!(run(&mut cpu, &mut ram, 100), Event::Ebreak);
    assert_eq!(cpu.instret(), 1);
}

#[test]
fn recursion_on_the_guest_stack() {
    // a0 = fib(15), with two calls and three stack slots per level.
    let program = words(&[
        addi(A0, 0, 15),
        jal(RA, 8),
        ECALL,
        addi(T0, 0, 2), // fib, at +12
        blt(A0, T0, 56),
        addi(SP, SP, -24),
        sd(RA, SP, 0),
        sd(A0, SP, 8),
        addi(A0, A0, -1),
        jal(RA, -24),
        sd(A0, SP, 16),
        ld(A0, SP, 8),
        addi(A0, A0, -2),
        jal(RA, -40),
        ld(T1, SP, 16),
        add(A0, A0, T1),
        ld(RA, SP, 0),
        addi(SP, SP, 24),
        RET, // at +72
    ]);
    let (mut cpu, mut ram) = machine(&program);
    assert_eq!(run(&mut cpu, &mut ram, u64::MAX), Event::Ecall);
    assert_eq!(cpu.x(A0), 610);
    assert_eq!(cpu.x(SP), RAM_END);
}

#[test]
fn compressed_instructions_run_as_the_instructions_they_abbreviate() {
    let program: Vec<u8> = [
        0x4505_u16, // c.li a0, 1
        0x85aa,     // c.mv a1, a0
        0x952e,     // c.add a0, a1
        0x0515,     // c.addi a0, 5
        0x0512,     // c.slli a0, 4
        0x9002,     // c.ebreak
    ]
    .iter()
    .flat_map(|half| half.to_le_bytes())
    .collect();
    let (mut cpu, mut ram) = machine(&program);
    assert_eq!(run(&mut cpu, &mut ram, 100), Event::Ebreak);
    assert_eq!((cpu.x(A0), cpu.x(A1)), (112, 1));
    assert_eq!((cpu.pc(), cpu.instret()), (BASE + 10, 5));
}

#[test]
fn a_32_bit_instruction_may_start_on_any_even_address() {
    // c.nop; addi a0, zero, 7; c.ebreak
    let mut program = 0x0001_u16.to_le_bytes().to_vec();
    program.extend(addi(A0, 0, 7).to_le_bytes());
    program.extend(0x9002_u16.to_le_bytes());
    let (mut cpu, mut ram) = machine(&program);
    assert_eq!(run(&mut cpu, &mut ram, 100), Event::Ebreak);
    assert_eq!((cpu.x(A0), cpu.pc()), (7, BASE + 6));
}

#[test]
fn branches_compare_signed_or_unsigned() {
    let minus_one = u64::MAX;
    // (funct3, a, b, taken)
    let cases = [
        (0, 5, 5, true),
        (0, 5, 6, false),
        (1, 5, 6, true),
        (1, 5, 5, false),
        (4, minus_one, 1, true),
        (4, 1, minus_one, false),
        (4, 3, 3, false),
        (5, 1, minus_one, true),
        (5, 3, 3, true),
        (5, minus_one, 1, false),
        (6, 1, minus_one, true),
        (6, minus_one, 1, false),
        (7, minus_one, 1, true),
        (7, 3, 3, true),
        (7, 1, minus_one, false),
    ];
    for (f3, a, b, taken) in cases {
        let (mut cpu, mut ram) = machine(&b_type(f3, A1, A2, 64).to_le_bytes());
        cpu.set_x(A1, a);
        cpu.set_x(A2, b);
        assert_eq!(run(&mut cpu, &mut ram, 1), Event::Budget);
        let want = if taken { BASE + 64 } else { BASE + 4 };
        assert_eq!(cpu.pc(), want, "funct3 {f3} with {a:#x}, {b:#x}");
    }
    // Backwards.
    let (mut cpu, mut ram) = machine(&words(&[addi(A0, 0, 0), beq(0, 0, -4)]));
    assert_eq!(run(&mut cpu, &mut ram, 2), Event::Budget);
    assert_eq!(cpu.pc(), BASE);
}

#[test]
fn jumps_link_to_the_next_instruction() {
    let (mut cpu, mut ram) = machine(&jal(RA, 8).to_le_bytes());
    assert_eq!(run(&mut cpu, &mut ram, 1), Event::Budget);
    assert_eq!((cpu.pc(), cpu.x(RA)), (BASE + 8, BASE + 4));

    // `jalr a1, 0(a1)`: the target is read before the link is written.
    let (mut cpu, mut ram) = machine(&jalr(A1, A1, 0).to_le_bytes());
    cpu.set_x(A1, BASE + 0x100);
    assert_eq!(run(&mut cpu, &mut ram, 1), Event::Budget);
    assert_eq!((cpu.pc(), cpu.x(A1)), (BASE + 0x100, BASE + 4));

    // `c.jalr a1` links two bytes on.
    let (mut cpu, mut ram) = machine(&0x9582_u16.to_le_bytes());
    cpu.set_x(A1, BASE + 0x100);
    assert_eq!(run(&mut cpu, &mut ram, 1), Event::Budget);
    assert_eq!((cpu.pc(), cpu.x(RA)), (BASE + 0x100, BASE + 2));

    // The low bit of a code address is cleared, with the offset already added.
    let (mut cpu, mut ram) = machine(&jalr(0, A1, 4).to_le_bytes());
    cpu.set_x(A1, BASE + 0x101);
    assert_eq!(run(&mut cpu, &mut ram, 1), Event::Budget);
    assert_eq!(cpu.pc(), BASE + 0x104);
}

#[test]
fn returning_below_the_code_base_leaves_the_interpreter() {
    // The caller put a value that is not an address in `ra`, and it is odd.
    let (mut cpu, mut ram) = machine(&words(&[addi(A0, 0, 9), RET]));
    cpu.set_x(RA, 1);
    assert_eq!(run(&mut cpu, &mut ram, 100), Event::Outside { target: 1 });
    assert_eq!((cpu.pc(), cpu.x(A0), cpu.instret()), (1, 9, 2));
    // Nothing runs until the caller moves the hart back into code.
    assert_eq!(run(&mut cpu, &mut ram, 100), Event::Outside { target: 1 });
    assert_eq!(cpu.instret(), 2);
    // It is reported even when there is no budget left to run anything.
    assert_eq!(run(&mut cpu, &mut ram, 0), Event::Outside { target: 1 });
}

#[test]
fn a_call_below_the_code_base_can_be_answered_and_returned_from() {
    // jalr ra, 0(t0); addi a0, a0, 1; ebreak
    let (mut cpu, mut ram) = machine(&words(&[jalr(RA, T0, 0), addi(A0, A0, 1), EBREAK]));
    cpu.set_x(T0, 0x33);
    assert_eq!(run(&mut cpu, &mut ram, 100), Event::Outside { target: 0x33 });
    assert_eq!(cpu.x(RA), BASE + 4);
    // The caller does what entry 0x33 stands for and returns as that function would.
    cpu.set_x(A0, 41);
    cpu.set_pc(cpu.x(RA));
    assert_eq!(run(&mut cpu, &mut ram, 100), Event::Ebreak);
    assert_eq!(cpu.x(A0), 42);

    // A direct jump out is reported the same way.
    let (mut cpu, mut ram) = machine(&jal(0, -4).to_le_bytes());
    assert_eq!(run(&mut cpu, &mut ram, 100), Event::Outside { target: BASE - 4 });
}

#[test]
fn with_a_code_base_of_zero_every_address_is_code() {
    let mut ram = common::Ram::new(0, 0x100);
    ram.poke(0, &words(&[addi(A0, 0, 3), jalr(0, A1, 0)]));
    let mut cpu = Cpu::new(0);
    cpu.set_x(A1, 0x1000);
    // The jump goes to an address with no memory: a fetch fault there, not `Outside`.
    assert_eq!(run(&mut cpu, &mut ram, 100), Event::Fault(Fault::Fetch { addr: 0x1000 }));
    assert_eq!((cpu.pc(), cpu.x(A0), cpu.instret()), (0x1000, 3, 2));
}
