//! Loads, stores and the faults of the interpreter: each is precise, so the instruction that
//! faults has changed nothing.

// A failed step in a test should stop it with a message; addresses are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects)]

mod common;

use common::{addi, i_type, jalr, machine, s_type, words, A0, A1, A2, BASE, RAM_END};
use wasmos_rv64::decode::{decode, Op};
use wasmos_rv64::{run, Event, Fault};

const DATA: u64 = BASE + 0x1000;
const PATTERN: u64 = 0x8182_8384_8586_8788;

fn load(f3: u32, offset: i32) -> u32 {
    i_type(0x03, f3, A0, A1, offset)
}

fn store(f3: u32, offset: i32) -> u32 {
    s_type(0x23, f3, A1, A2, offset)
}

/// Runs `word` with `a1 = addr` and `a2 = value` over memory holding `PATTERN` twice at `DATA`.
fn step(word: u32, addr: u64, value: u64) -> (Event, wasmos_rv64::Cpu, common::Ram) {
    let (mut cpu, mut ram) = machine(&word.to_le_bytes());
    ram.poke(DATA, &PATTERN.to_le_bytes());
    ram.poke(DATA + 8, &PATTERN.to_le_bytes());
    cpu.set_x(A0, 77);
    cpu.set_x(A1, addr);
    cpu.set_x(A2, value);
    let event = run(&mut cpu, &mut ram, 1);
    (event, cpu, ram)
}

#[test]
fn loads_extend_by_sign_or_by_zero() {
    let ones = u64::MAX;
    let cases = [
        (0, 0xffff_ffff_ffff_ff88),         // lb
        (4, 0x88),                          // lbu
        (1, 0xffff_ffff_ffff_8788),         // lh
        (5, 0x8788),                        // lhu
        (2, (ones << 32) | 0x8586_8788),    // lw
        (6, 0x8586_8788),                   // lwu
        (3, PATTERN),                       // ld
    ];
    for (f3, want) in cases {
        let (event, cpu, _) = step(load(f3, 0), DATA, 0);
        assert_eq!(event, Event::Budget);
        assert_eq!(cpu.x(A0), want, "funct3 {f3}");
    }
    // A negative offset, and an address that is not a multiple of the size.
    let (_, cpu, _) = step(load(3, -8), DATA + 8, 0);
    assert_eq!(cpu.x(A0), PATTERN);
    // Memory holds the pattern twice, so three bytes on it reads rotated.
    let (_, cpu, _) = step(load(3, 3), DATA, 0);
    assert_eq!(cpu.x(A0), PATTERN.rotate_right(24));
}

#[test]
fn stores_write_only_their_width() {
    let value = 0x1122_3344_5566_7788_u64;
    for (f3, size) in [(0, 1), (1, 2), (2, 4), (3, 8)] {
        let (event, _, ram) = step(store(f3, 0), DATA + 1, value);
        assert_eq!(event, Event::Budget);
        let mut want = PATTERN.to_le_bytes().repeat(2);
        want.splice(1..1 + size, value.to_le_bytes().into_iter().take(size));
        assert_eq!(ram.peek(DATA, 16), want, "funct3 {f3}");
    }
}

#[test]
fn a_load_that_faults_reports_the_first_refused_address_and_changes_nothing() {
    let (event, cpu, _) = step(load(3, 0), RAM_END, 0);
    assert_eq!(event, Event::Fault(Fault::Load { addr: RAM_END }));
    assert_eq!((cpu.x(A0), cpu.pc(), cpu.instret()), (77, BASE, 0));

    // The last four bytes are there; the access needs eight.
    let (event, cpu, _) = step(load(3, 0), RAM_END - 4, 0);
    assert_eq!(event, Event::Fault(Fault::Load { addr: RAM_END }));
    assert_eq!(cpu.x(A0), 77);

    // Mapped but not readable.
    let (mut cpu, mut ram) = machine(&load(0, 0).to_le_bytes());
    ram.read = BASE..DATA;
    cpu.set_x(A1, DATA);
    assert_eq!(run(&mut cpu, &mut ram, 1), Event::Fault(Fault::Load { addr: DATA }));
}

#[test]
fn a_store_that_faults_leaves_memory_as_it_was() {
    let (mut cpu, mut ram) = machine(&store(3, 0).to_le_bytes());
    ram.write = DATA..RAM_END;
    cpu.set_x(A2, u64::MAX);
    // Into read-only memory.
    cpu.set_x(A1, BASE + 0x800);
    assert_eq!(run(&mut cpu, &mut ram, 1), Event::Fault(Fault::Store { addr: BASE + 0x800 }));
    assert_eq!(ram.peek_u64(BASE + 0x800), 0);
    // Across the end of memory: the half that fits is not written either.
    cpu.set_x(A1, RAM_END - 4);
    assert_eq!(run(&mut cpu, &mut ram, 1), Event::Fault(Fault::Store { addr: RAM_END }));
    assert_eq!(ram.peek(RAM_END - 4, 4), [0; 4]);
    assert_eq!((cpu.pc(), cpu.instret()), (BASE, 0));
    // A store that is allowed goes through on the same hart.
    cpu.set_x(A1, DATA);
    assert_eq!(run(&mut cpu, &mut ram, 1), Event::Budget);
    assert_eq!(ram.peek_u64(DATA), u64::MAX);
}

#[test]
fn code_is_fetched_only_from_executable_memory() {
    // c.nop; addi a0, zero, 7; then whatever follows
    let mut program = 0x0001_u16.to_le_bytes().to_vec();
    program.extend(addi(A0, 0, 7).to_le_bytes());
    program.extend(addi(A0, 0, 8).to_le_bytes());

    // Executable up to the end of the first `addi`: it runs, the next one does not.
    let (mut cpu, mut ram) = machine(&program);
    ram.exec = BASE..BASE + 6;
    assert_eq!(run(&mut cpu, &mut ram, 100), Event::Fault(Fault::Fetch { addr: BASE + 6 }));
    assert_eq!((cpu.x(A0), cpu.pc(), cpu.instret()), (7, BASE + 6, 2));

    // Executable up to the middle of the first `addi`: its first half can be fetched, its
    // second cannot, and the fault names the second.
    let (mut cpu, mut ram) = machine(&program);
    ram.exec = BASE..BASE + 4;
    assert_eq!(run(&mut cpu, &mut ram, 100), Event::Fault(Fault::Fetch { addr: BASE + 4 }));
    assert_eq!((cpu.x(A0), cpu.pc(), cpu.instret()), (0, BASE + 2, 1));

    // A 16-bit instruction in the last two executable bytes needs nothing beyond them.
    let (mut cpu, mut ram) = machine(&[0x01, 0x00, 0x05, 0x45]); // c.nop; c.li a0, 1
    ram.exec = BASE..BASE + 4;
    assert_eq!(run(&mut cpu, &mut ram, 100), Event::Fault(Fault::Fetch { addr: BASE + 4 }));
    assert_eq!((cpu.x(A0), cpu.instret()), (1, 2));

    // A jump into data that is readable but not executable.
    let (mut cpu, mut ram) = machine(&jalr(0, A1, 0).to_le_bytes());
    ram.exec = BASE..DATA;
    cpu.set_x(A1, DATA);
    assert_eq!(run(&mut cpu, &mut ram, 100), Event::Fault(Fault::Fetch { addr: DATA }));
    assert_eq!(cpu.pc(), DATA);
}

#[test]
fn an_illegal_instruction_changes_nothing() {
    for program in [words(&[0xffff_ffff]), words(&[0]), vec![0x00, 0x00]] {
        let (mut cpu, mut ram) = machine(&program);
        let before = cpu.clone();
        assert_eq!(run(&mut cpu, &mut ram, 100), Event::Fault(Fault::Illegal));
        assert_eq!(cpu, before);
    }
}

/// The interpreter executes RV64I and M so far. What else the decoder knows stops as an
/// illegal instruction until `arch-plan.md` M4-02 (A) and M4-03 (F, D and their CSRs).
#[test]
fn atomics_and_floating_point_are_decoded_but_not_executed_yet() {
    let cases: [(u32, Op); 5] = [
        (0x1005_b52f, Op::Lr),      // lr.d a0, (a1)
        (0x00c5_a52f, Op::AmoAdd),  // amoadd.w a0, a2, (a1)
        (0x02c5_f553, Op::Fadd),    // fadd.d fa0, fa1, fa2
        (0x0005_b507, Op::Fl),      // fld fa0, 0(a1)
        (0x0030_22f3, Op::Csrrs),   // frcsr t0
    ];
    for (word, op) in cases {
        assert_eq!(decode(&word.to_le_bytes()).map(|inst| inst.op), Some(op), "{word:#010x}");
        let (mut cpu, mut ram) = machine(&word.to_le_bytes());
        cpu.set_x(A1, DATA);
        let before = cpu.clone();
        assert_eq!(run(&mut cpu, &mut ram, 100), Event::Fault(Fault::Illegal), "{word:#010x}");
        assert_eq!(cpu, before);
    }
}

/// Every 16-bit encoding and a spread of 32-bit ones: the interpreter takes any bytes without
/// a panic, executes at most the one instruction, and refuses what the decoder refuses.
#[test]
fn any_instruction_bytes_are_executed_or_refused() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut random = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state as u32 | 3
    };
    let compressed = (0..=u16::MAX).filter(|half| half & 3 != 3).map(u32::from);
    let full = std::iter::repeat_with(&mut random).take(200_000);
    for word in compressed.chain(full).collect::<Vec<_>>() {
        let (mut cpu, mut ram) = machine(&word.to_le_bytes());
        cpu.set_x(A1, DATA);
        let event = run(&mut cpu, &mut ram, 1);
        assert!(cpu.instret() <= 1, "{word:#010x}");
        let op = decode(&word.to_le_bytes()).map(|inst| inst.op);
        if op == Some(Op::Illegal) {
            assert_eq!(event, Event::Fault(Fault::Illegal), "{word:#010x}");
        }
    }
}
