//! The decode cache and the heat counters (`run_cached`, `run_profiled`; `docs/arch.md`
//! §8.16): the cache gives the same result as `run`, whatever rewrites the code or its
//! protection, and saves fetches; the counters stop the executor at a hot block without
//! changing anything else.

// A failed step in a test should stop it with a message; offsets are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{at, b, b_cond, bl, cbz, movz, Machine, Ram, BASE, BRK, NOP};
use wasmos_aarch64::{run, run_cached, run_profiled, Bus, BusFault, Cpu, DecodeCache, Event, Fault, Heat};

const RET: u32 = 0xd65f_03c0;
const LR: u8 = 30;
/// The register the programs keep `BASE` in.
const X19: u32 = 19;

/// `add x<rd>, x<rn>, #imm`
fn addi(rd: u32, rn: u32, imm: u32) -> u32 {
    0x9100_0000 | imm << 10 | rn << 5 | rd
}
/// `subs x<rd>, x<rn>, #imm`
fn subsi(rd: u32, rn: u32, imm: u32) -> u32 {
    0xf100_0000 | imm << 10 | rn << 5 | rd
}
/// `add x<rd>, x<rn>, x<rm>`
fn add(rd: u32, rn: u32, rm: u32) -> u32 {
    0x8b00_0000 | rm << 16 | rn << 5 | rd
}
/// `mul x<rd>, x<rn>, x<rm>`
fn mul(rd: u32, rn: u32, rm: u32) -> u32 {
    0x9b00_7c00 | rm << 16 | rn << 5 | rd
}
/// `movk x<rd>, #imm, lsl #16`
fn movk16(rd: u32, imm: u32) -> u32 {
    0xf2a0_0000 | imm << 5 | rd
}
/// `ldr x<rt>, [x<rn>, #offset]`
fn ldr(rt: u32, rn: u32, offset: u32) -> u32 {
    0xf940_0000 | (offset / 8) << 10 | rn << 5 | rt
}
/// `str x<rt>, [x<rn>, #offset]`
fn str(rt: u32, rn: u32, offset: u32) -> u32 {
    0xf900_0000 | (offset / 8) << 10 | rn << 5 | rt
}
/// `str w<rt>, [x<rn>, #offset]`
fn strw(rt: u32, rn: u32, offset: u32) -> u32 {
    0xb900_0000 | (offset / 4) << 10 | rn << 5 | rt
}
/// `str x<rt>, [x<rn>, x<rm>]`
fn str_indexed(rt: u32, rn: u32, rm: u32) -> u32 {
    0xf820_6800 | rm << 16 | rn << 5 | rt
}
/// `ldadd x<rs>, x<rt>, [x<rn>]`
fn ldadd(rs: u32, rt: u32, rn: u32) -> u32 {
    0xf820_0000 | rs << 16 | rn << 5 | rt
}
/// `st1 {v<vt>.16b}, [x<rn>]`
fn st1(vt: u32, rn: u32) -> u32 {
    0x4c00_7000 | rn << 5 | vt
}
/// `ic ivau, x<rt>`
fn ic_ivau(rt: u32) -> u32 {
    0xd50b_7520 | rt
}
/// `dc zva, x<rt>`
fn dc_zva(rt: u32) -> u32 {
    0xd50b_7420 | rt
}
/// `mov x<rd>, #BASE`: `BASE` has only bits 16 and up.
fn load_base(rd: u32) -> [u32; 2] {
    [movz(rd, 0), movk16(rd, (BASE >> 16) as u32)]
}

/// A bus that counts the calls of `fetch`.
struct Counting<'a> {
    ram: &'a mut Ram,
    fetches: usize,
}

impl Bus for Counting<'_> {
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        self.fetches += 1;
        self.ram.fetch(addr, buf)
    }
    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        self.ram.load(addr, buf)
    }
    fn store(&mut self, addr: u64, bytes: &[u8]) -> Result<(), BusFault> {
        self.ram.store(addr, bytes)
    }
    fn compare_exchange(&mut self, addr: u64, old: &mut [u8], new: &[u8]) -> Result<bool, BusFault> {
        self.ram.compare_exchange(addr, old, new)
    }
    fn time(&mut self) -> u64 {
        self.ram.time()
    }
}

/// A machine whose code is everything from `BASE` on, called from address `0x10`.
fn machine(program: &[u32]) -> Machine {
    let mut m = Machine::above(BASE, program);
    m.cpu.set_x(LR, 0x10);
    m
}

/// Runs `program` both ways until it stops for something other than the budget, `budget`
/// instructions per call, and checks that both stop for the same reasons with the same
/// registers and memory. Returns the last event and the cached run's state.
fn both_ways(program: &[u32], budget: u64, calls: usize) -> (Event, Cpu, Ram, DecodeCache) {
    let mut plain = machine(program);
    let Machine { mut cpu, mut ram } = machine(program);
    let mut cache = DecodeCache::new();
    let mut event = Event::Budget;
    for call in 0..calls {
        let expected = plain.run(budget);
        event = run_cached(&mut cpu, &mut ram, &mut cache, budget);
        assert_eq!(event, expected, "call {call} of {program:08x?}");
        assert_eq!(cpu, plain.cpu, "call {call} of {program:08x?}");
        // The programs write only near their start (`random_program`).
        assert!(ram.peek(BASE, 512) == plain.ram.peek(BASE, 512), "memory after call {call} of {program:08x?}");
        if event != Event::Budget {
            break;
        }
    }
    (event, cpu, ram, cache)
}

#[test]
fn a_loop_is_fetched_once_per_iteration_and_decoded_once() {
    // for (x0 = 1000; x0 != 0; x0--) x1 += 2; brk
    let program = [movz(0, 1000), addi(1, 1, 2), subsi(0, 0, 1), b_cond(1, -8), BRK];
    let mut plain = machine(&program);
    let mut counted = Counting { ram: &mut plain.ram, fetches: 0 };
    assert_eq!(run(&mut plain.cpu, &mut counted, 10_000), Event::Brk);
    // One fetch per instruction that ran, and one of the `brk`.
    assert_eq!(counted.fetches, 3002);

    let Machine { mut cpu, mut ram } = machine(&program);
    let mut cache = DecodeCache::new();
    let mut counted = Counting { ram: &mut ram, fetches: 0 };
    assert_eq!(run_cached(&mut cpu, &mut counted, &mut cache, 10_000), Event::Brk);
    assert_eq!(cpu, plain.cpu);
    assert_eq!(cpu.x(1), 2000);
    // Decoding the block at BASE (5 instructions) and the loop body (4), then checking the
    // body on each of the other 998 times it is entered.
    assert_eq!(counted.fetches, 5 + 4 + 998);
    // The block at BASE, and the loop body from its second instruction on.
    assert_eq!(cache.blocks(), 2);
}

#[test]
fn a_store_into_the_next_instruction_takes_effect_before_it_runs() {
    // w1 = the word of `movz x0, #7`; store it over the `movz x0, #1` that follows.
    let new = movz(0, 7);
    let [low, high] = load_base(X19);
    let program = [low, high, movz(1, new & 0xffff), movk16(1, new >> 16), strw(1, X19, 20), movz(0, 1), BRK];
    let (event, cpu, ..) = both_ways(&program, 100, 1);
    assert_eq!(event, Event::Brk);
    assert_eq!(cpu.x(0), 7);

    // The same with an address the cache cannot tell in advance, a vector and a block of
    // zeros: each ends the block it is in. The first two write over instructions that have
    // run; `dc zva` zeroes the whole program, so the next instruction is not one.
    let after = |store: u32| both_ways(&[low, high, movz(2, 0), movz(1, 0), store, movz(0, 1), BRK], 100, 1).0;
    assert_eq!(after(str_indexed(1, X19, 2)), Event::Brk);
    assert_eq!(after(st1(0, X19)), Event::Brk);
    assert_eq!(after(dc_zva(X19)), Event::Fault(Fault::Illegal));
}

#[test]
fn code_rewritten_between_runs_is_decoded_again() {
    let Machine { mut cpu, mut ram } = machine(&[movz(0, 1), RET]);
    let mut cache = DecodeCache::new();
    assert_eq!(run_cached(&mut cpu, &mut ram, &mut cache, 100), Event::Outside { target: 0x10 });
    assert_eq!(cpu.x(0), 1);

    // Same length, then longer.
    for (code, x0) in [(vec![movz(0, 2), RET], 2), (vec![movz(0, 2), addi(0, 0, 3), RET], 5)] {
        for (index, word) in code.iter().enumerate() {
            ram.poke(at(index as u64), &word.to_le_bytes());
        }
        cpu.set_pc(BASE);
        assert_eq!(run_cached(&mut cpu, &mut ram, &mut cache, 100), Event::Outside { target: 0x10 });
        assert_eq!(cpu.x(0), x0);
    }
}

#[test]
fn a_block_whose_page_is_no_longer_executable_faults_where_run_would() {
    let Machine { mut cpu, mut ram } = machine(&[movz(0, 1), movz(1, 2), movz(2, 3), RET]);
    let mut cache = DecodeCache::new();
    assert_eq!(run_cached(&mut cpu, &mut ram, &mut cache, 100), Event::Outside { target: 0x10 });

    // The cached block is not run without its bytes: the third instruction is the first that
    // cannot be fetched now, and nothing after the second has run.
    ram.exec = BASE..BASE + 8;
    cpu.set_pc(BASE);
    cpu.set_x(2, 0);
    let mut plain_cpu = cpu.clone();
    let event = run_cached(&mut cpu, &mut ram, &mut cache, 100);
    assert_eq!(event, Event::Fault(Fault::Fetch { addr: BASE + 8 }));
    assert_eq!(run(&mut plain_cpu, &mut ram, 100), event);
    assert_eq!(cpu, plain_cpu);
    assert_eq!((cpu.pc(), cpu.x(2)), (BASE + 8, 0));
}

#[test]
fn the_budget_ends_a_block_where_it_ends_run() {
    let program = [addi(0, 0, 1), addi(0, 0, 1), addi(0, 0, 1), b(-12)];
    for budget in 1..9 {
        let (event, cpu, ..) = both_ways(&program, budget, 20);
        assert_eq!((event, cpu.instret()), (Event::Budget, 20 * budget), "budget {budget}");
    }
}

#[test]
fn a_pc_that_is_not_an_instruction_address_is_a_bus_error_both_ways() {
    let Machine { mut cpu, mut ram } = machine(&[NOP, NOP, BRK]);
    cpu.set_pc(BASE + 2);
    let mut plain = cpu.clone();
    let event = run_cached(&mut cpu, &mut ram, &mut DecodeCache::new(), 10);
    assert_eq!(event, Event::Fault(Fault::Misaligned { addr: BASE + 2 }));
    assert_eq!(run(&mut plain, &mut ram, 10), event);
    assert_eq!(cpu, plain);
}

#[test]
fn invalidate_drops_what_it_covers() {
    // Two blocks, one at BASE and one at BASE + 0x100.
    let mut program = vec![addi(0, 0, 1), b(0x100 - 4)];
    program.resize(0x40, 0);
    program.extend([addi(1, 1, 1), RET]);
    let Machine { mut cpu, mut ram } = machine(&program);
    let mut cache = DecodeCache::new();
    assert_eq!(run_cached(&mut cpu, &mut ram, &mut cache, 100), Event::Outside { target: 0x10 });
    assert_eq!(cache.blocks(), 2);

    cache.invalidate(BASE + 0x200, 0x100);
    assert_eq!(cache.blocks(), 2, "a range after both");
    cache.invalidate(BASE + 0x107, 1);
    assert_eq!(cache.blocks(), 1, "the last byte of the second");
    cache.invalidate(0, BASE);
    assert_eq!(cache.blocks(), 1, "a range before both");
    cache.invalidate(BASE, 1);
    assert_eq!(cache.blocks(), 0);

    cpu.set_pc(BASE);
    assert_eq!(run_cached(&mut cpu, &mut ram, &mut cache, 100), Event::Outside { target: 0x10 });
    cache.clear();
    assert_eq!(cache.blocks(), 0);
}

#[test]
fn a_hot_block_is_reported_before_it_runs_and_nothing_else_changes() {
    // for (x0 = 100; x0 != 0; x0--) x1 += 2; ret
    let program = [movz(0, 100), addi(1, 1, 2), subsi(0, 0, 1), b_cond(1, -8), RET];
    let mut plain = machine(&program);
    assert_eq!(plain.go(), Event::Outside { target: 0x10 });

    let Machine { mut cpu, mut ram } = machine(&program);
    let (mut cache, mut heat) = (DecodeCache::new(), Heat::new(40));
    // The block at the loop's head is four instructions, the `ret` included (a conditional
    // branch ends no block), and each arrival counts them all: hot after ten.
    assert_eq!(run_profiled(&mut cpu, &mut ram, &mut cache, &mut heat, 10_000), Event::Hot);
    assert_eq!((cpu.pc(), heat.insts(at(1))), (at(1), 40));
    // The block at BASE ran once (which is the body's first time), then the body ten times.
    assert_eq!(cpu.instret(), 4 + 10 * 3);
    // Unanswered, it is reported again and has not run.
    let before = cpu.clone();
    assert_eq!(run_profiled(&mut cpu, &mut ram, &mut cache, &mut heat, 10_000), Event::Hot);
    assert_eq!(cpu, before);

    heat.cool(at(1));
    assert_eq!(run_profiled(&mut cpu, &mut ram, &mut cache, &mut heat, 10_000), Event::Hot);
    heat.refuse(at(1));
    assert_eq!(run_profiled(&mut cpu, &mut ram, &mut cache, &mut heat, 10_000), Event::Outside { target: 0x10 });
    assert_eq!(cpu, plain.cpu);

    // A translated block is reported each time control gets to it.
    heat.translated(BASE);
    cpu.set_pc(BASE);
    assert_eq!(run_profiled(&mut cpu, &mut ram, &mut cache, &mut heat, 10_000), Event::Hot);
    assert_eq!(cpu.pc(), BASE);
}

#[test]
fn ic_ivau_tells_the_heat_table_which_line_changed() {
    let [low, high] = load_base(X19);
    let program = [low, high, addi(1, X19, 0x47), ic_ivau(1), addi(1, X19, 0x100), ic_ivau(1), NOP, RET];
    let Machine { mut cpu, mut ram } = machine(&program);
    let (mut cache, mut heat) = (DecodeCache::new(), Heat::new(1_000));
    assert_eq!(run_profiled(&mut cpu, &mut ram, &mut cache, &mut heat, 100), Event::Outside { target: 0x10 });
    assert_eq!(heat.take_flushed(), Some((BASE + 0x40, BASE + 0x140)));
    assert_eq!(heat.take_flushed(), None);
    // It ends its block, so whoever holds translations hears of it before more code runs
    // from a block: three blocks ran.
    assert_eq!(cache.blocks(), 3);
    let mut plain = machine(&program);
    assert_eq!(plain.go(), Event::Outside { target: 0x10 });
    assert_eq!(cpu, plain.cpu);
}

/// xorshift64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn reg(&mut self) -> u32 {
        [1, 2, 3, 4, 5, 6][self.below(6) as usize]
    }
}

/// A program of random instructions that compute, branch both ways, call, load, store and
/// do atomics at `x19` (which holds `BASE`, so also over the program itself), mixed with
/// `ic ivau`.
fn random_program(rng: &mut Rng) -> Vec<u32> {
    let mut out = load_base(X19).to_vec();
    for _ in 0..40 {
        let (rd, rn, rm) = (rng.reg(), rng.reg(), rng.reg());
        let imm = rng.below(64) as u32;
        let offset = (rng.below(12) as i64 - 6) * 4;
        let offset = if offset == 0 { 8 } else { offset };
        let data = (rng.below(48) * 4) as u32;
        out.push(match rng.below(20) {
            0 => addi(rd, rn, imm),
            1 => add(rd, rn, rm),
            2 => mul(rd, rn, rm),
            3 => cbz(true, false, rn, offset),
            4 => cbz(true, true, rn, offset),
            5 => b_cond(rng.below(14) as u32, offset),
            6 => if rng.below(2) == 0 { b(offset) } else { bl(offset) },
            7 => ldr(rd, X19, data & !7),
            8 => str(rm, X19, data & !7),
            9 => strw(rm, X19, data),
            10 => ldadd(rm, rd, X19),
            11 => ic_ivau(X19),
            12 => subsi(rd, rn, imm),
            13 => RET,
            14 if rng.below(8) == 0 => dc_zva(X19),
            _ => movz(rd, imm),
        });
    }
    out.push(BRK);
    out
}

#[test]
fn random_programs_that_rewrite_themselves_end_as_run_leaves_them() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut stopped = [0_usize; 3];
    for _ in 0..3_000 {
        let program = random_program(&mut rng);
        let budget = 1 + rng.below(40);
        let (event, ..) = both_ways(&program, budget, 50);
        let kind = match event {
            Event::Budget => 0,
            Event::Fault(_) => 1,
            // Mostly a return to the caller, sometimes the `brk` at the end.
            _ => 2,
        };
        stopped[kind] += 1;
    }
    // Many programs end in each way, so the comparison covers each.
    assert!(stopped.iter().all(|&n| n > 300), "{stopped:?}");
}
