//! The decode cache (`run_cached`, `docs/arch.md` §8.8): it gives the same result as `run`,
//! whatever rewrites the code or its protection, and it saves fetches.

// A failed step in a test should stop it with a message; offsets are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

mod common;

use common::*;
use wasmos_rv64::{run, run_cached, Bus, BusFault, Cpu, DecodeCache, Event, Fault};

const S0: u8 = 8;
/// `fence.i`
const FENCE_I: u32 = 0x0000_100f;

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

/// Runs `program` from `BASE` both ways until it stops for something other than the budget,
/// `budget` instructions per call, and checks that both stop for the same reasons with the
/// same registers and memory. Returns the last event and the cached run's state.
fn both_ways(program: &[u8], budget: u64, calls: usize) -> (Event, Cpu, Ram, DecodeCache) {
    let (mut plain_cpu, mut plain_ram) = machine(program);
    let (mut cpu, mut ram) = machine(program);
    let mut cache = DecodeCache::new();
    let mut event = Event::Budget;
    for call in 0..calls {
        let expected = run(&mut plain_cpu, &mut plain_ram, budget);
        event = run_cached(&mut cpu, &mut ram, &mut cache, budget);
        assert_eq!(event, expected, "call {call} of {program:02x?}");
        assert_eq!(cpu, plain_cpu, "call {call} of {program:02x?}");
        // The programs write only near their start (`random_program`).
        assert!(ram.peek(BASE, 512) == plain_ram.peek(BASE, 512), "memory after call {call} of {program:02x?}");
        if event != Event::Budget {
            break;
        }
    }
    (event, cpu, ram, cache)
}

#[test]
fn a_loop_is_fetched_once_per_iteration_and_decoded_once() {
    // for (a0 = 1000; a0 != 0; a0--) a1 += 2; ebreak
    let program = words(&[addi(A0, 0, 1000), addi(A1, A1, 2), addi(A0, A0, -1), bne(A0, 0, -8), EBREAK]);
    let (mut plain_cpu, mut plain_ram) = machine(&program);
    let mut plain = Counting { ram: &mut plain_ram, fetches: 0 };
    assert_eq!(run(&mut plain_cpu, &mut plain, 10_000), Event::Ebreak);

    let (mut cpu, mut ram) = machine(&program);
    let mut cache = DecodeCache::new();
    let mut cached = Counting { ram: &mut ram, fetches: 0 };
    assert_eq!(run_cached(&mut cpu, &mut cached, &mut cache, 10_000), Event::Ebreak);
    assert_eq!(cpu, plain_cpu);
    assert_eq!(cpu.x(A1), 2000);
    // Two calls per 32-bit instruction without the cache; with it, one per block entered (the
    // loop body 1000 times, and the block it starts in) and two per instruction decoded.
    assert_eq!(plain.fetches, 2 * 3002);
    // Decoding the block at BASE (5 instructions) and the loop body (4), then checking the
    // body on each of the other 998 times it is entered.
    assert_eq!(cached.fetches, 2 * 5 + 2 * 4 + 998);
    // The block at BASE, and the loop body from its second instruction on.
    assert_eq!(cache.blocks(), 2);
}

#[test]
fn a_store_into_the_next_instruction_takes_effect_before_it_runs() {
    // t1 = the word of `addi a0, x0, 7`; store it over the `addi a0, x0, 1` that follows.
    let new = addi(A0, 0, 7);
    let program = words(&[
        lui(S0, (BASE >> 12) as u32),
        lui(T1, (new >> 12).wrapping_add((new >> 11) & 1)),
        addi(T1, T1, ((new & 0xfff) as i32) << 20 >> 20),
        sw(T1, S0, 16),
        addi(A0, 0, 1),
        EBREAK,
    ]);
    let (event, cpu, ..) = both_ways(&program, 100, 1);
    assert_eq!(event, Event::Ebreak);
    assert_eq!(cpu.x(A0), 7);
}

#[test]
fn code_rewritten_between_runs_is_decoded_again() {
    let program = words(&[addi(A0, 0, 1), RET]);
    let (mut cpu, mut ram) = machine(&program);
    let mut cache = DecodeCache::new();
    cpu.set_x(RA, 0x10);
    assert_eq!(run_cached(&mut cpu, &mut ram, &mut cache, 100), Event::Outside { target: 0x10 });
    assert_eq!(cpu.x(A0), 1);

    // Same length, then shorter: a 16-bit `c.li a0, 5` and a `c.jr ra`.
    for (code, a0) in [(words(&[addi(A0, 0, 2), RET]), 2), (vec![0x15, 0x45, 0x82, 0x80], 5)] {
        ram.poke(BASE, &code);
        cpu.set_pc(BASE);
        assert_eq!(run_cached(&mut cpu, &mut ram, &mut cache, 100), Event::Outside { target: 0x10 });
        assert_eq!(cpu.x(A0), a0);
    }
}

#[test]
fn a_block_whose_page_is_no_longer_executable_faults_where_run_would() {
    let program = words(&[addi(A0, 0, 1), addi(A1, 0, 2), addi(A2, 0, 3), RET]);
    let (mut cpu, mut ram) = machine(&program);
    let mut cache = DecodeCache::new();
    cpu.set_x(RA, 0x10);
    assert_eq!(run_cached(&mut cpu, &mut ram, &mut cache, 100), Event::Outside { target: 0x10 });

    // The cached block is not looked up without its bytes: the third instruction is the first
    // that cannot be fetched now, and nothing after the second has run.
    ram.exec = BASE..BASE + 8;
    let mut plain_cpu = cpu.clone();
    cpu.set_pc(BASE);
    plain_cpu.set_pc(BASE);
    cpu.set_x(A2, 0);
    plain_cpu.set_x(A2, 0);
    let event = run_cached(&mut cpu, &mut ram, &mut cache, 100);
    assert_eq!(event, Event::Fault(Fault::Fetch { addr: BASE + 8 }));
    assert_eq!(run(&mut plain_cpu, &mut ram, 100), event);
    assert_eq!(cpu, plain_cpu);
    assert_eq!((cpu.pc(), cpu.x(A2)), (BASE + 8, 0));
}

#[test]
fn the_budget_ends_a_block_where_it_ends_run() {
    let program = words(&[addi(A0, A0, 1), addi(A0, A0, 1), addi(A0, A0, 1), jal(0, -12)]);
    for budget in 1..9 {
        let (event, cpu, ..) = both_ways(&program, budget, 20);
        assert_eq!((event, cpu.instret()), (Event::Budget, 20 * budget), "budget {budget}");
    }
}

#[test]
fn fence_i_drops_the_cache_and_invalidate_drops_what_it_covers() {
    // Two blocks, one at BASE and one at BASE + 0x100, each ending in a jump to the other's
    // start or to the sentinel.
    let mut program = words(&[addi(A0, A0, 1), jal(0, 0x100 - 4)]);
    program.resize(0x100, 0);
    program.extend(words(&[addi(A1, A1, 1), RET]));
    let (mut cpu, mut ram) = machine(&program);
    let mut cache = DecodeCache::new();
    cpu.set_x(RA, 0x10);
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

    let (mut cpu, mut ram) = machine(&words(&[addi(A0, 0, 1), FENCE_I, addi(A0, A0, 1), EBREAK]));
    assert_eq!(run_cached(&mut cpu, &mut ram, &mut cache, 100), Event::Ebreak);
    assert_eq!(cpu.x(A0), 2);
    // Everything up to `fence.i` was dropped with it; only the block after it is left.
    assert_eq!(cache.blocks(), 1);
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

    fn reg(&mut self) -> u8 {
        [5, 6, 7, 9, 10, 11][self.below(6) as usize]
    }
}

/// A program of random instructions that compute, branch both ways, call, load, store and
/// do atomics at `s0` (which holds `BASE`, so also over the program itself), mixed with
/// compressed ones and `fence.i`.
fn random_program(rng: &mut Rng) -> Vec<u8> {
    let mut out = words(&[lui(S0, (BASE >> 12) as u32)]);
    for _ in 0..40 {
        let (rd, rs1, rs2) = (rng.reg(), rng.reg(), rng.reg());
        let imm = rng.below(64) as i32 - 32;
        let offset = (rng.below(24) as i32 - 12) * 2;
        let data = (rng.below(48) * 4) as i32;
        let word = match rng.below(20) {
            0 => addi(rd, rs1, imm),
            1 => add(rd, rs1, rs2),
            2 => mul(rd, rs1, rs2),
            3 => beq(rs1, rs2, if offset == 0 { 4 } else { offset }),
            4 => bne(rs1, rs2, if offset == 0 { 4 } else { offset }),
            5 => blt(rs1, rs2, if offset == 0 { 4 } else { offset }),
            6 => jal(if rng.below(2) == 0 { 0 } else { RA }, if offset == 0 { 2 } else { offset }),
            7 => ld(rd, S0, data & !7),
            8 => sd(rs2, S0, data & !7),
            9 => sw(rs2, S0, data),
            10 => amo(AMOADD, false, rd, S0, rs2),
            11 => FENCE_I,
            12 => {
                // c.addi rd, imm
                let c = 0x0001 | u16::from(rd) << 7 | ((imm as u16) & 0x1f) << 2 | ((imm as u16) >> 5 & 1) << 12;
                out.extend(c.to_le_bytes());
                continue;
            }
            13 => {
                // c.nop
                out.extend([0x01, 0x00]);
                continue;
            }
            14 => jalr(0, RA, 0),
            _ => addi(rd, 0, imm),
        };
        out.extend(word.to_le_bytes());
    }
    out.extend(EBREAK.to_le_bytes());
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
            // Mostly a jump below `BASE`, sometimes the `ebreak` at the end.
            _ => 2,
        };
        stopped[kind] += 1;
    }
    // Many programs end in each way, so the comparison covers each.
    assert!(stopped.iter().all(|&n| n > 300), "{stopped:?}");
}
