//! Fuzz target comparing `wasmos_rv64::run_cached` against `wasmos_rv64::run` (`docs/arch.md` §8.8).
//!
//! Covers two complementary modes:
//! 1. **Raw & external-mutation mode:** arbitrary fuzzer bytes placed at direct-mapped slot-
//!    colliding addresses (`BASE` and `BASE + 0x1000`), interleaved with random budgets,
//!    external code overwrites (with and without `DecodeCache::invalidate`), permission-range
//!    changes, `invalidate`, and `clear`.
//! 2. **Structured self-modifying RV64IMAFDCV mode:** generated programs (expanding the idea
//!    in `crates/rv64/tests/interp_cache.rs`) where scalar, FP, atomic, compressed, and RVV
//!    store instructions rewrite upcoming/current block bytes at `s0 = BASE`, mixed with
//!    branches, calls, `fence.i`, and counter/FP CSRs.

use wasmos_rv64::{run, run_cached, Cpu, DecodeCache, Event};

use crate::bus::{arbitrary_cpu, FuzzBus, MEM_SIZE};
use crate::{check, Cursor};

const BASE: u64 = 0x0100_0000;
/// `DecodeCache` has 2048 slots indexed by `(pc >> 1) & 2047`, so `BASE` and `BASE + 0x1000`
/// map to the exact same slot (`SLOTS * 2 == 4096`).
const ALIAS_OFFSET: usize = 0x1000;
const S0: u8 = 8;

pub fn fuzz_run_vs_cached(data: &[u8]) {
    let mut cur = Cursor::new(data);
    if cur.u8() & 1 == 0 {
        fuzz_raw_and_mutations(&mut cur);
    } else {
        fuzz_structured_smc(&mut cur);
    }
}

fn assert_step_identical(
    plain_cpu: &mut Cpu,
    plain_bus: &mut FuzzBus,
    cached_cpu: &mut Cpu,
    cached_bus: &mut FuzzBus,
    cache: &mut DecodeCache,
    budget: u64,
) -> Event {
    let ev_plain = run(plain_cpu, plain_bus, budget);
    let ev_cached = run_cached(cached_cpu, cached_bus, cache, budget);
    check(ev_cached == ev_plain, "run_cached returned a different Event than run");
    check(cached_cpu == plain_cpu, "run_cached left different Cpu state than run");
    check(
        cached_bus.trace_hash() == plain_bus.trace_hash(),
        "run_cached performed a different load/store/amo/time bus sequence than run",
    );
    check(
        cached_bus.bytes() == plain_bus.bytes(),
        "run_cached left different guest memory contents than run",
    );
    ev_plain
}

fn fuzz_raw_and_mutations(cur: &mut Cursor<'_>) {
    let code_base = if cur.u8() & 3 == 0 { 0 } else { BASE };
    let start_pc = BASE.saturating_add(u64::from(cur.u8() & 0xfe));
    let tick = u64::from(cur.u8() & 7);
    let contend = cur.u8() & 3;

    let mut plain_bus = FuzzBus::new(BASE, MEM_SIZE, cur.u64(), tick, contend);
    let mut plain_cpu = arbitrary_cpu(cur, code_base, start_pc);
    plain_cpu.set_x(S0, BASE);
    plain_cpu.set_x(2, BASE.saturating_add(0x1800));

    let mut block_a = [0_u8; 192];
    let mut block_b = [0_u8; 192];
    cur.fill(&mut block_a);
    cur.fill(&mut block_b);
    plain_bus.poke_offset(0, &block_a);
    plain_bus.poke_offset(ALIAS_OFFSET, &block_b);

    let mut cached_cpu = plain_cpu.clone();
    let mut cached_bus = plain_bus.clone();
    let mut cache = DecodeCache::new();

    for _ in 0..16 {
        match cur.u8() & 7 {
            0..=4 => {
                let budget = u64::from(cur.u8() & 31);
                let ev = assert_step_identical(
                    &mut plain_cpu,
                    &mut plain_bus,
                    &mut cached_cpu,
                    &mut cached_bus,
                    &mut cache,
                    budget,
                );
                if ev != Event::Budget {
                    // Re-point PC to either `BASE` or the slot-colliding `BASE + 0x1000`.
                    let alias = if cur.u8() & 1 == 0 { 0_u64 } else { ALIAS_OFFSET as u64 };
                    let next_pc = BASE.saturating_add(alias).saturating_add(u64::from(cur.u8() & 0x7e));
                    plain_cpu.set_pc(next_pc);
                    cached_cpu.set_pc(next_pc);
                }
            }
            5 => {
                // External code mutation, intentionally skipping `cache.invalidate` half the
                // time so self-validation on block entry is exercised directly.
                let use_alias = cur.u8() & 1 != 0;
                let base_off = if use_alias { ALIAS_OFFSET } else { 0 };
                let sub_off = usize::from(cur.u8() & 0x7f);
                let mut patch = [0_u8; 16];
                cur.fill(&mut patch);
                let off = base_off.saturating_add(sub_off);
                plain_bus.poke_offset(off, &patch);
                cached_bus.poke_offset(off, &patch);
                if cur.u8() & 1 != 0 {
                    cache.invalidate(
                        BASE.saturating_add(u64::try_from(off).unwrap_or(0)),
                        u64::try_from(patch.len()).unwrap_or(16),
                    );
                }
            }
            6 => {
                // Mutate exec/read/write permission subranges identically on both buses.
                let (lo, hi) = (cur.u16(), cur.u16());
                match cur.u8() % 3 {
                    0 => {
                        let r = FuzzBus::set_subrange(BASE, MEM_SIZE, lo, hi);
                        plain_bus.exec = r.clone();
                        cached_bus.exec = r;
                    }
                    1 => {
                        let r = FuzzBus::set_subrange(BASE, MEM_SIZE, lo, hi);
                        plain_bus.read = r.clone();
                        cached_bus.read = r;
                    }
                    _ => {
                        let r = FuzzBus::set_subrange(BASE, MEM_SIZE, lo, hi);
                        plain_bus.write = r.clone();
                        cached_bus.write = r;
                    }
                }
            }
            _ => {
                if cur.u8() & 1 == 0 {
                    cache.clear();
                } else {
                    let off = u64::from(cur.u16() & 0x1fff);
                    let len = u64::from(cur.u8()).saturating_add(1);
                    cache.invalidate(BASE.saturating_add(off), len);
                }
            }
        }
    }
}

fn fuzz_structured_smc(cur: &mut Cursor<'_>) {
    let tick = u64::from(cur.u8() & 3);
    let mut plain_bus = FuzzBus::new(BASE, MEM_SIZE, cur.u64(), tick, cur.u8() & 1);
    let mut plain_cpu = Cpu::new(BASE);
    plain_cpu.set_pc(BASE);
    plain_cpu.set_x(2, BASE.saturating_add(0x1800));
    plain_cpu.set_x(1, 0x10);
    for r in [5_u8, 6, 7, 9, 10, 11] {
        plain_cpu.set_x(r, cur.u64());
        plain_cpu.set_f(r, cur.u64());
    }

    let prog = build_smc_program(cur);
    plain_bus.poke_offset(0, &prog);
    // Also place a small trampoline at `BASE + 0x1000` (same cache slot as `BASE`) that jumps
    // back into `BASE + 8` so direct-mapped slot eviction happens mid-program too.
    let tramp = [
        encode_i(0x13, 0, 10, 10, 3).to_le_bytes(),
        encode_j(0, -0x0ff8).to_le_bytes(),
    ];
    if let (Some(w0), Some(w1)) = (tramp.first(), tramp.get(1)) {
        plain_bus.poke_offset(ALIAS_OFFSET, w0);
        plain_bus.poke_offset(ALIAS_OFFSET.saturating_add(4), w1);
    }

    let mut cached_cpu = plain_cpu.clone();
    let mut cached_bus = plain_bus.clone();
    let mut cache = DecodeCache::new();

    for step in 0_u8..32 {
        let budget = u64::from((cur.u8() & 31).saturating_add(1));
        let ev = assert_step_identical(
            &mut plain_cpu,
            &mut plain_bus,
            &mut cached_cpu,
            &mut cached_bus,
            &mut cache,
            budget,
        );
        if step & 7 == 7 && cur.u8() & 1 != 0 {
            // Periodically shrink or restore `exec` or `write` mid-run.
            let r = FuzzBus::set_subrange(BASE, MEM_SIZE, cur.u16(), cur.u16());
            plain_bus.exec = r.clone();
            cached_bus.exec = r;
        }
        if ev != Event::Budget {
            break;
        }
    }
}

fn pick_reg(b: u8) -> u8 {
    const REGS: [u8; 8] = [5, 6, 7, 9, 10, 11, 12, 13];
    REGS.get(usize::from(b & 7)).copied().unwrap_or(10)
}

fn build_smc_program(cur: &mut Cursor<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(224);
    // `lui s0, BASE >> 12` (`s0` points at the start of the program itself) and
    // `vsetivli t0, 4, e32, m1, ta, ma` so RVV instructions & vector stores over code execute.
    out.extend_from_slice(&encode_u(0x37, S0, (BASE >> 12) as u32).to_le_bytes());
    let vsetivli: u32 = (1 << 31) | (1 << 30) | (0xc8 << 20) | (4 << 15) | (7 << 12) | (5 << 7) | 0x57;
    out.extend_from_slice(&vsetivli.to_le_bytes());

    let count = usize::from((cur.u8() & 31).saturating_add(16));
    for _ in 0..count {
        let rd = pick_reg(cur.u8());
        let rs1 = pick_reg(cur.u8());
        let rs2 = pick_reg(cur.u8());
        let imm = i32::from(cur.u8() as i8);
        let branch_off = {
            let raw = (i32::from(cur.u8() & 31).wrapping_sub(15)).wrapping_mul(2);
            if raw == 0 { 4 } else { raw }
        };
        // Byte/word/dword offsets inside the program (`0..192`) so stores rewrite code bytes!
        let byte_off = i32::from(cur.u8() % 192);
        let word_off = byte_off & !3;
        let dword_off = byte_off & !7;

        let choice = cur.u8() % 26;
        let word: u32 = match choice {
            0 => encode_i(0x13, 0, rd, rs1, imm),                          // addi
            1 => encode_r(0x33, 0, 0, rd, rs1, rs2),                       // add
            2 => encode_r(0x33, 0, 1, rd, rs1, rs2),                       // mul
            3 => encode_r(0x33, 4, 1, rd, rs1, rs2),                       // div
            4 => encode_b(0, rs1, rs2, branch_off),                        // beq
            5 => encode_b(1, rs1, rs2, branch_off),                        // bne
            6 => encode_b(4, rs1, rs2, branch_off),                        // blt
            7 => encode_j(if imm & 1 == 0 { 0 } else { 1 }, branch_off),   // jal
            8 => encode_j(0, ALIAS_OFFSET as i32),                         // jal to colliding slot
            9 => encode_i(0x03, 2, rd, S0, word_off),                      // lw from code
            10 => encode_s(0x23, 0, S0, rs2, byte_off),                    // sb into code!
            11 => encode_s(0x23, 1, S0, rs2, byte_off & !1),               // sh into code!
            12 => encode_s(0x23, 2, S0, rs2, word_off),                    // sw into code!
            13 => encode_s(0x23, 3, S0, rs2, dword_off),                   // sd into code!
            14 => encode_s(0x27, 2, S0, rs2, word_off),                    // fsw into code!
            15 => encode_s(0x27, 3, S0, rs2, dword_off),                   // fsd into code!
            16 => encode_r(0x2f, 2, 0x02 << 2, rd, S0, 0),                 // lr.w (s0)
            17 => encode_r(0x2f, 2, 0x03 << 2, rd, S0, rs2),               // sc.w (s0)
            18 => encode_r(0x2f, 2, 0x00, rd, S0, rs2),                    // amoadd.w (s0)
            19 => encode_r(0x2f, 3, 0x01 << 2, rd, S0, rs2),               // amoswap.d (s0)
            20 => 0x0204_6027 | (u32::from(rd & 7) << 7),                  // vse32.v vd, (s0) into code!
            21 => 0x5008_a157,                                             // vid.v v2
            22 => 0x0000_100f,                                             // fence.i
            23 => (0xc01 << 20) | (2 << 12) | (u32::from(rd) << 7) | 0x73, // rdtime rd
            24 => {
                // Compressed `c.addi rd, nzimm` or `c.sw rs2', uimm(s0)` (shifts alignment by 2B!).
                let c: u16 = if imm & 1 == 0 {
                    0x0001
                        | (u16::from(rd) << 7)
                        | (((imm as u16) & 0x1f) << 2)
                        | ((((imm as u16) >> 5) & 1) << 12)
                } else {
                    let r_prime = (rs2 & 7) | 8;
                    let uoff = (byte_off as u16) & 0x7c;
                    0xc000
                        | (((uoff >> 3) & 7) << 10)
                        | (u16::from(S0 & 7) << 7)
                        | (((uoff >> 2) & 1) << 6)
                        | (((uoff >> 6) & 1) << 5)
                        | (u16::from(r_prime & 7) << 2)
                };
                out.extend_from_slice(&c.to_le_bytes());
                continue;
            }
            _ => encode_i(0x67, 0, 0, 1, 0),                               // ret (`jalr x0, 0(ra)`)
        };
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.extend_from_slice(&0x0010_0073_u32.to_le_bytes()); // ebreak
    out
}

fn encode_r(op: u32, f3: u32, f7: u32, rd: u8, rs1: u8, rs2: u8) -> u32 {
    (f7 << 25) | (u32::from(rs2) << 20) | (u32::from(rs1) << 15) | (f3 << 12) | (u32::from(rd) << 7) | op
}

fn encode_i(op: u32, f3: u32, rd: u8, rs1: u8, imm: i32) -> u32 {
    (((imm as u32) & 0xfff) << 20) | (u32::from(rs1) << 15) | (f3 << 12) | (u32::from(rd) << 7) | op
}

fn encode_s(op: u32, f3: u32, rs1: u8, rs2: u8, imm: i32) -> u32 {
    let u = imm as u32;
    (((u >> 5) & 0x7f) << 25) | (u32::from(rs2) << 20) | (u32::from(rs1) << 15) | (f3 << 12) | ((u & 31) << 7) | op
}

fn encode_b(f3: u32, rs1: u8, rs2: u8, off: i32) -> u32 {
    let u = off as u32;
    (((u >> 12) & 1) << 31)
        | (((u >> 5) & 0x3f) << 25)
        | (u32::from(rs2) << 20)
        | (u32::from(rs1) << 15)
        | (f3 << 12)
        | (((u >> 1) & 0xf) << 8)
        | (((u >> 11) & 1) << 7)
        | 0x63
}

fn encode_u(op: u32, rd: u8, imm20: u32) -> u32 {
    ((imm20 & 0xf_ffff) << 12) | (u32::from(rd) << 7) | op
}

fn encode_j(rd: u8, off: i32) -> u32 {
    let u = off as u32;
    (((u >> 20) & 1) << 31)
        | (((u >> 1) & 0x3ff) << 21)
        | (((u >> 11) & 1) << 20)
        | (((u >> 12) & 0xff) << 12)
        | (u32::from(rd) << 7)
        | 0x6f
}
