//! Fuzz target for `wasmos_rv64::run` architectural & fault invariants.

use wasmos_rv64::vector::Vregs;
use wasmos_rv64::{run, Cpu, Event, Fault};

use crate::bus::{arbitrary_cpu, FuzzBus, MEM_SIZE};
use crate::{check, Cursor};

const BASES: [u64; 4] = [
    0x0000_0000,
    0x0100_0000,
    0x7fff_ffff_0000,
    u64::MAX.saturating_sub(0x4000) & !0xfff,
];

pub fn fuzz_execute(data: &[u8]) {
    let mut cur = Cursor::new(data);
    let base_idx = usize::from(cur.u8() & 3);
    let base = BASES.get(base_idx).copied().unwrap_or(0x0100_0000);
    let code_base = if cur.u8() & 3 == 0 { 0 } else { base };
    let pc_off = u64::from(cur.u16() & 0x0ffe);
    let start_pc = base.saturating_add(pc_off);

    let tick = u64::from(cur.u8() & 15);
    let contend = cur.u8() & 3;
    let mut bus = FuzzBus::new(base, MEM_SIZE, cur.u64(), tick, contend);

    // Optionally restrict exec/read/write subranges so permission faults trigger on boundaries.
    let perm_flags = cur.u8();
    if perm_flags & 1 != 0 {
        bus.exec = FuzzBus::set_subrange(base, MEM_SIZE, cur.u16(), cur.u16());
    }
    if perm_flags & 2 != 0 {
        bus.read = FuzzBus::set_subrange(base, MEM_SIZE, cur.u16(), cur.u16());
    }
    if perm_flags & 4 != 0 {
        bus.write = FuzzBus::set_subrange(base, MEM_SIZE, cur.u16(), cur.u16());
    }

    let mut cpu = arbitrary_cpu(&mut cur, code_base, start_pc);

    // Point `sp` and a couple of base registers inside `bus` often so loads/stores/atomics
    // hit mapped memory as well as unmapped addresses.
    let anchor_mask = cur.u8();
    if anchor_mask & 1 != 0 {
        cpu.set_x(2, base.saturating_add(0x1800));
    }
    if anchor_mask & 2 != 0 {
        cpu.set_x(8, base.saturating_add(u64::from(cur.u16() & 0x1ff8)));
    }
    if anchor_mask & 4 != 0 {
        cpu.set_x(10, base.saturating_add(u64::from(cur.u16() & 0x1ffc)));
    }

    // Fill memory around `start_pc` and scratch area with remaining fuzzer bytes.
    let mut code = vec![0_u8; 512];
    cur.fill(&mut code);
    let code_off = usize::try_from(pc_off).unwrap_or(0);
    bus.poke_offset(code_off, &code);
    let mut scratch = [0_u8; 128];
    cur.fill(&mut scratch);
    bus.poke_offset(0x1800, &scratch);

    // 1. Verify `budget == 0` invariance.
    verify_zero_budget(&cpu, &bus);

    // 2. Execute 12 single-step rounds checking precise fault/trap invariants, followed by
    //    multi-step budgeted runs.
    for _ in 0..12 {
        let stop = single_step_and_check(&mut cpu, &mut bus);
        if stop {
            // Nudge PC back into the code window once or twice so one input tests more code.
            if cur.u8() & 1 == 0 {
                let next_off = u64::from(cur.u16() & 0x0ffe);
                cpu.set_pc(base.saturating_add(next_off));
            } else {
                break;
            }
        }
    }

    for _ in 0..4 {
        let budget = u64::from((cur.u8() & 63).saturating_add(1));
        let before_instret = cpu.instret();
        let ev = run(&mut cpu, &mut bus, budget);
        verify_cpu_invariants(&cpu);
        let retired = cpu.instret().wrapping_sub(before_instret);
        check(retired <= budget, "run retired more instructions than budget");
        if let Event::Outside { target } = ev {
            check(target < cpu.code_base() && cpu.pc() == target, "Outside target mismatch");
            break;
        }
        if ev != Event::Budget {
            break;
        }
    }
}

fn verify_zero_budget(cpu: &Cpu, bus: &FuzzBus) {
    let mut c = cpu.clone();
    let mut b = bus.clone();
    let ev = run(&mut c, &mut b, 0);
    if cpu.pc() < cpu.code_base() {
        check(ev == Event::Outside { target: cpu.pc() }, "pc < code_base must return Outside");
    } else {
        check(ev == Event::Budget, "budget 0 at pc >= code_base must return Budget");
    }
    check(c.instret() == cpu.instret(), "budget 0 must not retire instructions");
    check(b.bytes() == bus.bytes(), "budget 0 must not mutate memory");
    check(b.trace_hash() == bus.trace_hash(), "budget 0 must not access bus");
}

/// Runs one instruction (`budget = 1`), checks architectural & fault invariants, and returns
/// `true` if execution hit a non-`Budget` event.
fn single_step_and_check(cpu: &mut Cpu, bus: &mut FuzzBus) -> bool {
    let before_cpu = cpu.clone();
    let before_mem = bus.bytes().to_vec();
    let ev = run(cpu, bus, 1);
    verify_cpu_invariants(cpu);

    match ev {
        Event::Budget => {
            check(
                cpu.instret() == before_cpu.instret().wrapping_add(1),
                "Budget on step=1 must retire 1 instruction",
            );
            false
        }
        Event::Ecall => {
            check(
                cpu.instret() == before_cpu.instret().wrapping_add(1),
                "Ecall must retire 1 instruction",
            );
            true
        }
        Event::Ebreak => {
            check(cpu.pc() == before_cpu.pc(), "Ebreak must keep pc at ebreak");
            check(cpu.instret() == before_cpu.instret(), "Ebreak must not increment instret");
            check(bus.bytes() == before_mem.as_slice(), "Ebreak must not modify memory");
            check_gpr_fpr_unchanged(&before_cpu, cpu, "Ebreak");
            true
        }
        Event::Outside { target } => {
            check(target < cpu.code_base(), "Outside target must be < code_base");
            check(cpu.pc() == target, "Outside must leave pc == target");
            if before_cpu.pc() < cpu.code_base() {
                check(target == before_cpu.pc(), "Outside before fetch must report pre-step pc");
                check(cpu.instret() == before_cpu.instret(), "Outside before fetch must not retire");
                check(bus.bytes() == before_mem.as_slice(), "Outside before fetch must not store");
            } else {
                check(
                    cpu.instret() == before_cpu.instret().wrapping_add(1),
                    "Outside after control transfer on step=1 must retire 1 instruction",
                );
            }
            true
        }
        // Only `run_profiled`, which counts what it runs, reports a block as hot.
        Event::Hot => {
            check(false, "run must not report a hot block");
            true
        }
        Event::Fault(fault) => {
            check(cpu.pc() == before_cpu.pc(), "Fault must leave pc at faulting instruction");
            check(cpu.instret() == before_cpu.instret(), "Fault must not increment instret");
            match fault {
                Fault::Fetch { .. } | Fault::Illegal | Fault::Misaligned { .. } => {
                    check(
                        bus.bytes() == before_mem.as_slice(),
                        "Fetch/Illegal/Misaligned fault must not modify memory",
                    );
                    check_gpr_fpr_unchanged(&before_cpu, cpu, "Fetch/Illegal/Misaligned");
                    check(
                        cpu.vregs() == before_cpu.vregs(),
                        "Fetch/Illegal/Misaligned fault must not modify Vregs",
                    );
                }
                Fault::Load { .. } => {
                    check(bus.bytes() == before_mem.as_slice(), "Load fault must not modify memory");
                    check_gpr_fpr_unchanged(&before_cpu, cpu, "Load");
                    check(cpu.vregs() == before_cpu.vregs(), "Load fault must not modify Vregs");
                }
                Fault::Store { .. } => {
                    // Scalar/vector stores never modify scalar GPRs or FPRs on a store fault;
                    // strided/indexed/masked vector stores may advance `vstart` for elements
                    // stored prior to the faulting element (`vector/mod.rs` line 15).
                    check_gpr_fpr_unchanged(&before_cpu, cpu, "Store");
                }
            }
            true
        }
    }
}

fn verify_cpu_invariants(cpu: &Cpu) {
    check(cpu.x(0) == 0, "x0 must always read as 0");
    check(cpu.fcsr() <= 0xff, "fcsr bits above 0xff must stay zero");
    let v = cpu.vregs();
    check(
        Vregs::from_bytes(&v.to_bytes()) == *v,
        "Cpu::vregs must stay in a canonical state accepted by Vregs::from_bytes",
    );
}

fn check_gpr_fpr_unchanged(before: &Cpu, after: &Cpu, ctx: &str) {
    for r in 0_u8..32 {
        check(before.x(r) == after.x(r), ctx);
        check(before.f(r) == after.f(r), ctx);
    }
    check(before.fcsr() == after.fcsr(), ctx);
}
