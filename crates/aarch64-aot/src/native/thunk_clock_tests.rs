//! Executor tests for the syscall helper's lock-free `clock_gettime` fast path (`thunk_clock`).
#![allow(clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use wasmos_aarch64::decode::SP as SP_REG;
use wasmos_abi::syscalls::nr;

use super::tests::{
    engine, host, regs, run, slot_at, vm, End, Memory, Thread, GUEST_FPCR, HOST, HOST_FPCR, MEMORY,
    STACK, VMCTX,
};
use super::{helper, FRAME};
use crate::native::buffer::{Callee, Helper};
use crate::native::plan::{Home, Regs};
use crate::native::slot;

/// Sets guest register `reg` in own-code state (`cpu` / frame `slot::GUEST`) to `val`.
fn set_guest_x(regs: &Regs, frame: u64, cpu: &mut wasmos_aarch64::Cpu, mem: &mut Memory, reg: u8, val: u64) {
    match regs.home(reg) {
        Home::Reg(h) => cpu.set_x(h, val),
        Home::Frame(n) => mem.write(slot_at(frame, slot::GUEST + n), val),
        Home::Base(h) => cpu.set_x(h, MEMORY + (val & HOST.space())),
        Home::Stack(h) => cpu.set_x(h, MEMORY + val),
    }
}

/// Reads guest register `reg` from own-code state (`cpu` / frame `slot::GUEST`).
fn get_guest_x(regs: &Regs, frame: u64, cpu: &wasmos_aarch64::Cpu, mem: &Memory, reg: u8) -> u64 {
    match regs.home(reg) {
        Home::Reg(h) => cpu.x(h),
        Home::Frame(n) => mem.read(slot_at(frame, slot::GUEST + n)),
        Home::Base(h) => cpu.x(h) - MEMORY,
        Home::Stack(h) => cpu.x(h) - MEMORY,
    }
}

/// Clobbers every AAPCS64 caller-saved register (`x0..x17`, `x30`, `v0..v31`, `NZCV`) to prove
/// the fast path restores all of them intact.
fn clobber_caller_saved(cpu: &mut wasmos_aarch64::Cpu) {
    for r in (0..18_u8).chain([30]) {
        cpu.set_x(r, 0xbad0_0000_0000_0000 | u64::from(r));
    }
    for v in 0..32_u8 {
        cpu.vregs_mut().set(v, 0xdead_beef_cafe_babe_0000_0000_0000_0000 | u128::from(v));
    }
    cpu.set_nzcv(0);
}

#[test]
fn fast_clock_gettime_preserves_all_guest_state_across_plans_and_clock_ids() {
    let vm = vm();
    let frame_regs = {
        // Assign x0, x1, x8 low counts so all three land in Home::Frame.
        let mut counts = [1000_u64; 31];
        counts[0] = 1;
        counts[1] = 2;
        counts[8] = 3;
        let r = Regs::assign(&counts);
        assert!(matches!(r.home(0), Home::Frame(_)) && matches!(r.home(1), Home::Frame(_)) && matches!(r.home(8), Home::Frame(_)));
        r
    };
    let plans = [
        ("default", regs()),
        ("with_base_28", Regs::assign_with_base(&std::array::from_fn(|reg| 1000 - reg as u64), Some(28))),
        ("with_base_1", Regs::assign_with_base(&std::array::from_fn(|reg| 1000 - reg as u64), Some(1))),
        ("linked", Regs::linked()),
        ("frame_args", frame_regs),
    ];
    let fast_clocks: &[(u64, u64)] = &[
        (0, 0),
        (1, 1),
        (4, 4),
        (5, 5),
        (6, 6),
        (7, 7),
        (8, 8),
        (9, 9),
        (11, 11),
        // Upper 32 bits in x0 must be ignored when checking and passing 32-bit `clk_id`.
        (0x1234_5678_0000_0001, 1),
    ];

    for (name, plan) in plans {
        let blob = helper(&plan, &vm, HOST, Helper::Syscall).unwrap_or_else(|| panic!("no thunk for {name}"));
        for &(raw_x0, expected_clk) in fast_clocks {
            let (mut cpu, mut memory) = (host(), engine(&vm));
            let before = Thread(7);
            let frame = STACK - 16;
            let stack = frame - u64::from(FRAME) - 32;
            let pc = 0x40_1234;
            let tp_ptr = 0x0010_2340;
            let ret_val = if expected_clk == 11 { (-14_i64).cast_unsigned() } else { 0 };

            cpu.set_x(29, frame);
            cpu.set_x(SP_REG, stack);
            cpu.set_fpcr(GUEST_FPCR);
            memory.write(slot_at(frame, slot::VMCTX), VMCTX);
            memory.write(slot_at(frame, slot::MEM), MEMORY);
            memory.write(slot_at(frame, slot::HOST_FPCR), HOST_FPCR);
            cpu.set_x(plan.mem, MEMORY);
            before.to_code(&plan, frame, &mut cpu, &mut memory);
            set_guest_x(&plan, frame, &mut cpu, &mut memory, 8, u64::from(nr::CLOCK_GETTIME));
            set_guest_x(&plan, frame, &mut cpu, &mut memory, 0, raw_x0);
            set_guest_x(&plan, frame, &mut cpu, &mut memory, 1, tp_ptr);
            cpu.set_x(plan.t0, pc);

            let saved_x: [u64; 31] = std::array::from_fn(|r| get_guest_x(&plan, frame, &cpu, &memory, r as u8));
            let saved_sp = get_guest_x(&plan, frame, &cpu, &memory, SP_REG);
            let saved_v: [u128; 32] = std::array::from_fn(|v| cpu.vregs().get(v as u8));
            let saved_nzcv = cpu.nzcv();

            let mut calls = 0;
            let end = run(&blob, &mut cpu, &mut memory, |callee, cpu, _memory| {
                calls += 1;
                assert_eq!(callee, Callee::ClockGettime, "{name} clk={raw_x0:#x}");
                assert_eq!((cpu.x(2), cpu.x(3), cpu.x(4), cpu.x(5)), (VMCTX, VMCTX, expected_clk, tp_ptr), "{name}");
                assert_eq!(cpu.fpcr(), GUEST_FPCR, "{name}");
                clobber_caller_saved(cpu);
                cpu.set_x(2, ret_val);
                true
            });
            assert_eq!((end, calls), (End::Returned, 1), "{name} clk={raw_x0:#x}");
            assert_eq!(get_guest_x(&plan, frame, &cpu, &memory, 0), ret_val, "{name}");
            for r in 1..31_u8 {
                assert_eq!(get_guest_x(&plan, frame, &cpu, &memory, r), saved_x[usize::from(r)], "{name} x{r}");
            }
            assert_eq!(get_guest_x(&plan, frame, &cpu, &memory, SP_REG), saved_sp, "{name} sp");
            for v in 0..32_u8 {
                assert_eq!(cpu.vregs().get(v), saved_v[usize::from(v)], "{name} v{v}");
            }
            assert_eq!(cpu.nzcv(), saved_nzcv, "{name} nzcv");
            assert_eq!(cpu.fpcr(), GUEST_FPCR, "{name} fpcr");
            assert_eq!((cpu.x(plan.t0), cpu.x(SP_REG), cpu.x(29), cpu.x(plan.mem)), (pc + 4, stack, frame, MEMORY), "{name}");
        }
    }
}

#[test]
fn non_clock_and_cpu_clock_syscalls_fall_back_to_regular_syscall_helper() {
    let (plan, vm) = (regs(), vm());
    let blob = helper(&plan, &vm, HOST, Helper::Syscall).unwrap_or_else(|| panic!("no thunk"));
    let slow_cases: &[(u64, u64)] = &[
        (u64::from(nr::GETPID), 1),
        (u64::from(nr::WRITE), 0),
        (u64::from(nr::CLOCK_GETTIME) - 1, 1),
        (u64::from(nr::CLOCK_GETTIME) + 1, 1),
        (u64::from(nr::CLOCK_GETTIME), 2),                 // CLOCK_PROCESS_CPUTIME_ID
        (u64::from(nr::CLOCK_GETTIME), 3),                 // CLOCK_THREAD_CPUTIME_ID
        (u64::from(nr::CLOCK_GETTIME), 10),                // invalid
        (u64::from(nr::CLOCK_GETTIME), 12),                // invalid
        (u64::from(nr::CLOCK_GETTIME), 16),                // >= 16
        (u64::from(nr::CLOCK_GETTIME), (-1_i64).cast_unsigned()),
        (u64::from(nr::CLOCK_GETTIME), 0x0000_0001_0000_0002),
    ];

    for &(sys_nr, clk_id) in slow_cases {
        let (mut cpu, mut memory) = (host(), engine(&vm));
        let before = Thread(3);
        let frame = STACK - 16;
        let stack = frame - u64::from(FRAME) - 32;
        cpu.set_x(29, frame);
        cpu.set_x(SP_REG, stack);
        cpu.set_fpcr(GUEST_FPCR);
        memory.write(slot_at(frame, slot::VMCTX), VMCTX);
        memory.write(slot_at(frame, slot::MEM), MEMORY);
        memory.write(slot_at(frame, slot::HOST_FPCR), HOST_FPCR);
        cpu.set_x(plan.mem, MEMORY);
        before.to_code(&plan, frame, &mut cpu, &mut memory);
        set_guest_x(&plan, frame, &mut cpu, &mut memory, 8, sys_nr);
        set_guest_x(&plan, frame, &mut cpu, &mut memory, 0, clk_id);
        cpu.set_x(plan.t0, 0x40_1000);

        let mut called_slow = false;
        let end = run(&blob, &mut cpu, &mut memory, |callee, cpu, _memory| {
            assert_eq!(callee, Callee::Compiled(Helper::Syscall), "nr={sys_nr} clk={clk_id:#x}");
            assert_eq!((cpu.x(2), cpu.x(3), cpu.x(4), cpu.fpcr()), (VMCTX, VMCTX, 0x40_1000, GUEST_FPCR));
            assert_eq!(cpu.x(SP_REG), stack - 16);
            called_slow = true;
            cpu.set_x(2, 0x40_1004);
            true
        });
        assert_eq!(end, End::Returned);
        assert!(called_slow, "expected slow helper for nr={sys_nr} clk={clk_id:#x}");
        assert_eq!(cpu.x(plan.t0), 0x40_1004);
    }
}
