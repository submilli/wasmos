//! Positive and negative mutation tests for the independent thunk verifier (`thunks`).
#![allow(clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use wasmos_aarch64::decode::{decode_word, Op};
use wasmos_aarch64::encode::asm;

use super::{verify_tail_stub, verify_thunk, Owned, ThunkKind, ThunkVm, Why};
use crate::lower::Layout;
use crate::native::buffer::{Blob, Callee, Helper};
use crate::native::plan::Regs;
use crate::native::thunk::{self, Vm};
use crate::native::Host;

/// What the verifier is newly asked of the engine's two contexts.
#[path = "thunks_contexts_tests.rs"]
mod contexts_tests;

const HOST: Host = Host { address_bits: 38, lse: true };

/// The code directory in a context that has it, in one place or another.
const DIRECTORY: u32 = 0x90;
const OTHER_DIRECTORY: u32 = 0x300;

fn regs() -> Regs {
    Regs::assign(&std::array::from_fn(|reg| 1000 - reg as u64))
}

fn owned(regs: &Regs) -> Owned {
    Owned { mem: regs.mem, stack: regs.stack(), base: regs.base().map(|(_, host)| host), t0: regs.t0, t1: regs.t1 }
}

/// An executable's contexts or an object's, which says where the register file is in
/// another word. No offset of the instance's context is one of the thread's, so that what
/// is read from the wrong one of them is read from nowhere.
fn vm(object: bool, code_directory: Option<u32>) -> Vm {
    let globals = (0..Layout::GLOBAL_END).map(|i| 16 * i.saturating_sub(Layout::FIRST_DEFINED_GLOBAL)).collect();
    Vm {
        globals,
        first_global: if object { 0x80 } else { 0x60 },
        block: 0x38,
        code_directory,
        memory: 0x40,
        epoch: 0x28,
        deadline: 0x30,
        stack_limit: 0,
    }
}

fn thunk_vm(vm: &Vm) -> ThunkVm<'_> {
    thunk_vm_base(vm, None)
}

fn thunk_vm_base(vm: &Vm, base_reg: Option<u8>) -> ThunkVm<'_> {
    ThunkVm {
        globals: &vm.globals,
        first_global: vm.first_global,
        block: vm.block,
        code_directory: vm.code_directory,
        memory: vm.memory,
        epoch: vm.epoch,
        deadline: vm.deadline,
        stack_limit: vm.stack_limit,
        base_reg,
    }
}

/// Every thunk built by `native::thunk` across static, dynamic, object, and `Home::Base` layouts passes.
#[test]
fn all_generated_thunks_and_stubs_are_accepted() {
    let regs_with_base = Regs::assign_with_base(&std::array::from_fn(|reg| 1000 - reg as u64), Some(28));
    for r in [regs(), regs_with_base, Regs::linked()] {
        let own = owned(&r);
        for (imported, dir) in [(false, None), (false, Some(OTHER_DIRECTORY)), (true, Some(DIRECTORY)), (true, Some(OTHER_DIRECTORY))] {
            let layout = vm(imported, dir);
            let tvm = thunk_vm_base(&layout, r.base().map(|(reg, _)| reg));
            let enter_blob = thunk::enter(&r, &layout, HOST).unwrap_or_else(|| panic!("enter"));
            assert_eq!(verify_thunk(&enter_blob, ThunkKind::Enter, own, &tvm, HOST), Ok(()), "enter {imported} {dir:?}");
            let run_blob = thunk::run(&r, &layout, HOST).unwrap_or_else(|| panic!("run"));
            assert_eq!(verify_thunk(&run_blob, ThunkKind::Run, own, &tvm, HOST), Ok(()), "run {imported} {dir:?}");
            for helper in [Helper::Fallback, Helper::Poll, Helper::Fault, Helper::Trap, Helper::Syscall, Helper::IcIvau] {
                let helper_blob = thunk::helper(&r, &layout, HOST, helper).unwrap_or_else(|| panic!("{helper:?}"));
                assert_eq!(
                    verify_thunk(&helper_blob, ThunkKind::Helper(helper), own, &tvm, HOST),
                    Ok(()),
                    "helper {helper:?} {imported} {dir:?}"
                );
            }
        }
    }
    assert_eq!(verify_tail_stub(&thunk::tail_stub(), Callee::Compiled(Helper::Fallback)), Ok(()));
    assert_eq!(verify_tail_stub(&thunk::enter_compiled(), Callee::Compiled(Helper::Fallback)), Ok(()));
}

#[test]
fn tail_stub_mutations_are_refused() {
    let stub = thunk::tail_stub();
    // Wrong callee.
    assert_eq!(verify_tail_stub(&stub, Callee::Code).map_err(|r| r.why), Err(Why::Branch));
    // Extra instruction.
    let mut longer = stub.clone();
    longer.words.push(asm::RET);
    longer.code = 2;
    assert_eq!(verify_tail_stub(&longer, Callee::Compiled(Helper::Fallback)).map_err(|r| r.why), Err(Why::Branch));
    // Non-branch instruction.
    let mut bad_op = stub;
    bad_op.words[0] = asm::RET;
    assert_eq!(verify_tail_stub(&bad_op, Callee::Compiled(Helper::Fallback)).map_err(|r| r.why), Err(Why::Instruction));
}

fn find_op(blob: &Blob, pred: impl Fn(&wasmos_aarch64::decode::Inst) -> bool) -> usize {
    blob.words.iter().position(|&w| pred(&decode_word(w))).unwrap_or_else(|| panic!("instruction not found"))
}

#[test]
fn entry_thunk_mutations_are_refused() {
    let r = regs();
    let own = owned(&r);
    let layout = vm(false, Some(OTHER_DIRECTORY));
    let tvm = thunk_vm(&layout);
    let base = thunk::run(&r, &layout, HOST).unwrap_or_else(|| panic!("run"));
    let nop = asm::add_imm(0, 0, 0, false);

    // 1. Removing the prelude guest-SP check (`cbnz`).
    let mut no_sp_check = base.clone();
    let idx = find_op(&base, |i| i.op == Op::Cbnz);
    no_sp_check.words[idx] = nop;
    assert!(verify_thunk(&no_sp_check, ThunkKind::Run, own, &tvm, HOST).is_err());

    // 2. Weakening the address-space mask on `owned.stack` (`and`).
    let mut bad_mask = base.clone();
    let idx = find_op(&base, |i| i.op == Op::And && i.rd == own.stack);
    bad_mask.words[idx] = asm::and_imm(own.stack, own.t0, (1 << 40) - 1).unwrap_or(asm::UDF);
    assert!(verify_thunk(&bad_mask, ThunkKind::Run, own, &tvm, HOST).is_err());

    // 3. Removing the host stack headroom check (`tbnz`).
    let mut no_headroom = base.clone();
    let idx = find_op(&base, |i| i.op == Op::Tbnz);
    no_headroom.words[idx] = nop;
    assert!(verify_thunk(&no_headroom, ThunkKind::Run, own, &tvm, HOST).is_err());

    // 4. Pointing `slot::RETURN` (`adr`) at a different instruction.
    let mut bad_ret = base.clone();
    let idx = find_op(&base, |i| i.op == Op::Adr);
    bad_ret.words[idx] = asm::adr(11, 0);
    assert_eq!(verify_thunk(&bad_ret, ThunkKind::Run, own, &tvm, HOST).map_err(|r| r.why), Err(Why::Frame));

    // 4b. Pointing `slot::BAIL` (`adr`) at `back` (before `go_on` in `Run`): `bail` enters
    // with `stack = Any`, so looping back to `Callee::Code` is refused.
    let mut bad_bail = base.clone();
    let bail_adr = base
        .words
        .iter()
        .rposition(|&w| decode_word(w).op == Op::Adr)
        .unwrap_or_else(|| panic!("no bail adr"));
    let ret_target = (idx as i32 * 4) + decode_word(base.words[idx]).imm as i32;
    bad_bail.words[bail_adr] = asm::adr(decode_word(base.words[bail_adr]).rd, ret_target - (bail_adr as i32 * 4));
    assert_eq!(verify_thunk(&bad_bail, ThunkKind::Run, own, &tvm, HOST).map_err(|r| r.why), Err(Why::Stack));

    // 5. Forgetting to restore a callee-saved register (`ldp x19, x20, [sp]`).
    let mut no_restore_x = base.clone();
    let idx = find_op(&base, |i| i.op == Op::Ldp && i.rd == 19);
    no_restore_x.words[idx] = nop;
    assert_eq!(verify_thunk(&no_restore_x, ThunkKind::Run, own, &tvm, HOST).map_err(|r| r.why), Err(Why::Register));

    // 6. Forgetting to restore a callee-saved double register (`ldp d8, d9, [sp, #80]`).
    let mut no_restore_d = base.clone();
    let idx = find_op(&base, |i| i.op == Op::LdpV && i.rd == 8);
    no_restore_d.words[idx] = nop;
    assert_eq!(verify_thunk(&no_restore_d, ThunkKind::Run, own, &tvm, HOST).map_err(|r| r.why), Err(Why::Register));

    // 7. Forgetting to restore host `FPCR` before `ret`.
    let mut no_fpcr = base.clone();
    let idx = base
        .words
        .iter()
        .rposition(|&w| {
            let i = decode_word(w);
            i.op == Op::Msr && i.imm == wasmos_aarch64::decode::sysreg::SysReg::FPCR
        })
        .unwrap_or_else(|| panic!("no msr fpcr"));
    no_fpcr.words[idx] = nop;
    assert_eq!(verify_thunk(&no_fpcr, ThunkKind::Run, own, &tvm, HOST).map_err(|r| r.why), Err(Why::Instruction));

    // 8. Touching platform register `x18`.
    let mut touch_x18 = base.clone();
    let idx = find_op(&base, |i| i.op == Op::Ldr && i.rd == 0);
    touch_x18.words[idx] = asm::add_imm(18, 18, 0, false);
    assert_eq!(verify_thunk(&touch_x18, ThunkKind::Run, own, &tvm, HOST).map_err(|r| r.why), Err(Why::Register));

    // 9. Executing a forbidden instruction (`svc`).
    let mut svc = base.clone();
    svc.words[idx] = 0xd400_0001;
    assert_eq!(verify_thunk(&svc, ThunkKind::Run, own, &tvm, HOST).map_err(|r| r.why), Err(Why::Instruction));

    // 10. Reading a word of the instance's context that the thunks have no business with.
    let mut bad_off = base;
    let idx = find_op(&bad_off, |i| i.op == Op::Ldr && i.rn == 2 && i.imm == i64::from(layout.memory));
    bad_off.words[idx] = asm::ldr(decode_word(bad_off.words[idx]).rd, 2, 0x120);
    assert_eq!(verify_thunk(&bad_off, ThunkKind::Run, own, &tvm, HOST).map_err(|r| r.why), Err(Why::Access));
}

#[test]
fn helper_thunk_mutations_are_refused() {
    let r = regs();
    let own = owned(&r);
    let layout = vm(true, Some(DIRECTORY));
    let tvm = thunk_vm(&layout);
    let base = thunk::helper(&r, &layout, HOST, Helper::Poll).unwrap_or_else(|| panic!("helper"));
    let nop = asm::add_imm(0, 0, 0, false);

    // 1. Calling the wrong helper relocation.
    assert_eq!(verify_thunk(&base, ThunkKind::Helper(Helper::Syscall), own, &tvm, HOST).map_err(|r| r.why), Err(Why::Branch));

    // 2. Removing the post-helper guest-SP check (`cbnz`).
    let mut no_sp_check = base.clone();
    let idx = find_op(&base, |i| i.op == Op::Cbnz);
    no_sp_check.words[idx] = nop;
    assert_eq!(verify_thunk(&no_sp_check, ThunkKind::Helper(Helper::Poll), own, &tvm, HOST).map_err(|r| r.why), Err(Why::Stack));

    // 3. Removing the record pop (`ldp x30, t1, [sp], #16`) before `ret`.
    let mut no_pop = base.clone();
    let idx = find_op(&base, |i| i.op == Op::Ldp);
    no_pop.words[idx] = nop;
    assert_eq!(verify_thunk(&no_pop, ThunkKind::Helper(Helper::Poll), own, &tvm, HOST).map_err(|r| r.why), Err(Why::Record));

    // 4. Overwriting a read-only engine slot inside a helper thunk: where the code goes
    // back to, and what every later thunk takes the two contexts and the register file from.
    use crate::native::slot;
    for ro in [slot::RETURN, slot::BAIL, slot::VMCTX, slot::THREAD, slot::GLOBALS, slot::LIMIT, slot::MEM, slot::HOST_FPCR] {
        let mut clobber = base.clone();
        let idx = find_op(&base, |i| i.op == Op::Str && i.rn == 29);
        clobber.words[idx] = asm::stur(own.t0, 29, crate::native::slot::offset(ro));
        assert_eq!(verify_thunk(&clobber, ThunkKind::Helper(Helper::Poll), own, &tvm, HOST).map_err(|r| r.why), Err(Why::Frame));
    }

    // 4b. Loading `x30` from a non-`BAIL` slot on the bailout path is refused.
    let mut bad_bail_load = base.clone();
    let bail_load = find_op(&base, |i| {
        i.op == Op::Ldr && i.rn == 29 && i.rd == 30 && i.imm == i64::from(crate::native::slot::offset(crate::native::slot::BAIL))
    });
    bad_bail_load.words[bail_load] = asm::ldur(30, 29, crate::native::slot::offset(crate::native::slot::ARG));
    assert_eq!(
        verify_thunk(&bad_bail_load, ThunkKind::Helper(Helper::Poll), own, &tvm, HOST).map_err(|r| r.why),
        Err(Why::Record)
    );

    // 5. Forgetting to refresh `slot::CODE_DIRECTORY_LAST` after calling the helper.
    let mut stale_dir = base.clone();
    let idx = find_op(&base, |i| {
        i.op == Op::Str && i.rn == 29 && i.imm == i64::from(crate::native::slot::offset(crate::native::slot::CODE_DIRECTORY_LAST))
    });
    stale_dir.words[idx] = nop;
    assert_eq!(verify_thunk(&stale_dir, ThunkKind::Helper(Helper::Poll), own, &tvm, HOST).map_err(|r| r.why), Err(Why::Frame));

    // 6. Forgetting to switch `FPCR` back to host before calling the compiled helper.
    let mut bad_fpcr = base;
    let idx = find_op(&bad_fpcr, |i| i.op == Op::Msr && i.imm == wasmos_aarch64::decode::sysreg::SysReg::FPCR);
    bad_fpcr.words[idx] = nop;
    assert_eq!(verify_thunk(&bad_fpcr, ThunkKind::Helper(Helper::Poll), own, &tvm, HOST).map_err(|r| r.why), Err(Why::Instruction));

    // 7. `Home::Base` mutations: skipping the `GuestBase` range check in entry or helper thunk.
    let r_base = Regs::assign_with_base(&std::array::from_fn(|reg| 1000 - reg as u64), Some(28));
    let own_base = owned(&r_base);
    let base_layout = vm(false, None);
    let tvm_base = thunk_vm_base(&base_layout, Some(28));
    let mut entry_base = thunk::enter(&r_base, &base_layout, HOST).unwrap_or_else(|| panic!("enter base"));
    let cbnz_idx: Vec<usize> = entry_base
        .words
        .iter()
        .enumerate()
        .filter_map(|(i, &w)| (decode_word(w).op == Op::Cbnz).then_some(i))
        .collect();
    assert!(cbnz_idx.len() >= 2, "expected SP and Base range checks in entry");
    entry_base.words[cbnz_idx[1]] = nop;
    assert!(verify_thunk(&entry_base, ThunkKind::Enter, own_base, &tvm_base, HOST).is_err());

    let mut helper_base = thunk::helper(&r_base, &base_layout, HOST, Helper::Poll).unwrap_or_else(|| panic!("helper base"));
    let h_cbnz: Vec<usize> = helper_base
        .words
        .iter()
        .enumerate()
        .filter_map(|(i, &w)| (decode_word(w).op == Op::Cbnz).then_some(i))
        .collect();
    assert!(h_cbnz.len() >= 2, "expected Base and SP range checks in helper");
    helper_base.words[h_cbnz[0]] = nop;
    assert!(verify_thunk(&helper_base, ThunkKind::Helper(Helper::Poll), own_base, &tvm_base, HOST).is_err());
}

#[test]
fn syscall_fast_clock_mutations_are_refused() {
    use wasmos_aarch64::decode::SP;

    let r = regs();
    let own = owned(&r);
    let layout = vm(true, Some(DIRECTORY));
    let tvm = thunk_vm(&layout);
    let base = thunk::helper(&r, &layout, HOST, Helper::Syscall).unwrap_or_else(|| panic!("syscall helper"));
    let nop = asm::add_imm(0, 0, 0, false);

    // 1. Fast-path stack frame is only allowed in `Helper::Syscall`.
    assert_eq!(verify_thunk(&base, ThunkKind::Helper(Helper::Poll), own, &tvm, HOST).map_err(|r| r.why), Err(Why::Stack));

    // 2. Calling a wrong relocation on the fast path.
    let mut bad_callee = base.clone();
    let clock_call = bad_callee.calls.iter().position(|&(_, c)| c == Callee::ClockGettime).unwrap_or_else(|| panic!("no clock call"));
    bad_callee.calls[clock_call].1 = Callee::Code;
    assert_eq!(verify_thunk(&bad_callee, ThunkKind::Helper(Helper::Syscall), own, &tvm, HOST).map_err(|r| r.why), Err(Why::Branch));

    // 3. Removing `add sp, sp, #672` leaves host stack unbalanced on fast return.
    let mut bad_sp = base.clone();
    let add_sp = find_op(&base, |i| i.op == Op::Add && i.rd == SP && i.rn == SP && i.imm == 672);
    bad_sp.words[add_sp] = nop;
    assert_eq!(verify_thunk(&bad_sp, ThunkKind::Helper(Helper::Syscall), own, &tvm, HOST).map_err(|r| r.why), Err(Why::Record));

    // 4. Clobbering `mem`'s saved slot on the fast-path stack (when `mem < 18`) is refused at `ret`.
    let r_low = Regs::assign(&std::array::from_fn(|reg| if reg == 0 || reg >= 19 { 1000 } else { reg as u64 }));
    let own_low = owned(&r_low);
    assert!(own_low.mem < 18, "expected low mem register, got {}", own_low.mem);
    let low_base = thunk::helper(&r_low, &layout, HOST, Helper::Syscall).unwrap_or_else(|| panic!("low helper"));
    let mut clobber_mem = low_base.clone();
    let ret_store = find_op(&low_base, |i| i.op == Op::Str && i.rn == SP && i.rd == 2 && i.imm < 144);
    clobber_mem.words[ret_store] = asm::str(2, asm::SP, u16::from(own_low.mem) * 8);
    assert_eq!(verify_thunk(&clobber_mem, ThunkKind::Helper(Helper::Syscall), own_low, &tvm, HOST).map_err(|r| r.why), Err(Why::Stack));

    // 5. Passing wrong `VMCTX` (`x2`) into `Callee::ClockGettime` is refused.
    let mut bad_vmctx = base;
    let clock_word = (bad_vmctx.calls[clock_call].0 / 4) as usize;
    let load_vmctx = (0..clock_word)
        .rev()
        .find(|&idx| {
            let i = decode_word(bad_vmctx.words[idx]);
            i.op == Op::Ldr && i.rn == 29 && i.rd == 2
        })
        .unwrap_or_else(|| panic!("no vmctx load before clock call"));
    bad_vmctx.words[load_vmctx] = nop;
    assert_eq!(verify_thunk(&bad_vmctx, ThunkKind::Helper(Helper::Syscall), own, &tvm, HOST).map_err(|r| r.why), Err(Why::Register));
}

#[test]
fn syscall_thunk_emits_no_fpcr_writes_and_refuses_host_fpcr_switch() {
    use wasmos_aarch64::decode::sysreg::SysReg;

    let regs_with_base = Regs::assign_with_base(&std::array::from_fn(|reg| 1000 - reg as u64), Some(28));
    for r in [regs(), regs_with_base, Regs::linked()] {
        for (imported, dir) in [(false, None), (false, Some(OTHER_DIRECTORY)), (true, Some(DIRECTORY))] {
            let layout = vm(imported, dir);
            let blob = thunk::helper(&r, &layout, HOST, Helper::Syscall).unwrap_or_else(|| panic!("syscall helper"));
            let fpcr_writes = blob
                .words
                .iter()
                .filter(|&&w| {
                    let i = decode_word(w);
                    i.op == Op::Msr && i.imm == SysReg::FPCR
                })
                .count();
            assert_eq!(fpcr_writes, 0, "Helper::Syscall thunk must not write FPCR ({imported}, {dir:?})");
        }
    }

    // Mutating `Helper::Syscall` to restore host `FPCR` before calling `Callee::Compiled(Syscall)` is refused.
    let r = regs();
    let own = owned(&r);
    let layout = vm(true, Some(DIRECTORY));
    let tvm = thunk_vm(&layout);
    let mut switched = thunk::helper(&r, &layout, HOST, Helper::Syscall).unwrap_or_else(|| panic!("syscall helper"));
    let sys_word = switched
        .calls
        .iter()
        .find_map(|&(off, c)| (c == Callee::Compiled(Helper::Syscall)).then_some((off / 4) as usize))
        .unwrap_or_else(|| panic!("no compiled syscall call"));
    // Replace two adjacent stores to register-file globals before the call with `ldur t0, [x29, HOST_FPCR]; msr fpcr, t0`.
    let pair = (0..sys_word.saturating_sub(1))
        .rev()
        .find(|&i| {
            let a = decode_word(switched.words[i]);
            let b = decode_word(switched.words[i + 1]);
            a.op == Op::Str && a.rn == 30 && b.op == Op::Str && b.rn == 30
        })
        .unwrap_or_else(|| panic!("no global store pair before syscall"));
    switched.words[pair] = asm::ldur(own.t0, 29, crate::native::slot::offset(crate::native::slot::HOST_FPCR));
    switched.words[pair + 1] = asm::msr(SysReg::FPCR, own.t0);
    assert_eq!(
        verify_thunk(&switched, ThunkKind::Helper(Helper::Syscall), own, &tvm, HOST).map_err(|r| r.why),
        Err(Why::Instruction)
    );
}
