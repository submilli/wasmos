//! The engine calls a function with two contexts, the instance's and the thread's, and the
//! registers of a thread are in the thread's block of globals, where the instance's context
//! says. The thunks take each thing from the context that has it: one taken from the other,
//! or the register file without half of its address, is refused.
#![allow(clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use wasmos_aarch64::decode::{decode_word, Inst, Op};
use wasmos_aarch64::encode::asm;

use super::super::{verify_thunk, ThunkKind, ThunkVm, Why};
use super::{find_op, owned, regs, thunk_vm, vm, DIRECTORY, HOST, OTHER_DIRECTORY};
use crate::lower::Layout;
use crate::native::buffer::{Blob, Callee, Helper};
use crate::native::slot;
use crate::native::thunk;

/// The registers the engine's convention has the two contexts in.
const INSTANCE: u8 = 2;
const THREAD: u8 = 3;

fn slot_load(inst: &Inst, which: u8) -> bool {
    inst.op == Op::Ldr && inst.rn == 29 && inst.imm == i64::from(slot::offset(which))
}

fn slot_store(inst: &Inst, which: u8) -> bool {
    inst.op == Op::Str && inst.rn == 29 && inst.imm == i64::from(slot::offset(which))
}

/// `blob` with the word at `at` replaced.
fn with(blob: &Blob, at: usize, word: u32) -> Blob {
    let mut changed = blob.clone();
    changed.words[at] = word;
    changed
}

/// The last word before the call of `callee` that `pred` holds of.
fn before_call(blob: &Blob, callee: Callee, pred: impl Fn(&Inst) -> bool) -> usize {
    let call = blob.calls.iter().find(|&&(_, to)| to == callee).unwrap_or_else(|| panic!("no call of {callee:?}"));
    (0..(call.0 / 4) as usize)
        .rev()
        .find(|&at| pred(&decode_word(blob.words[at])))
        .unwrap_or_else(|| panic!("instruction not found before {callee:?}"))
}

#[test]
fn the_register_file_is_the_threads_block_and_the_instances_offset() {
    let r = regs();
    let own = owned(&r);
    for (kind, object) in [(ThunkKind::Run, false), (ThunkKind::Enter, true)] {
        let layout = vm(object, Some(OTHER_DIRECTORY));
        let tvm = thunk_vm(&layout);
        let base = match kind {
            ThunkKind::Run => thunk::run(&r, &layout, HOST),
            _ => thunk::enter(&r, &layout, HOST),
        }
        .unwrap_or_else(|| panic!("no thunk"));
        let why = |blob: &Blob| verify_thunk(blob, kind, own, &tvm, HOST).map_err(|refused| refused.why);
        assert_eq!(why(&base), Ok(()));
        let block = find_op(&base, |i| i.op == Op::Ldr && i.rn == THREAD && i.imm == i64::from(layout.block));
        let offset = find_op(&base, |i| i.op == Op::Ldr && i.rn == INSTANCE && i.imm == i64::from(layout.first_global));
        let (file, other) = (decode_word(base.words[block]).rd, decode_word(base.words[offset]).rd);
        let sum = find_op(&base, |i| i.op == Op::Add && i.rd == file && i.rn == file && i.rm == other);
        assert_eq!((block + 1, offset + 1), (offset, sum));

        // From the instance's context alone, where an engine that had one set of globals for
        // an instance kept them: every thread of the process would have the same registers.
        assert_eq!(why(&with(&base, sum, asm::add_reg(file, INSTANCE, other))), Err(Why::Access));
        assert_eq!(why(&with(&base, block, asm::ldr(file, INSTANCE, layout.first_global as u16))), Err(Why::Access));
        assert_eq!(why(&with(&base, block, asm::add_imm(file, INSTANCE, 0, false))), Err(Why::Access));
        // From the thread's context, but not its block.
        assert_eq!(why(&with(&base, block, asm::add_imm(file, THREAD, 0, false))), Err(Why::Access));
        assert_eq!(why(&with(&base, block, asm::ldr(file, THREAD, layout.epoch as u16))), Err(Why::Access));
        // The block without where the file is in it: the globals of whatever module is first
        // there.
        assert_eq!(why(&with(&base, sum, asm::add_imm(0, 0, 0, false))), Err(Why::Access));
        assert_eq!(why(&with(&base, sum, asm::add_reg(file, file, file))), Err(Why::Access));
        // The offset without the block, or what another word of the instance's context says.
        assert_eq!(why(&with(&base, sum, asm::add_imm(file, other, 0, false))), Err(Why::Access));
        assert_eq!(why(&with(&base, offset, asm::ldr(other, INSTANCE, layout.memory as u16))), Err(Why::Access));
        // The frame is told something else than what was tested.
        let told = find_op(&base, |i| slot_store(i, slot::GLOBALS));
        assert_eq!(why(&with(&base, told, asm::stur(other, 29, slot::offset(slot::GLOBALS)))), Err(Why::Access));
        assert_eq!(why(&with(&base, told, asm::stur(THREAD, 29, slot::offset(slot::GLOBALS)))), Err(Why::Access));
        assert_eq!(why(&with(&base, told, asm::add_imm(0, 0, 0, false))), Err(Why::Access));
        let thread = find_op(&base, |i| slot_store(i, slot::THREAD));
        assert_eq!(why(&with(&base, thread, asm::stur(INSTANCE, 29, slot::offset(slot::THREAD)))), Err(Why::Frame));
        assert_eq!(why(&with(&base, thread, asm::stur(file, 29, slot::offset(slot::THREAD)))), Err(Why::Frame));
        assert_eq!(why(&with(&base, thread, asm::add_imm(0, 0, 0, false))), Err(Why::Frame));
        // A verifier told of another context than the thunk was built for.
        for told in [
            ThunkVm { first_global: layout.first_global + 8, ..tvm },
            ThunkVm { block: layout.block + 8, ..tvm },
            ThunkVm { block: layout.first_global, first_global: layout.block, ..tvm },
        ] {
            assert_eq!(verify_thunk(&base, kind, own, &told, HOST).map_err(|refused| refused.why), Err(Why::Access));
        }
        // A register file that does not begin where the frame is told it does: nothing of
        // such a thunk is read.
        let shifted: Vec<u32> = layout.globals.iter().map(|at| at + 16).collect();
        let refused = verify_thunk(&base, kind, own, &ThunkVm { globals: &shifted, ..tvm }, HOST);
        assert_eq!(refused.map_err(|refused| (refused.at, refused.why)), Err((0, Why::Frame)));
        assert_eq!(layout.globals[Layout::FIRST_DEFINED_GLOBAL as usize], 0);
    }
}

/// What the engine's compiled code reads of a thread at a safepoint and where it begins a
/// function, the thunks read of the same thread: its context's words, never the instance's.
#[test]
fn the_stack_limit_and_the_epoch_are_the_threads() {
    let r = regs();
    let own = owned(&r);
    let layout = vm(false, None);
    let tvm = thunk_vm(&layout);
    let base = thunk::run(&r, &layout, HOST).unwrap_or_else(|| panic!("no thunk"));
    let why = |blob: &Blob| verify_thunk(blob, ThunkKind::Run, own, &tvm, HOST).map_err(|refused| refused.why);
    let nop = asm::add_imm(0, 0, 0, false);

    let limit = find_op(&base, |i| i.op == Op::Ldr && i.rn == THREAD && i.imm == i64::from(layout.stack_limit));
    let rd = decode_word(base.words[limit]).rd;
    assert_eq!(why(&with(&base, limit, asm::ldr(rd, INSTANCE, layout.stack_limit as u16))), Err(Why::Access));
    assert_eq!(why(&with(&base, limit, asm::ldr(rd, INSTANCE, layout.memory as u16))), Err(Why::Stack));
    // Another word of the thread's is no limit of its stack, nor is the context's address.
    assert_eq!(why(&with(&base, limit, asm::ldr(rd, THREAD, layout.deadline as u16))), Err(Why::Stack));
    assert_eq!(why(&with(&base, limit, asm::ldr(rd, THREAD, layout.epoch as u16))), Err(Why::Stack));
    assert_eq!(why(&with(&base, limit, asm::add_imm(rd, THREAD, 0, false))), Err(Why::Stack));
    assert_eq!(why(&with(&base, limit, nop)), Err(Why::Stack));

    // Between two runs of the code, the epoch and the deadline: through the thread's context
    // the frame has, which the code cannot have changed.
    let again = before_call(&base, Callee::Code, |_| true) + 2;
    let thread = again + base.words[again..].iter().position(|&w| slot_load(&decode_word(w), slot::THREAD)).unwrap_or_else(|| panic!("no context"));
    let rd = decode_word(base.words[thread]).rd;
    assert_eq!(why(&with(&base, thread, asm::ldur(rd, 29, slot::offset(slot::VMCTX)))), Err(Why::Access));
    assert_eq!(why(&with(&base, thread, asm::ldur(rd, 29, slot::offset(slot::GLOBALS)))), Err(Why::Access));
    assert_eq!(why(&with(&base, thread, asm::ldur(rd, 29, slot::offset(slot::ARG)))), Err(Why::Access));
    assert_eq!(why(&with(&base, thread, asm::add_imm(rd, THREAD, 0, false))), Err(Why::Access));
    assert_eq!(why(&with(&base, thread, nop)), Err(Why::Access));
    let epoch = find_op(&base, |i| i.op == Op::Ldr && i.rn == rd && i.imm == i64::from(layout.epoch));
    assert_eq!(why(&with(&base, epoch, asm::ldr(30, rd, layout.block as u16))), Err(Why::Access));
    assert_eq!(why(&with(&base, epoch, asm::ldr(30, rd, 0x120))), Err(Why::Access));
    assert_eq!(why(&with(&base, epoch + 2, asm::ldr(rd, rd, 0x120))), Err(Why::Access));
    // A verifier told of a thread's context with its words elsewhere.
    for (told, refused) in [
        (ThunkVm { stack_limit: layout.epoch, epoch: layout.stack_limit, ..tvm }, Why::Stack),
        (ThunkVm { epoch: layout.deadline, deadline: layout.epoch, ..tvm }, Why::Access),
        (ThunkVm { stack_limit: layout.stack_limit + 8, ..tvm }, Why::Access),
    ] {
        assert_eq!(verify_thunk(&base, ThunkKind::Run, own, &told, HOST).map_err(|refused| refused.why), Err(refused));
    }
}

/// A helper is a function of the engine's: it is called with the instance's context and
/// the thread's, which the entry thunk left in the frame, and a helper's thunk changes
/// neither there.
#[test]
fn a_helper_is_called_with_both_contexts_and_finds_the_thread_in_the_frame() {
    let r = regs();
    let own = owned(&r);
    let layout = vm(true, Some(DIRECTORY));
    let tvm = thunk_vm(&layout);
    let nop = asm::add_imm(0, 0, 0, false);
    for helper in [Helper::Fallback, Helper::Poll, Helper::Fault, Helper::Trap, Helper::Syscall, Helper::IcIvau] {
        let kind = ThunkKind::Helper(helper);
        let base = thunk::helper(&r, &layout, HOST, helper).unwrap_or_else(|| panic!("no thunk"));
        let why = |blob: &Blob| verify_thunk(blob, kind, own, &tvm, HOST).map_err(|refused| refused.why);
        let mut callees = vec![Callee::Compiled(helper)];
        if helper == Helper::Syscall {
            callees.push(Callee::ClockGettime);
        }
        for callee in callees {
            // The thread's context: not the instance's a second time, as for an engine whose
            // second argument was the caller's context, nor where the registers are.
            let thread = before_call(&base, callee, |i| i.op == Op::Ldr && i.rn == 29 && i.rd == THREAD);
            assert!(slot_load(&decode_word(base.words[thread]), slot::THREAD), "{helper:?}");
            assert_eq!(why(&with(&base, thread, asm::ldur(THREAD, 29, slot::offset(slot::VMCTX)))), Err(Why::Register), "{helper:?}");
            assert_eq!(why(&with(&base, thread, asm::add_imm(THREAD, INSTANCE, 0, false))), Err(Why::Register), "{helper:?}");
            assert_eq!(why(&with(&base, thread, asm::ldur(THREAD, 29, slot::offset(slot::GLOBALS)))), Err(Why::Register), "{helper:?}");
            assert_eq!(why(&with(&base, thread, asm::ldur(THREAD, 29, slot::offset(slot::ARG)))), Err(Why::Register), "{helper:?}");
            assert_eq!(why(&with(&base, thread, nop)), Err(Why::Register), "{helper:?}");
            let instance = before_call(&base, callee, |i| i.op == Op::Ldr && i.rn == 29 && i.rd == INSTANCE);
            assert!(slot_load(&decode_word(base.words[instance]), slot::VMCTX), "{helper:?}");
            assert_eq!(why(&with(&base, instance, asm::ldur(INSTANCE, 29, slot::offset(slot::THREAD)))), Err(Why::Register), "{helper:?}");
            assert_eq!(why(&with(&base, instance, nop)), Err(Why::Register), "{helper:?}");
        }
        // The registers go to the thread's globals through the address the frame has, and
        // come back from there.
        for globals in base.words.iter().enumerate().filter_map(|(at, &w)| slot_load(&decode_word(w), slot::GLOBALS).then_some(at)) {
            let rd = decode_word(base.words[globals]).rd;
            assert_eq!(why(&with(&base, globals, asm::ldur(rd, 29, slot::offset(slot::THREAD)))), Err(Why::Access), "{helper:?}");
            assert_eq!(why(&with(&base, globals, asm::ldur(rd, 29, slot::offset(slot::VMCTX)))), Err(Why::Access), "{helper:?}");
            assert_eq!(why(&with(&base, globals, asm::ldur(rd, 29, slot::offset(slot::MEM)))), Err(Why::Access), "{helper:?}");
            assert_eq!(why(&with(&base, globals, asm::ldur(rd, 29, slot::offset(slot::ARG)))), Err(Why::Access), "{helper:?}");
        }
        // Nothing of the engine's in the frame is written again.
        let spare = find_op(&base, |i| i.op == Op::Str && i.rn == 29);
        for kept in [slot::VMCTX, slot::THREAD, slot::GLOBALS] {
            for from in [own.t0, own.t1, INSTANCE, THREAD, 30] {
                assert_eq!(why(&with(&base, spare, asm::stur(from, 29, slot::offset(kept)))), Err(Why::Frame), "{helper:?}");
            }
        }
    }
}
