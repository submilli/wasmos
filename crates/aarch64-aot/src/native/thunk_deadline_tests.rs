//! Between two runs of the code `run` makes the engine's check of a thread: the epoch now
//! against the word of the thread's context that says when it is to stop.
#![allow(clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use wasmos_aarch64::decode::SP;

use super::{called, engine, host, regs, run, slot_at, vm, End, Thread, DEADLINE, EPOCH, HOST, HOST_FPCR, STACK, THREAD};
use crate::native::slot;
use crate::native::thunk::run as run_thunk;

/// Between two runs of the code the thunk reads the deadline again, as the engine may have
/// moved it, and the `fork` unwind ends the loop whatever the deadline.
#[test]
fn going_on_reads_the_deadline_again_and_unwound_ends_it() {
    let (regs, vm) = (regs(), vm());
    let blob = run_thunk(&regs, &vm, HOST).unwrap_or_else(|| panic!("no thunk"));
    let (mut cpu, mut memory) = (host(), engine(&vm));
    let thread = Thread(3);
    thread.to_globals(&vm, &mut memory);
    called(&mut cpu);
    cpu.set_x(4, 0x40_1000);
    let frame = STACK - 16;
    let mut calls = 0;
    let end = run(&blob, &mut cpu, &mut memory, |_, cpu, memory| {
        calls += 1;
        if calls == 1 {
            // The epoch the thread was to stop at has come, but the engine moved it on
            // meanwhile: it is the word of the thread's context that counts, as it is now.
            memory.write(EPOCH, DEADLINE);
            memory.write(THREAD + u64::from(vm.deadline), DEADLINE + 5);
            cpu.set_x(regs.t0, 0x40_2000);
        } else {
            assert_eq!(cpu.x(regs.t0), 0x40_2000);
            assert_eq!(memory.read(slot_at(frame, slot::THREAD)), THREAD);
            cpu.set_x(regs.t0, crate::lower::UNWOUND);
        }
        true
    });
    assert_eq!((end, calls), (End::Returned, 2));
    thread.assert_in_globals(&vm, &memory);
    assert_eq!((cpu.x(2), cpu.x(SP), cpu.fpcr()), (crate::lower::UNWOUND, STACK, HOST_FPCR));
}

/// The engine asks something of a thread (a poll, a yield, a trap) by writing zero where
/// its deadline is: the thunk gives the address back to the loop of `__a64_enter`, whose
/// check is the engine's own, whatever the epoch is.
#[test]
fn something_asked_of_the_thread_ends_the_run() {
    let (regs, vm) = (regs(), vm());
    let blob = run_thunk(&regs, &vm, HOST).unwrap_or_else(|| panic!("no thunk"));
    for (epoch, deadline, runs) in [(0, 0, 1), (7, 0, 1), (7, 7, 1), (7, 6, 1), (7, 8, 2)] {
        let (mut cpu, mut memory) = (host(), engine(&vm));
        Thread(3).to_globals(&vm, &mut memory);
        memory.write(EPOCH, epoch);
        memory.write(THREAD + u64::from(vm.deadline), deadline);
        called(&mut cpu);
        cpu.set_x(4, 0x40_1000);
        let mut calls = 0;
        let end = run(&blob, &mut cpu, &mut memory, |_, cpu, memory| {
            calls += 1;
            if calls > 1 {
                // The second time round the deadline has come.
                memory.write(EPOCH, deadline);
            }
            cpu.set_x(regs.t0, 0x40_2000);
            true
        });
        assert_eq!((end, calls, cpu.x(2)), (End::Returned, runs, 0x40_2000), "epoch {epoch}, deadline {deadline}");
    }
}

/// A thread nobody set a deadline for has all ones there, which the engine's own check (an
/// unsigned comparison of the epoch with it) never finds come. The thunk's test is of the
/// sign of the difference, which touches no flag: it is the engine's for every deadline a
/// thread is given, and for all ones it gives the address back to the loop of `__a64_enter`,
/// whose check is the engine's and which comes back here. That costs such a thread a store
/// and a load of its registers at each return of the code, and nothing else: the threads of
/// a process all run with a deadline.
#[test]
fn a_thread_with_no_deadline_is_sent_to_the_loop_that_asks_the_engine() {
    let (regs, vm) = (regs(), vm());
    let blob = run_thunk(&regs, &vm, HOST).unwrap_or_else(|| panic!("no thunk"));
    for epoch in [0, 7, 1 << 40] {
        let (mut cpu, mut memory) = (host(), engine(&vm));
        Thread(3).to_globals(&vm, &mut memory);
        memory.write(EPOCH, epoch);
        memory.write(THREAD + u64::from(vm.deadline), u64::MAX);
        called(&mut cpu);
        cpu.set_x(4, 0x40_1000);
        let mut calls = 0;
        let end = run(&blob, &mut cpu, &mut memory, |_, cpu, _| {
            calls += 1;
            cpu.set_x(regs.t0, 0x40_2000);
            true
        });
        assert_eq!((end, calls, cpu.x(2)), (End::Returned, 1, 0x40_2000), "epoch {epoch}");
    }
}
