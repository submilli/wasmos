//! M4-10: `fork` under RV64 code (`docs/abi.md` §8.1, §12.6, `docs/arch.md` §8.7).
//!
//! A thread that forks returns out of every frame it has and is entered again, in the parent
//! and in the child. The guests here are written as `postlink --dyncall-may-fork` leaves a
//! program: every function between `_start` and the fork returns when it finds the thread
//! unwinding, and when it is entered rewinding it makes the call it was in again, with only
//! the target of a gate call right. The RV64 code between those functions is not instrumented
//! and cannot be: the kernel saves its hart, and the tests check what the code still has when
//! it goes on.

// A failed step in a test should stop it with a message; offsets are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

mod rv64_dyncall;
mod support;

use rv64_dyncall::asm::{ECALL, addi, csr, li};
use rv64_dyncall::forking::{
    A4, END, GARBAGE, I64, IF, LOCAL_GET, LOCAL_SET, REWINDING, RUNNING, STACK, T3, T4, UNWINDING, X,
    around, call_code, call_entry, call_func, fork_once, forks, i64c, kb_load, kb_store, load, once,
    parent_waits, prog, record, return_if_unwinding, set_state, state_is, store,
};
use rv64_dyncall::{A0, A1, A2, A3, A7, Code, RET, S0, SP, add, calling, ld, run_with_frames, sd};
use support::{Arg, RunOutput, decode_i64s, kernel_block, nr};

// Every guest runs twice: interpreted, and translated (`docs/arch.md` §8.13).
use rv64_dyncall::run_wasm;
use wasmos_abi::signal::SIGCHLD;
use wasmos_kernel::signal::SIGILL;

/// The "done when": RV64 code calls a WebAssembly function that forks, and returns correctly
/// in the parent and in the child.
#[test]
fn rv64_code_that_calls_a_function_that_forks_returns_in_parent_and_child() {
    let (mut p, cells) = prog();
    let forks = forks(&mut p, &cells, &[]);
    let mut code = Code::default();
    let target = code.func(&around(&call_entry(forks)));

    let (child, parent, status) = fork_once(p, &cells, &code, target);
    assert_eq!(status, 0, "the child exited with 0");
    assert_eq!(child.fork, 0, "{child:?}");
    assert!(parent.fork > 1, "the child's pid: {parent:?}");
    for seen in [&child, &parent] {
        // The frame, the callee-saved register and the float register of the code.
        assert_eq!(seen.res, 3 * X + 3, "{seen:?}");
        // `fork` returned with `__stack_pointer` where it was when `fork` was called: below
        // the code's 32-byte frame and the function's 48-byte one.
        assert_eq!(seen.at_fork, seen.start_sp - 80, "{seen:?}");
        assert_eq!(seen.after_fork, seen.at_fork, "{seen:?}");
        // And `_start` has its own again once the code has returned.
        assert_eq!(seen.sp, seen.start_sp, "{seen:?}");
    }
}

/// An `ecall` that forks: `clone(SIGCHLD)` from RV64 code. The interpreter is the place the
/// thread unwinds from, and the call returns the pid in the parent and 0 in the child with no
/// register changed but `a0`, the temporaries and the floating-point control register included.
#[test]
fn an_ecall_that_forks_returns_in_parent_and_child() {
    let (p, cells) = prog();
    let clone = [
        addi(A7, 0, nr::CLONE as i32),
        addi(A0, 0, i32::from(SIGCHLD)),
        addi(A1, 0, 0),
        addi(A2, 0, 0),
        addi(A3, 0, 0),
        addi(A4, 0, 0),
        addi(T3, 0, 77),
        // csrrwi x0, fcsr, 0x15
        csr(5, 0x003, 0x15, 0),
        ECALL,
        add(S0, S0, T3),
        // csrrs t4, fcsr, x0
        csr(2, 0x003, 0, T4),
        add(S0, S0, T4),
    ];
    let mut code = Code::default();
    let target = code.func(&around(&clone));

    let (child, parent, status) = fork_once(p, &cells, &code, target);
    assert_eq!(status, 0);
    assert_eq!(child.fork, 0, "{child:?}");
    assert!(parent.fork > 1, "the child's pid: {parent:?}");
    for seen in [&child, &parent] {
        assert_eq!(seen.res, 3 * X + 3 + 77 + 0x15, "{seen:?}");
        assert_eq!(seen.sp, seen.start_sp, "{seen:?}");
    }
}

/// Two RV64 frames with an instrumented WebAssembly function between them: `_start` calls
/// `outer`, which calls `middle`, which calls `inner`, which calls a function that forks. The
/// frame buffer then holds, from the bottom, the record of `inner`, the frame of `middle` and
/// the record of `outer`, and each is taken back by the one that pushed it.
#[test]
fn rv64_frames_and_instrumented_frames_between_them_unwind_and_rewind_in_order() {
    let (mut p, cells) = prog();
    let forks = forks(&mut p, &cells, &[]);
    let mut code = Code::default();
    // long inner(long a) { forks(); return 3 * a; }, with `a` in a callee-saved register that
    // it saves for its caller.
    let inner = code.func(&calling(
        forks,
        32,
        &[sd(S0, SP, 8), add(S0, A0, 0)],
        &[add(A0, S0, S0), add(A0, A0, S0), ld(S0, SP, 8)],
    ));

    // long middle(long x) { return inner(x + 1) + x; }, as `postlink` instruments it: one
    // 16-byte frame with `x`, pushed when the call comes back unwinding and popped when the
    // function is entered rewinding. Locals: 1 is the result, 2 the frame.
    let gate = p.import_func("submilli", "dyncall_j_jj", &[I64, I64, I64], &[I64]);
    let top = kernel_block::FRAME_BUF_TOP_OFFSET;
    let pop = [
        &kb_store(top, &[&kb_load(top)[..], &i64c(16), &[0x7d, 0x22, 2]].concat())[..],
        &[LOCAL_GET, 2, 0x29, 0x03, 0x00, LOCAL_SET, 0],
    ]
    .concat();
    let push = [
        &kb_load(top)[..],
        &[0x22, 2, LOCAL_GET, 0, 0x37, 0x03, 0x00],
        &kb_store(top, &[&[LOCAL_GET, 2][..], &i64c(16), &[0x7c]].concat()),
    ]
    .concat();
    let body = [
        &state_is(REWINDING)[..],
        &IF,
        &pop,
        &[END],
        // inner(rewinding ? GARBAGE : x + 1, GARBAGE)
        &[LOCAL_GET, 0],
        &i64c(1),
        &[0x7c],
        &i64c(GARBAGE),
        &state_is(REWINDING),
        &[0x45, 0x1b],
        &i64c(GARBAGE),
        &i64c(inner.cast_signed()),
        &call_func(gate),
        &[LOCAL_SET, 1],
        &state_is(UNWINDING),
        &IF,
        &push,
        &i64c(0),
        &[0x0f, END],
        &[LOCAL_GET, 1, LOCAL_GET, 0, 0x7c],
    ]
    .concat();
    let middle = p.add_table_func(&[I64], &[I64], &[(2, I64)], body);

    // long outer(long a) { return middle(a + 10) + a; }
    let outer = code.func(&calling(middle, 16, &[add(S0, A0, 0), addi(A0, A0, 10)], &[add(A0, A0, S0)]));

    let (child, parent, status) = fork_once(p, &cells, &code, outer);
    assert_eq!(status, 0);
    assert_eq!(child.fork, 0, "{child:?}");
    assert!(parent.fork > 1, "{parent:?}");
    for seen in [&child, &parent] {
        // inner(16) is 48, middle(15) is 63, outer(5) is 68.
        assert_eq!(seen.res, 3 * (X + 11) + (X + 10) + X, "{seen:?}");
        assert_eq!(seen.after_fork, seen.at_fork, "{seen:?}");
        assert_eq!(seen.sp, seen.start_sp, "{seen:?}");
    }
}

/// A function that forks twice while RV64 code waits for it: the call the code made is made
/// again when the thread rewinds, comes back unwinding a second time, and is made a third
/// time. Each child and the parent get their own result through the code.
#[test]
fn a_function_called_from_rv64_code_forks_twice_before_it_returns() {
    let (mut p, cells) = prog();
    let phase = p.scratch(8);
    let sys_fork = p.import_sys("SYS_fork");
    // long forks_twice(void): the first child returns 10, the second 20 and the parent 21.
    let fork = |n: i64| {
        [&store(phase, &i64c(n))[..], &call_func(sys_fork), &[LOCAL_SET, 0], &return_if_unwinding()].concat()
    };
    let body = [
        &state_is(REWINDING)[..],
        &IF,
        &set_state(RUNNING),
        &kb_load(kernel_block::FORK_RESULT_OFFSET),
        &[LOCAL_SET, 0, 0x05],
        &fork(1),
        &[END],
        // if (r != 0 && phase == 1): the parent, back from its first fork.
        &[LOCAL_GET, 0, 0x50, 0x45],
        &load(phase),
        &i64c(1),
        &[0x51, 0x71],
        &IF,
        &fork(2),
        &[END],
        // return phase * 10 + (r != 0);
        &load(phase),
        &i64c(10),
        &[0x7e, LOCAL_GET, 0, 0x50, 0x45, 0xad, 0x7c],
    ]
    .concat();
    let forks_twice = p.add_table_func(&[], &[I64], &[(1, I64)], body);
    let mut code = Code::default();
    // forks_twice() + 100, with the 100 in a callee-saved register across the call.
    let target = code.func(&calling(forks_twice, 16, &[addi(S0, 0, 100)], &[add(A0, A0, S0)]));

    once(&mut p, &code, &cells, |_| {});
    let res = call_code(&mut p, target, X, cells.result);
    // A child exits with what the code returned to it.
    p.local_get(res);
    p.raw(&[&i64c(121)[..], &[0x52], &IF].concat());
    p.sys("SYS_exit_group", &[Arg::WrapLocalI64(res)]);
    p.drop_top();
    p.raw(&[END]);
    for _ in 0..2 {
        p.sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(cells.status), Arg::I32(0), Arg::I64(0)]);
        p.drop_top();
        record(&mut p, &[&i64c(cells.status)[..], &[0x34, 0x02, 0x00]].concat());
    }
    p.record_local_i64(res);
    record(&mut p, &[&STACK[..], &load(cells.start_sp), &[0x7d]].concat());

    let out = run_wasm(&p.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    let mut words = decode_i64s(&out.stdout);
    words[..2].sort_unstable();
    assert_eq!(words, [110 << 8, 120 << 8, 121, 0], "two exit statuses, the result, the stack pointer");
}

/// A thread that unwinds has no interpreter frame until it comes back in: the frame it left
/// is no longer counted, and the one it enters again is. With 127 frames counted below the
/// guest's, its call is the deepest allowed, before the fork and after it.
#[test]
fn a_frame_that_unwinds_is_counted_out_and_in_again() {
    const ALIVE: i64 = 0x6042;
    let (mut p, cells) = prog();
    let forks = forks(&mut p, &cells, &[]);
    let mut code = Code::default();
    let target = code.func(&around(&call_entry(forks)));
    let alive = code.func(&[li(A0, ALIVE)[0], li(A0, ALIVE)[1], RET]);

    let buf = p.scratch(8);
    once(&mut p, &code, &cells, |p| {
        p.sys("SYS_read", &[Arg::I32(0), Arg::I64(buf), Arg::I64(2)]);
        p.drop_top();
    });
    let res = call_code(&mut p, target, X, cells.result);
    parent_waits(&mut p, &cells);
    // Nothing a terminal would rewrite: the code's result, and one more call into it.
    p.record_local_i64(res);
    rv64_dyncall::call(&mut p, "j_v", &[], alive);

    let out = run_with_frames(p.finish(), 127);
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    assert_eq!(decode_i64s(&out.stdout), [3 * X + 3, ALIVE, 3 * X + 3, ALIVE], "the child, then the parent");
}

/// Runs a guest that must die of `SIGILL` in the kernel's part of a fork, and returns what
/// the crash report says.
fn dies_of_sigill(out: &RunOutput) -> String {
    assert_eq!(out.exit_code, 128 + i32::from(SIGILL), "crashes: {:#?}", out.crashes);
    let crash = out.main_crash().unwrap_or_else(|| panic!("no crash report"));
    assert_eq!(crash.signal, SIGILL);
    let what = crash.reason.description();
    assert!(what.starts_with("RV64 code: fork under RV64 code: "), "{what}");
    what.to_string()
}

/// A gate entered while its thread rewinds takes the hart from the frame buffer. If no record
/// is there, the frames are out of step and the process ends with `SIGILL`, as it does when
/// an instrumented function finds no frame of its own: with no frame buffer at all, and with
/// one that a `fork` from WebAssembly code left empty.
#[test]
fn a_gate_entered_rewinding_without_a_record_is_sigill() {
    let mut code = Code::default();
    let ret = code.func(&[RET]);

    // The program says it rewinds; it never forked.
    let (mut p, cells) = prog();
    once(&mut p, &code, &cells, |_| {});
    p.raw(&set_state(REWINDING));
    let _ = call_code(&mut p, ret, X, cells.result);
    let out = run_wasm(&p.finish(), &["/bin/test"], &[], b"");
    assert!(dies_of_sigill(&out).contains("no frame buffer"));

    // `_start` forks, and calls a gate where it should have taken the result of the fork.
    let (mut p, cells) = prog();
    let sys_fork = p.import_sys("SYS_fork");
    once(&mut p, &code, &cells, |p| {
        p.call(sys_fork);
        p.raw(&[0x1a, 0x0f]);
    });
    let _ = call_code(&mut p, ret, X, cells.result);
    let out = run_wasm(&p.finish(), &["/bin/test"], &[], b"");
    assert!(dies_of_sigill(&out).contains("no RV64 frame on the frame buffer"));
    assert_eq!(out.crashes.len(), 2, "the parent and the child: {:#?}", out.crashes);
}

/// The record of an RV64 frame needs room in the frame buffer like any frame (`docs/abi.md`
/// §8.1). Here the function that forked leaves 16 bytes of it.
#[test]
fn a_frame_buffer_without_room_for_the_record_is_sigill() {
    let (mut p, cells) = prog();
    let top = kernel_block::FRAME_BUF_TOP_OFFSET;
    let fill = kb_store(top, &[&kb_load(kernel_block::FRAME_BUF_END_OFFSET)[..], &i64c(16), &[0x7d]].concat());
    let forks = forks(&mut p, &cells, &fill);
    let mut code = Code::default();
    let target = code.func(&around(&call_entry(forks)));

    once(&mut p, &code, &cells, |_| {});
    let _ = call_code(&mut p, target, X, cells.result);
    let out = run_wasm(&p.finish(), &["/bin/test"], &[], b"");
    assert!(dies_of_sigill(&out).contains("no room in the frame buffer"));
    assert!(out.stdout.is_empty());
}
