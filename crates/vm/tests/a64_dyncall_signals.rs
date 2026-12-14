//! Signal handlers and `fork` under generated AArch64 code (`docs/abi.md` §12.9,
//! `docs/arch.md` §8.6, §8.7). The kernel calls the program's `__submilli_signal_poll` for
//! the code when its time slice ends with a signal waiting, and after an `svc`. A thread
//! that forks under the code leaves through the interpreter's frame and comes back into it,
//! in the parent and in the child, with the hart it had.

// A failed step in a test should stop it with a message; offsets are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

mod a64_dyncall;
mod support;

use a64_dyncall::asm::{
    LR, RET, SP, SVC, X16, X19, X20, add, addi, blr, bne, calling, cbz, fmov_d_x, fmov_x_d, ldr, mov, movz, str,
    subsi,
};
use a64_dyncall::forking::{
    Cells, END, I64, IF, LOCAL_GET, LOCAL_SET, REWINDING, RUNNING, STACK, X, call_code, call_func, fork_once,
    forks, i64c, kb_load, load, once, prog, record, return_if_unwinding, set_state, state_is, store,
};
use a64_dyncall::{Code, Guest, RX, STACK_POINTER, V, generates_aarch64, record_stack_pointer, with_signal_poll};
use support::{Arg, TargetHeader, WasmProg, decode_i64s, kernel_block, linux, nr, push_sleb};

// Every guest runs twice: interpreted, and translated (`docs/arch.md` §8.13).
use a64_dyncall::run_wasm;
use wasmos_abi::signal::{SIGCHLD, SIGUSR1};
use wasmos_kernel::signal::SIGKILL;

/// `i64.store` of `value` at `addr`.
fn store_at(b: &mut Vec<u8>, addr: i64, value: &[u8]) {
    b.push(0x42);
    push_sleb(b, addr);
    b.extend_from_slice(value);
    b.extend_from_slice(&[0x37, 0x03, 0x00]);
}

/// The body of `void handler(void)` that sets the 8 bytes at `flag` to 1, then runs `more`.
fn sets_flag(flag: i64, more: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    store_at(&mut b, flag, &[0x42, 0x01]);
    b.extend_from_slice(more);
    b
}

/// Installs `handler` for `SIGUSR1`.
fn on_usr1(p: &mut WasmProg, handler: u64) {
    let action = p.data(&[handler.to_le_bytes(), [0; 8], [0; 8], [0; 8]].concat());
    p.sys("SYS_rt_sigaction", &[Arg::I32(i32::from(SIGUSR1)), Arg::I64(action), Arg::I64(0), Arg::I64(8)]);
    p.drop_top();
}

/// Records the 8 bytes at `addr`.
fn record_at(p: &mut WasmProg, addr: i64) {
    let loc = p.local_i64();
    p.load_i64_at(addr);
    p.local_set(loc);
    p.record_local_i64(loc);
}

/// AArch64 code spins on a flag that only a handler sets, and nothing but the end of its
/// time slice stops it: no call out, no `svc`. A child signals its parent 20 ms into the
/// loop. The handler runs at the next yield, and the loop then sees the flag and returns.
/// Should it not, the child kills its parent after 5 s.
#[test]
fn a_tight_loop_is_preempted_and_interrupted_by_a_signal_handler() {
    let mut p = WasmProg::new().with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED).with_kernel_block();
    let flag = p.scratch(8);
    let handler = p.add_table_func(&[], &[], &[], sets_flag(flag, &[]));
    with_signal_poll(&mut p);
    let status = p.scratch(8);
    let nap = p.data(&[0_i64.to_le_bytes(), 20_000_000_i64.to_le_bytes()].concat());
    let patience = p.data(&[5_i64.to_le_bytes(), 0_i64.to_le_bytes()].concat());

    // long spin(long *flag) { while (!*flag) ; return *flag; }
    let mut code = Code::default();
    let spin = code.func(&[ldr(9, 0, 0), cbz(9, -4), mov(0, 9), RET]);

    let fork_res = p.fork_after(|_| {});
    p.in_child(fork_res, |p| {
        p.sys("SYS_nanosleep", &[Arg::I64(nap), Arg::I64(0)]);
        p.drop_top();
        p.sys("SYS_getppid", &[]);
        let parent = p.local_i64();
        p.local_set(parent);
        p.sys("SYS_kill", &[Arg::WrapLocalI64(parent), Arg::I32(i32::from(SIGUSR1))]);
        p.drop_top();
        p.sys("SYS_nanosleep", &[Arg::I64(patience), Arg::I64(0)]);
        p.drop_top();
        p.sys("SYS_kill", &[Arg::WrapLocalI64(parent), Arg::I32(i32::from(SIGKILL))]);
        p.drop_top();
    });
    on_usr1(&mut p, handler);
    generates_aarch64(&mut p);
    a64_dyncall::map(&mut p, &code, RX | linux::PROT_WRITE);
    a64_dyncall::call(&mut p, "j_j", &[V::I64(flag)], spin);
    p.sys("SYS_kill", &[Arg::WrapLocalI64(fork_res), Arg::I32(i32::from(SIGKILL))]);
    p.drop_top();
    p.sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(status), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    record_at(&mut p, status);

    let out = run_wasm(&p.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    let killed = i64::from(SIGKILL);
    assert_eq!(decode_i64s(&out.stdout), [1, killed], "the loop saw the handler's flag before the child gave up");
}

/// A signal an `svc` raises is handled before the next instruction, on the stack of the
/// code: its frame is below the code's `sp`, not below the `__stack_pointer` of the
/// WebAssembly code that called it, which is the same afterwards.
#[test]
fn a_signal_an_svc_raises_is_handled_before_the_next_instruction_below_the_code_stack() {
    let mut p = WasmProg::new().with_kernel_block();
    let (flag, seen_sp) = (p.scratch(8), p.scratch(8));
    let stack = p.scratch(8192);
    let top = stack + 8192;
    // The handler also records the stack it runs on.
    let mut more = Vec::new();
    store_at(&mut more, seen_sp, &[0x23, STACK_POINTER]);
    let handler = p.add_table_func(&[], &[], &[], sets_flag(flag, &more));
    with_signal_poll(&mut p);

    // long raise_on(long *flag, void *stack): kill(getpid(), SIGUSR1) with `sp` at `stack`,
    // and return what the flag is right after.
    let mut code = Code::default();
    let raise_on = code.func(&[
        mov(10, 0),
        addi(9, SP, 0),
        addi(SP, 1, 0),
        movz(8, nr::GETPID as u16, 0),
        SVC,
        movz(1, u16::from(SIGUSR1), 0),
        movz(8, nr::KILL as u16, 0),
        SVC,
        addi(SP, 9, 0),
        ldr(0, 10, 0),
        RET,
    ]);

    let mut guest = Guest::from_prog(p, &code);
    on_usr1(&mut guest.p, handler);
    record_stack_pointer(&mut guest.p);
    guest.call("j_jj", &[V::I64(flag), V::I64(top)], raise_on);
    record_stack_pointer(&mut guest.p);
    record_at(&mut guest.p, seen_sp);

    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    let got = decode_i64s(&out.stdout);
    let [before, flag, after, seen] = got[..] else { panic!("{got:?}") };
    assert_eq!(flag, 1, "the handler ran before the load after the `svc`");
    assert_eq!(before, after, "the WebAssembly caller's __stack_pointer");
    assert!(stack < seen && seen < top && seen % 16 == 0, "the handler ran at {seen:#x}, not below {top:#x}");
}

/// Says the code is AArch64, in an instrumented `_start`, when it is entered for the first
/// time. A child has it from its parent.
fn says_aarch64(p: &mut WasmProg) {
    p.raw(&[&state_is(REWINDING)[..], &[0x45], &IF].concat());
    generates_aarch64(p);
    p.raw(&[END]);
}

/// `long f(long x, long *out)`, in AArch64 code: it does `fork`, which leaves the result of
/// a `fork` in `x0`, stores that at `out`, and returns `3 * x + 3`. The sum is of `x` from
/// its stack frame, `x + 1` from a callee-saved register and `x + 2` from a callee-saved
/// SIMD register, so it is right only if the hart and its stack are what they were.
fn around(fork: &[u32]) -> Vec<u32> {
    let mut words = vec![
        addi(SP, SP, -48),
        str(LR, SP, 40),
        str(X19, SP, 32),
        str(X20, SP, 24),
        str(0, SP, 8),
        addi(X19, 0, 1),
        mov(X20, 1),
        addi(9, 0, 2),
        fmov_d_x(8, 9),
    ];
    words.extend_from_slice(fork);
    words.extend([
        str(0, X20, 0),
        ldr(9, SP, 8),
        add(9, 9, X19),
        fmov_x_d(10, 8),
        add(0, 9, 10),
        ldr(X20, SP, 24),
        ldr(X19, SP, 32),
        ldr(LR, SP, 40),
        addi(SP, SP, 48),
        RET,
    ]);
    words
}

fn fork_once_a64(mut p: WasmProg, cells: &Cells, code: &Code, target: u64) -> (a64_dyncall::forking::Seen, a64_dyncall::forking::Seen, i64) {
    says_aarch64(&mut p);
    fork_once(p, cells, code, target)
}

/// AArch64 code calls a WebAssembly function that forks, and returns correctly in the parent
/// and in the child.
#[test]
fn code_that_calls_a_function_that_forks_returns_in_parent_and_child() {
    let (mut p, cells) = prog();
    let forks = forks(&mut p, &cells, &[]);
    let mut code = Code::default();
    let target = code.func(&around(&[movz(X16, forks as u16, 0), blr(X16)]));

    let (child, parent, status) = fork_once_a64(p, &cells, &code, target);
    assert_eq!(status, 0, "the child exited with 0");
    assert_eq!(child.fork, 0, "{child:?}");
    assert!(parent.fork > 1, "the child's pid: {parent:?}");
    for seen in [&child, &parent] {
        // The frame, the callee-saved register and the SIMD register of the code.
        assert_eq!(seen.res, 3 * X + 3, "{seen:?}");
        // `fork` returned with `__stack_pointer` where it was when `fork` was called: below
        // the code's 48-byte frame and the function's 48-byte one.
        assert_eq!(seen.at_fork, seen.start_sp - 96, "{seen:?}");
        assert_eq!(seen.after_fork, seen.at_fork, "{seen:?}");
        // And `_start` has its own again once the code has returned.
        assert_eq!(seen.sp, seen.start_sp, "{seen:?}");
    }
}

/// An `svc` that forks: `clone(SIGCHLD)` from AArch64 code. The interpreter is the place the
/// thread unwinds from, and the call returns the pid in the parent and 0 in the child with no
/// register changed but `x0`, a temporary and the condition flags included.
#[test]
fn an_svc_that_forks_returns_in_parent_and_child() {
    let (p, cells) = prog();
    let clone = [
        movz(8, nr::CLONE as u16, 0),
        movz(0, u16::from(SIGCHLD), 0),
        movz(1, 0, 0),
        movz(2, 0, 0),
        movz(3, 0, 0),
        movz(4, 0, 0),
        movz(11, 77, 0),
        // cmp x11, #77: Z is set.
        subsi(31, 11, 77),
        SVC,
        add(X19, X19, 11),
        bne(8),
        addi(X19, X19, 0x15),
    ];
    let mut code = Code::default();
    let target = code.func(&around(&clone));

    let (child, parent, status) = fork_once_a64(p, &cells, &code, target);
    assert_eq!(status, 0);
    assert_eq!(child.fork, 0, "{child:?}");
    assert!(parent.fork > 1, "the child's pid: {parent:?}");
    for seen in [&child, &parent] {
        assert_eq!(seen.res, 3 * X + 3 + 77 + 0x15, "{seen:?}");
        assert_eq!(seen.sp, seen.start_sp, "{seen:?}");
    }
}

/// A function that forks twice while AArch64 code waits for it: the call the code made is
/// made again when the thread rewinds, comes back unwinding a second time, and is made a
/// third time. Each child and the parent get their own result through the code.
#[test]
fn a_function_called_from_the_code_forks_twice_before_it_returns() {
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
    let target = code.func(&calling(
        forks_twice,
        32,
        &[str(X19, SP, 8), movz(X19, 100, 0)],
        &[add(0, 0, X19), ldr(X19, SP, 8)],
    ));

    says_aarch64(&mut p);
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
