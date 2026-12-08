//! M4-09: signal handlers interrupt RV64 code (`docs/abi.md` §10.2, §12.4, `docs/arch.md`
//! §8.6). The kernel calls the program's `__submilli_signal_poll` for the code when its time
//! slice ends with a signal waiting, and after an `ecall`, and makes an `ecall` that a handler
//! with `SA_RESTART` interrupted again.

// A failed step in a test should stop it with a message; offsets are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

mod rv64_dyncall;
mod support;

use rv64_dyncall::asm::{ECALL, addi, b_type};
use rv64_dyncall::{
    A0, A1, A2, A3, A7, Code, Guest, INTERPRETED, RET, RX, SP, STACK_POINTER, T0, T1, TRANSLATED, V, add, ld,
    record_caught, record_stack_pointer, throwing, try_catching, with_signal_poll,
};
use support::{
    Arg, Errno, TargetHeader, WasmProg, decode_i64s, linux, nr, push_sleb, push_uleb, run_wasm_with_limits,
};

// Every guest runs twice: interpreted, and translated (`docs/arch.md` §8.13).
use rv64_dyncall::run_wasm;
use wasmos_abi::signal::{SA_RESTART, SIGUSR1, SIG_SETMASK};
use wasmos_kernel::signal::SIGKILL;

/// `i64.store` of the value on the stack at `addr`.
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

/// A `struct sigaction` with `handler` and `flags`, and no mask.
fn action(p: &mut WasmProg, handler: u64, flags: u64) -> i64 {
    p.data(&[handler.to_le_bytes(), flags.to_le_bytes(), [0; 8], [0; 8]].concat())
}

fn sigaction(p: &mut WasmProg, signal: u8, action: i64) {
    p.sys("SYS_rt_sigaction", &[Arg::I32(i32::from(signal)), Arg::I64(action), Arg::I64(0), Arg::I64(8)]);
    p.drop_top();
}

/// Records the 8 bytes at `addr`.
fn record_at(p: &mut WasmProg, addr: i64) {
    let loc = p.local_i64();
    p.load_i64_at(addr);
    p.local_set(loc);
    p.record_local_i64(loc);
}

/// The "done when" of M4-09. RV64 code spins on a flag that only a handler sets, and nothing
/// but the end of its time slice stops it: no call out, no `ecall`. A child signals its
/// parent 20 ms into the loop. The handler runs at the next yield, and the loop then sees the
/// flag and returns. Should it not, the child kills its parent after 5 s.
#[test]
fn a_tight_rv64_loop_is_preempted_and_interrupted_by_a_signal_handler() {
    let mut p = WasmProg::new().with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED).with_kernel_block();
    let flag = p.scratch(8);
    let handler = p.add_table_func(&[], &[], &[], sets_flag(flag, &[]));
    let usr1 = action(&mut p, handler, 0);
    with_signal_poll(&mut p);
    let status = p.scratch(8);
    let nap = p.data(&[0_i64.to_le_bytes(), 20_000_000_i64.to_le_bytes()].concat());
    let patience = p.data(&[5_i64.to_le_bytes(), 0_i64.to_le_bytes()].concat());

    // long spin(long *flag) { while (!*flag) ; return *flag; }
    let mut code = Code::default();
    let spin = code.func(&[ld(T0, A0, 0), b_type(0, T0, 0, -4), add(A0, T0, 0), RET]);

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
    sigaction(&mut p, SIGUSR1, usr1);
    rv64_dyncall::map(&mut p, &code, RX | linux::PROT_WRITE);
    rv64_dyncall::call(&mut p, "j_j", &[V::I64(flag)], spin);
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

/// A signal an `ecall` raises is handled before the next instruction, on the stack of the
/// RV64 code: its frame is below the code's `sp`, not below the `__stack_pointer` of the
/// WebAssembly code that called it, which is the same afterwards.
#[test]
fn a_signal_an_ecall_raises_is_handled_before_the_next_instruction_below_the_code_stack() {
    let mut p = WasmProg::new().with_kernel_block();
    let (flag, seen_sp) = (p.scratch(8), p.scratch(8));
    let stack = p.scratch(8192);
    let top = stack + 8192;
    // The handler also records the stack it runs on.
    let mut more = Vec::new();
    store_at(&mut more, seen_sp, &[0x23, STACK_POINTER]);
    let handler = p.add_table_func(&[], &[], &[], sets_flag(flag, &more));
    let usr1 = action(&mut p, handler, 0);
    with_signal_poll(&mut p);

    // long raise_on(long *flag, void *stack): kill(getpid(), SIGUSR1) with `sp` at `stack`,
    // and return what the flag is right after.
    let mut code = Code::default();
    let raise_on = code.func(&[
        add(T1, A0, 0),
        add(T0, SP, 0),
        add(SP, A1, 0),
        addi(A7, 0, nr::GETPID as i32),
        ECALL,
        addi(A1, 0, i32::from(SIGUSR1)),
        addi(A7, 0, nr::KILL as i32),
        ECALL,
        add(SP, T0, 0),
        ld(A0, T1, 0),
        RET,
    ]);

    let mut guest = Guest::from_prog(p, &code);
    sigaction(&mut guest.p, SIGUSR1, usr1);
    record_stack_pointer(&mut guest.p);
    guest.call("j_jj", &[V::I64(flag), V::I64(top)], raise_on);
    record_stack_pointer(&mut guest.p);
    record_at(&mut guest.p, seen_sp);

    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    let got = decode_i64s(&out.stdout);
    let [before, flag, after, seen] = got[..] else { panic!("{got:?}") };
    assert_eq!(flag, 1, "the handler ran before the load after the `ecall`");
    assert_eq!(before, after, "the WebAssembly caller's __stack_pointer");
    assert!(stack < seen && seen < top && seen % 16 == 0, "the handler ran at {seen:#x}, not below {top:#x}");
}

/// An `ecall` that a signal interrupts runs the handler, and then is made again if the
/// handler has `SA_RESTART`: the `read` of an empty pipe returns what the handler wrote to
/// it. Without the flag the call returns `-EINTR` after the handler has run.
#[test]
fn an_interrupted_ecall_runs_the_handler_and_is_made_again_with_sa_restart() {
    for (flags, want) in [(SA_RESTART, 8), (0, Errno::Eintr.to_syscall_ret())] {
        let mut p = WasmProg::new().with_kernel_block();
        let (flag, fds, buf) = (p.scratch(8), p.scratch(8), p.scratch(8));
        let message = p.data(b"handled!");
        // The handler sets the flag and writes to the pipe, descriptor 4.
        let write = p.import_sys("SYS_write");
        let mut more = vec![0x41, 0x04, 0x42];
        push_sleb(&mut more, message);
        more.extend_from_slice(&[0x42, 0x08, 0x10]);
        push_uleb(&mut more, u64::from(write));
        more.push(0x1a);
        let handler = p.add_table_func(&[], &[], &[], sets_flag(flag, &more));
        let usr1 = action(&mut p, handler, flags);
        with_signal_poll(&mut p);

        // long read3(void *buf): read(3, buf, 8).
        let mut code = Code::default();
        let read3 = code.func(&[
            add(A1, A0, 0),
            addi(A0, 0, 3),
            addi(A2, 0, 8),
            addi(A7, 0, nr::READ as i32),
            ECALL,
            RET,
        ]);

        let mut guest = Guest::from_prog(p, &code);
        let p = &mut guest.p;
        sigaction(p, SIGUSR1, usr1);
        p.sys("SYS_pipe2", &[Arg::I64(fds), Arg::I32(0)]);
        p.drop_top();
        // The signal is pending from here on: nothing runs a handler before the `ecall`.
        p.sys("SYS_getpid", &[]);
        let pid = p.local_i64();
        p.local_set(pid);
        p.sys("SYS_kill", &[Arg::WrapLocalI64(pid), Arg::I32(i32::from(SIGUSR1))]);
        p.drop_top();
        guest.call("j_j", &[V::I64(buf)], read3);
        record_at(&mut guest.p, flag);
        record_at(&mut guest.p, buf);

        let wasm = guest.finish();
        for limits in [INTERPRETED, TRANSLATED] {
            let out = run_wasm_with_limits(&wasm, limits);
            assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
            let got = decode_i64s(&out.stdout);
            let [read, flag, text] = got[..] else { panic!("{got:?}") };
            // Translated code has a preemption check where it is entered, and a time slice
            // that ends there delivers the signal before the `ecall`. The pipe then has the
            // handler's message, and the `read` returns it whatever the flags.
            let early = limits == TRANSLATED && read == 8;
            assert!(flag == 1 && (read == want || early), "flags {flags:#x}: read {read}, flag {flag}");
            let text = text.to_le_bytes();
            if flags == SA_RESTART || early {
                assert_eq!(&text, b"handled!");
            } else {
                assert_eq!(text, [0; 8], "the interrupted read returned nothing");
            }
        }
    }
}

/// What a handler that leaves by a jump throws. It has no byte a terminal would rewrite.
const THROWN: i64 = 0x6042;

/// M4-11: a handler that interrupted RV64 code leaves through `siglongjmp`, which is a
/// `throw` (`docs/abi.md` §10.3, §11). The loop is the one of the first test and never ends
/// by itself: the exception passes the poll the kernel called and the interpreter's frame,
/// and arrives at the `try_table` of the function that called the code.
#[test]
fn a_handler_jumps_out_of_a_tight_rv64_loop_to_the_function_that_called_it() {
    let mut p = WasmProg::new().with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED).with_kernel_block();
    let tag = p.add_tag();
    let flag = p.scratch(8);
    let mut thrown = vec![0x42];
    push_sleb(&mut thrown, THROWN);
    let handler = p.add_table_func(&[], &[], &[], throwing(tag, &thrown));
    let usr1 = action(&mut p, handler, 0);
    with_signal_poll(&mut p);
    let status = p.scratch(8);
    let nap = p.data(&[0_i64.to_le_bytes(), 20_000_000_i64.to_le_bytes()].concat());
    let patience = p.data(&[5_i64.to_le_bytes(), 0_i64.to_le_bytes()].concat());

    let mut code = Code::default();
    let spin = code.func(&[ld(T0, A0, 0), b_type(0, T0, 0, -4), add(A0, T0, 0), RET]);
    let next = code.func(&[addi(A0, A0, 1), RET]);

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
    sigaction(&mut p, SIGUSR1, usr1);
    rv64_dyncall::map(&mut p, &code, RX | linux::PROT_WRITE);
    record_stack_pointer(&mut p);
    p.raw(&try_catching(tag));
    rv64_dyncall::call(&mut p, "j_j", &[V::I64(flag)], spin);
    record_caught(&mut p);
    record_stack_pointer(&mut p);
    rv64_dyncall::call(&mut p, "j_j", &[V::I64(1)], next);
    p.sys("SYS_kill", &[Arg::WrapLocalI64(fork_res), Arg::I32(i32::from(SIGKILL))]);
    p.drop_top();
    p.sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(status), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    record_at(&mut p, status);

    let out = run_wasm(&p.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    let got = decode_i64s(&out.stdout);
    let [before, caught, after, next, status] = got[..] else { panic!("{got:?}") };
    assert_eq!(caught, THROWN, "the handler's jump, and not the end of the loop");
    assert_eq!(before, after, "the __stack_pointer of the function that called the code");
    assert_eq!((next, status), (2, i64::from(SIGKILL)), "code runs afterwards; the child did not give up");
}

/// The same after an `ecall`, and what the jump leaves behind. The handler never came to
/// `rt_sigreturn`, so its signal is still blocked, as after a `longjmp` on Linux: raised
/// again it stays pending and the code returns. When the code unblocks it with an `ecall`,
/// the handler runs after that call and jumps again.
#[test]
fn a_handler_jumps_out_after_an_ecall_and_again_once_its_signal_is_unblocked() {
    let mut p = WasmProg::new().with_kernel_block();
    let tag = p.add_tag();
    let mut thrown = vec![0x42];
    push_sleb(&mut thrown, THROWN);
    let handler = p.add_table_func(&[], &[], &[], throwing(tag, &thrown));
    let usr1 = action(&mut p, handler, 0);
    let no_signals = p.scratch(8);
    with_signal_poll(&mut p);

    let mut code = Code::default();
    // long raise(void) { return kill(getpid(), SIGUSR1); }
    let raise = code.func(&[
        addi(A7, 0, nr::GETPID as i32),
        ECALL,
        addi(A1, 0, i32::from(SIGUSR1)),
        addi(A7, 0, nr::KILL as i32),
        ECALL,
        RET,
    ]);
    // long unblock(sigset_t *none) { return rt_sigprocmask(SIG_SETMASK, none, NULL, 8); }
    let unblock = code.func(&[
        add(A1, A0, 0),
        addi(A0, 0, SIG_SETMASK),
        addi(A2, 0, 0),
        addi(A3, 0, 8),
        addi(A7, 0, nr::RT_SIGPROCMASK as i32),
        ECALL,
        RET,
    ]);

    let mut guest = Guest::from_prog(p, &code);
    sigaction(&mut guest.p, SIGUSR1, usr1);
    record_stack_pointer(&mut guest.p);
    for (sig, args, target) in [("j_v", &[][..], raise), ("j_v", &[], raise), ("j_j", &[V::I64(no_signals)], unblock)] {
        guest.p.raw(&try_catching(tag));
        guest.call(sig, args, target);
        record_caught(&mut guest.p);
    }
    record_stack_pointer(&mut guest.p);

    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    let got = decode_i64s(&out.stdout);
    let [before, first, blocked, not_thrown, second, after] = got[..] else { panic!("{got:?}") };
    assert_eq!(first, THROWN, "the handler ran after the `kill` and jumped");
    assert_eq!((blocked, not_thrown), (0, -1), "raised while blocked, the signal waits and `kill` returns");
    assert_eq!(second, THROWN, "the handler ran after the `rt_sigprocmask` that unblocked it");
    assert_eq!(before, after, "the __stack_pointer of the function that called the code");
}
