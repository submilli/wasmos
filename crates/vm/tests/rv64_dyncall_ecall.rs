//! M4-08: system calls from RV64 code (`docs/abi.md` §12.4, `docs/arch.md` §8.5), and the two
//! things that go with them: `fork` is refused while RV64 frames are on the stack of a program
//! linked without `--dyncall-may-fork`, and code that only makes system calls or calls out is
//! preempted like any other.

// A failed step in a test should stop it with a message; offsets are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

mod rv64_dyncall;
mod support;

use rv64_dyncall::asm::{ECALL, addi, j_type};
use rv64_dyncall::{A0, A1, A7, Code, Guest, RA, RET, RX, SP, T1, V, add, calling, jalr};
use support::{Arg, Errno, PAGE_SIZE, TargetHeader, WasmProg, decode_i64s, linux, nr, push_uleb};

// Every guest runs twice: interpreted, and translated (`docs/arch.md` §8.13).
use rv64_dyncall::run_wasm;
use wasmos_abi::RESTART_SYSCALL;
use wasmos_abi::signal::{SA_RESTART, SIGCHLD, SIGUSR1};
use wasmos_kernel::signal::SIGKILL;
use wasmos_vm::ForkRefusalReason;

const FI: u32 = TargetHeader::FLAG_FORK_INSTRUMENTED;
const FFT: u32 = TargetHeader::FLAG_FORK_FROM_TABLE;

const I32: u8 = 0x7f;
const I64: u8 = 0x7e;

/// `long syscall(long nr, long a, long b, long c, long d, long e, long f)` in RV64 code: the
/// number to a7, the arguments down one register each, `ecall`.
fn syscall() -> Vec<u32> {
    let mut words = vec![add(A7, A0, 0)];
    words.extend((0..6).map(|arg| add(A0 + arg, A1 + arg, 0)));
    words.extend([ECALL, RET]);
    words
}

/// The gate signature of [`syscall`], and its arguments: `nr` and up to six more.
const SYSCALL: &str = "j_jjjjjjj";

fn syscall_args(nr: u32, args: &[i64]) -> [V; 7] {
    let mut all = [V::I64(0); 7];
    all[0] = V::I64(i64::from(nr));
    for (slot, &arg) in all[1..].iter_mut().zip(args) {
        *slot = V::I64(arg);
    }
    all
}

/// Records the 8 bytes at `addr`.
fn record_at(p: &mut WasmProg, addr: i64) {
    let loc = p.local_i64();
    p.load_i64_at(addr);
    p.local_set(loc);
    p.record_local_i64(loc);
}

#[test]
fn an_ecall_is_a_system_call_with_its_number_in_a7() {
    let mut code = Code::default();
    let syscall = code.func(&syscall());
    // getpid() + a1: an `ecall` changes a0 and no other register.
    let keeps = code.func(&[addi(A7, 0, nr::GETPID as i32), addi(A1, 0, 40), ECALL, add(A0, A0, A1), RET]);

    let mut guest = Guest::new(&code);
    let text = guest.p.data(b"rv64 ok\n");
    let anon = i64::from(linux::MAP_PRIVATE | linux::MAP_ANONYMOUS);
    let rw = i64::from(linux::PROT_READ | linux::PROT_WRITE);
    guest.call(SYSCALL, &syscall_args(nr::WRITE, &[1, text, 8]), syscall);
    guest.call(SYSCALL, &syscall_args(nr::GETPID, &[]), syscall);
    guest.call("j_v", &[], keeps);
    // All six arguments arrive: a mapping with no file behind it.
    guest.call(SYSCALL, &syscall_args(nr::MMAP, &[0, PAGE_SIZE.cast_signed(), rw, anon, -1, 0]), syscall);
    // A number the kernel does not have, and one that only looks like `getpid` in its low
    // half: the number is all of a7.
    guest.call(SYSCALL, &syscall_args(9999, &[]), syscall);
    guest.call(SYSCALL, &[V::I64((1 << 32) | i64::from(nr::GETPID)), V::I64(0), V::I64(0), V::I64(0), V::I64(0), V::I64(0), V::I64(0)], syscall);

    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    let got = decode_i64s(&out.stdout);
    let [text, written, pid, kept, mapped, unknown, wide] = got[..] else { panic!("{got:?}") };
    assert_eq!(text.to_le_bytes(), *b"rv64 ok\n");
    assert_eq!((written, pid, kept), (8, 1, 41));
    assert!(mapped > rv64_dyncall::CODE.cast_signed() && mapped % PAGE_SIZE.cast_signed() == 0, "mmap returned {mapped:#x}");
    let enosys = Errno::Enosys.to_syscall_ret();
    assert_eq!((unknown, wide), (enosys, enosys));
}

/// A system call that blocks suspends the fiber of its thread like any other: a sleep takes
/// its time, and a `read` from an empty pipe returns when another process writes.
#[test]
fn a_blocking_system_call_from_rv64_code_waits_and_returns() {
    let mut code = Code::default();
    let syscall = code.func(&syscall());

    let mut guest = Guest::new(&code);
    let (before, after) = (guest.p.scratch(16), guest.p.scratch(16));
    let nap = guest.p.data(&[0_i64.to_le_bytes(), 30_000_000_i64.to_le_bytes()].concat());
    guest.p.sys("SYS_clock_gettime", &[Arg::I32(1), Arg::I64(before)]);
    guest.p.drop_top();
    guest.call(SYSCALL, &syscall_args(nr::NANOSLEEP, &[nap, 0]), syscall);
    guest.p.sys("SYS_clock_gettime", &[Arg::I32(1), Arg::I64(after)]);
    guest.p.drop_top();
    for addr in [before, before + 8, after, after + 8] {
        record_at(&mut guest.p, addr);
    }
    let out = rv64_dyncall::run_wasm_reading_clocks(&guest.finish());
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    let got = decode_i64s(&out.stdout);
    let [slept, s0, n0, s1, n1] = got[..] else { panic!("{got:?}") };
    assert_eq!(slept, 0);
    let elapsed = (s1 - s0) * 1_000_000_000 + n1 - n0;
    assert!(elapsed >= 30_000_000, "a 30 ms sleep took {elapsed} ns");

    // The child reads from a pipe its parent writes to 20 ms later. The first pipe of a
    // process is descriptors 3 and 4.
    let mut p = WasmProg::new().with_flags(FI).with_kernel_block();
    let (fds, buf, status) = (p.scratch(8), p.scratch(8), p.scratch(8));
    let nap = p.data(&[0_i64.to_le_bytes(), 20_000_000_i64.to_le_bytes()].concat());
    let message = p.data(b"wake up!");
    let fork_res = p.fork_after(|p| {
        p.sys("SYS_pipe2", &[Arg::I64(fds), Arg::I32(0)]);
        p.drop_top();
    });
    p.in_child(fork_res, |p| {
        rv64_dyncall::map(p, &code, RX | linux::PROT_WRITE);
        rv64_dyncall::call(p, SYSCALL, &syscall_args(nr::READ, &[3, buf, 8]), syscall);
        record_at(p, buf);
    });
    p.sys("SYS_nanosleep", &[Arg::I64(nap), Arg::I64(0)]);
    p.drop_top();
    p.sys("SYS_write", &[Arg::I32(4), Arg::I64(message), Arg::I64(8)]);
    p.drop_top();
    p.sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(status), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    record_at(&mut p, fds);
    record_at(&mut p, status);

    let out = run_wasm(&p.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    let got = decode_i64s(&out.stdout);
    let [read, text, fds, status] = got[..] else { panic!("{got:?}") };
    assert_eq!(fds, (4 << 32) | 3, "the pipe is not descriptors 3 and 4");
    assert_eq!((read, text.to_le_bytes(), status), (8, *b"wake up!", 0));
}

/// `sigaltstack` asks where the stack of its caller is. For RV64 code that is the `sp` of the
/// hart, not the `__stack_pointer` of the WebAssembly code that called it.
#[test]
fn a_system_call_sees_the_stack_pointer_of_the_rv64_code() {
    let mut code = Code::default();
    // int flags_at(long sp, stack_t *old): `sigaltstack(NULL, old)` with `sp` as given.
    let flags_at = code.func(&[
        add(T1, SP, 0),
        add(SP, A0, 0),
        addi(A7, 0, nr::SIGALTSTACK as i32),
        addi(A0, 0, 0),
        ECALL,
        add(SP, T1, 0),
        RET,
    ]);
    // The same on the stack the code was called with.
    let flags_here = code.func(&[addi(A7, 0, nr::SIGALTSTACK as i32), add(A1, A0, 0), addi(A0, 0, 0), ECALL, RET]);

    let mut guest = Guest::new(&code);
    let alt = guest.p.scratch(4096);
    let stack = guest.p.data(&[alt.to_le_bytes(), [0; 8], 4096_i64.to_le_bytes()].concat());
    let old = guest.p.scratch(24);
    guest.p.sys("SYS_sigaltstack", &[Arg::I64(stack), Arg::I64(0)]);
    guest.p.drop_top();
    for (sig, args, target) in [
        ("j_jj", vec![V::I64(alt + 2048), V::I64(old)], flags_at),
        ("j_j", vec![V::I64(old)], flags_here),
    ] {
        guest.call(sig, &args, target);
        // `ss_flags` is the 32-bit field after the pointer.
        let flags = guest.p.local_i64();
        guest.p.load_i32_sext_at(old + 8);
        guest.p.local_set(flags);
        guest.p.record_local_i64(flags);
    }
    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    // Each call returns 0; SS_ONSTACK is 1.
    assert_eq!(decode_i64s(&out.stdout), [0, 1, 0, 0]);
}

#[test]
fn exit_group_from_rv64_code_ends_the_process() {
    let mut code = Code::default();
    let syscall = code.func(&syscall());
    let mut guest = Guest::new(&code);
    guest.call(SYSCALL, &syscall_args(nr::EXIT_GROUP, &[7]), syscall);
    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 7, "crashes: {:#?}", out.crashes);
    assert!(out.stdout.is_empty(), "the call returned");
    assert!(out.crashes.is_empty());
}

/// The restart code is for libc, which makes the call again once the handler has run. RV64
/// code never sees it. In a module without `__submilli_signal_poll` no handler can run inside
/// RV64 code, so its call was interrupted; `rv64_dyncall_signals.rs` has the module with one.
#[test]
fn without_a_signal_poll_an_interrupted_system_call_is_eintr_in_rv64_code() {
    let mut p = WasmProg::new().with_kernel_block();
    // void handler(int signal) {}, installed with SA_RESTART.
    let handler = p.add_table_func(&[I32], &[], &[], Vec::new());
    let action = p.data(&[handler.to_le_bytes(), SA_RESTART.to_le_bytes(), [0; 8], [0; 8]].concat());
    let (fds, buf) = (p.scratch(8), p.scratch(8));
    let mut code = Code::default();
    let syscall = code.func(&syscall());

    let mut guest = Guest::from_prog(p, &code);
    let p = &mut guest.p;
    p.sys("SYS_rt_sigaction", &[Arg::I32(i32::from(SIGUSR1)), Arg::I64(action), Arg::I64(0), Arg::I64(8)]);
    p.drop_top();
    p.sys("SYS_pipe2", &[Arg::I64(fds), Arg::I32(0)]);
    p.drop_top();
    // The signal is pending from here on: nothing in this program runs its handler.
    p.sys("SYS_getpid", &[]);
    let pid = p.local_i64();
    p.local_set(pid);
    p.sys("SYS_kill", &[Arg::WrapLocalI64(pid), Arg::I32(i32::from(SIGUSR1))]);
    p.drop_top();
    // A read from the empty pipe, by the import and by an `ecall`.
    let _ = p.record_sys("SYS_read", &[Arg::I32(3), Arg::I64(buf), Arg::I64(8)]);
    guest.call(SYSCALL, &syscall_args(nr::READ, &[3, buf, 8]), syscall);

    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    assert_eq!(decode_i64s(&out.stdout), [RESTART_SYSCALL, Errno::Eintr.to_syscall_ret()]);
}

/// Without `DYNCALL_MAY_FORK` the WebAssembly frames above a gate are not instrumented, so
/// the kernel refuses a `fork` while a thread has RV64 frames: from an `ecall`, and from a
/// WebAssembly function the code calls. The process goes on. `rv64_dyncall_fork.rs` has the
/// forks of a program with the flag.
#[test]
fn fork_under_rv64_frames_is_refused_without_the_flag() {
    let mut p = WasmProg::new().with_flags(FI | FFT).with_kernel_block();
    // long do_fork(void) { return SYS_fork(); }
    let sys_fork = p.import_sys("SYS_fork");
    let mut body = vec![0x10];
    push_uleb(&mut body, u64::from(sys_fork));
    let do_fork = p.add_table_func(&[], &[I64], &[], body);

    let mut code = Code::default();
    let syscall = code.func(&syscall());
    let via_table = code.func(&calling(do_fork, 16, &[], &[]));

    let mut guest = Guest::from_prog(p, &code);
    guest.call(SYSCALL, &syscall_args(nr::CLONE, &[i64::from(SIGCHLD)]), syscall);
    guest.call("j_v", &[], via_table);
    guest.call(SYSCALL, &syscall_args(nr::GETPID, &[]), syscall);

    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    let enosys = Errno::Enosys.to_syscall_ret();
    assert_eq!(decode_i64s(&out.stdout), [enosys, enosys, 1]);
    let reasons: Vec<_> = out.fork_refusals.iter().map(|record| record.reason).collect();
    let without = ForkRefusalReason::DyncallWithoutFlag { dyncall_depth: 1 };
    assert_eq!(reasons, [without, without]);
}

/// RV64 code that never returns and never runs a budget of instructions between two exits
/// from the interpreter still gives up the CPU: a loop around an `ecall`, and a function
/// that "returns" to a table entry and so calls it for ever.
#[test]
fn a_loop_of_system_calls_or_calls_out_is_preempted_and_can_be_killed() {
    let spins: [&[u32]; 2] = [
        &[addi(A7, 0, nr::GETPID as i32), ECALL, j_type(0, -4)],
        &[addi(RA, 0, 2), jalr(0, RA)],
    ];
    for spin in spins {
        let mut code = Code::default();
        let spin = code.func(spin);
        let mut p = WasmProg::new().with_flags(FI).with_kernel_block();
        // void nothing(void) {}, in slot 2.
        let _ = p.add_table_func(&[], &[], &[], Vec::new());
        let status = p.scratch(8);
        let nap = p.data(&[0_i64.to_le_bytes(), 20_000_000_i64.to_le_bytes()].concat());
        let fork_res = p.fork_after(|_| {});
        p.in_child(fork_res, |p| {
            rv64_dyncall::map(p, &code, RX | linux::PROT_WRITE);
            rv64_dyncall::call(p, "v_v", &[], spin);
        });
        p.sys("SYS_nanosleep", &[Arg::I64(nap), Arg::I64(0)]);
        p.drop_top();
        p.sys("SYS_kill", &[Arg::WrapLocalI64(fork_res), Arg::I32(i32::from(SIGKILL))]);
        p.drop_top();
        p.sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(status), Arg::I32(0), Arg::I64(0)]);
        p.drop_top();
        let got = p.local_i64();
        p.load_i32_sext_at(status);
        p.local_set(got);
        p.record_local_i64(got);

        let out = run_wasm(&p.finish(), &["/bin/test"], &[], b"");
        assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
        assert_eq!(decode_i64s(&out.stdout), [i64::from(SIGKILL)], "wait4 reports SIGKILL");
    }
}

/// An `ecall` passes riscv64's open flags, four of which this ABI numbers differently
/// (`docs/abi.md` §12.4): musl's `O_LARGEFILE` is the ABI's `O_NOFOLLOW`. A WebAssembly program
/// passes the ABI's.
#[test]
fn an_ecall_passes_riscv64_open_flags() {
    use wasmos_abi::riscv64;
    let mut code = Code::default();
    let syscall = code.func(&syscall());

    let mut guest = Guest::new(&code);
    let (target, link) = (guest.p.data(b"/dev/null\0"), guest.p.data(b"/tmp/null\0"));
    guest.p.sys("SYS_symlinkat", &[Arg::I64(target), Arg::I32(linux::AT_FDCWD), Arg::I64(link)]);
    guest.p.drop_top();
    let open = |flags: i32| syscall_args(nr::OPENAT, &[i64::from(linux::AT_FDCWD), link, i64::from(flags), 0]);
    // A symlink: what musl's `open(path, O_RDONLY)` passes opens it, as descriptor 3.
    guest.call(SYSCALL, &open(riscv64::O_LARGEFILE), syscall);
    guest.call(SYSCALL, &syscall_args(nr::FCNTL, &[3, i64::from(linux::F_GETFL)]), syscall);
    guest.call(SYSCALL, &open(riscv64::O_DIRECTORY), syscall);
    guest.call(SYSCALL, &open(riscv64::O_NOFOLLOW), syscall);
    let wasm_open = |flags: i32| [Arg::I32(linux::AT_FDCWD), Arg::I64(link), Arg::I32(flags), Arg::I32(0)];
    let _ = guest.p.record_sys("SYS_openat", &wasm_open(riscv64::O_LARGEFILE));
    let _ = guest.p.record_sys("SYS_openat", &wasm_open(linux::O_LARGEFILE));
    let _ = guest.p.record_sys("SYS_fcntl", &[Arg::I32(4), Arg::I32(linux::F_GETFL), Arg::I64(0)]);

    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    let got = decode_i64s(&out.stdout);
    let [fd, flags, dir, nofollow, wasm_nofollow, wasm_fd, wasm_flags] = got[..] else { panic!("{got:?}") };
    assert_eq!(fd, 3);
    assert_eq!(flags, i64::from(riscv64::O_LARGEFILE), "F_GETFL in riscv64's numbers");
    assert_eq!((dir, nofollow), (Errno::Enotdir.to_syscall_ret(), Errno::Eloop.to_syscall_ret()));
    assert_eq!(wasm_nofollow, Errno::Eloop.to_syscall_ret());
    assert_eq!((wasm_fd, wasm_flags), (4, i64::from(linux::O_LARGEFILE)));
}
