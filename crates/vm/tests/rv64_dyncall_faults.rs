//! M4-07: what ends a process that calls RV64 code (`docs/abi.md` §12.3), and the two things
//! the kernel does around the interpreter: it bounds the nesting of calls into it, and it
//! takes the CPU away from code that does not return.

// A failed step in a test should stop it with a message; offsets are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

mod rv64_dyncall;
mod support;

use std::sync::Arc;
use std::time::Duration;

use rv64_dyncall::asm::{ECALL, addi, j_type, li};
use rv64_dyncall::{A0, CODE, Code, EBREAK, Guest, RET, RW, RX, T0, V, add, jalr, ld, sd};
use support::{
    Arg, BaseImage, NetworkConfig, PAGE_SIZE, RunOutput, TargetHeader, VmInputEvent, VmRunConfig,
    WasmOs, WasmProg, WinSize, decode_i64s, linux, run_wasm,
};
use tokio::sync::mpsc;
use wasmos_kernel::signal::{SIGBUS, SIGILL, SIGKILL, SIGSEGV, SIGTRAP};
use wasmos_kernel::state::ThreadState;

/// Marks how far a guest got: every guest here calls a function that returns this first. It
/// has no byte a terminal would rewrite.
const ALIVE: i64 = 0x6042;
/// Where the second function of a guest is: after the three instructions of the first.
const TARGET: u64 = CODE + 12;

/// A guest with `alive` and one more function, which it calls in that order.
fn guest_calling(body: &[u32], prot: Option<i32>) -> Guest {
    let mut code = Code::default();
    let alive = code.func(&[li(A0, ALIVE)[0], li(A0, ALIVE)[1], RET]);
    let target = code.func(body);
    assert_eq!(target, TARGET);
    let mut guest = prot.map_or_else(|| Guest::new(&code), |prot| Guest::with_prot(&code, prot));
    guest.call("j_v", &[], alive);
    guest.call("j_j", &[V::I64(CODE.cast_signed())], target);
    guest
}

/// Runs a guest that must die of `sig` in its second call, and returns the crash report's
/// fault address.
fn dies(guest: Guest, sig: u8) -> Option<u64> {
    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert_eq!(decode_i64s(&out.stdout), [ALIVE], "the first call returns, the second does not");
    assert_eq!(out.exit_code, 128 + i32::from(sig), "crashes: {:#?}", out.crashes);
    let crash = out.pid1_crash().unwrap_or_else(|| panic!("no crash report"));
    assert_eq!(crash.signal, sig);
    assert!(crash.reason.description().starts_with("RV64 code: "), "{:?}", crash.reason);
    crash.fault_address
}

#[test]
fn an_instruction_the_interpreter_does_not_execute_is_sigill() {
    assert_eq!(dies(guest_calling(&[0], None), SIGILL), None);
    // `mret`: no privileged instruction exists in user mode.
    assert_eq!(dies(guest_calling(&[0x3020_0073], None), SIGILL), None);
}

#[test]
fn memory_the_code_may_not_use_is_sigsegv_with_the_address() {
    // A load from the null page, and from an address no mapping has.
    assert_eq!(dies(guest_calling(&[ld(A0, 0, 8), RET], None), SIGSEGV), Some(8));
    let unmapped = CODE + 16 * PAGE_SIZE;
    let far = [li(T0, unmapped.cast_signed())[0], li(T0, unmapped.cast_signed())[1], ld(A0, T0, 0), RET];
    assert_eq!(dies(guest_calling(&far, None), SIGSEGV), Some(unmapped));
    // A store to its own code, which is not writable; a0 is the address of the code.
    assert_eq!(dies(guest_calling(&[sd(A0, A0, 0), RET], None), SIGSEGV), Some(CODE));
    // An access that starts on a page it may use and ends on one it may not is refused at
    // the first byte of the second.
    let straddle = [li(T0, PAGE_SIZE.cast_signed() - 4)[0], li(T0, PAGE_SIZE.cast_signed() - 4)[1], add(T0, T0, A0), ld(A0, T0, 0), RET];
    assert_eq!(dies(guest_calling(&straddle, None), SIGSEGV), Some(CODE + PAGE_SIZE));
    // A misaligned atomic is a bus error: `amoadd.d t0, a1, (a0)` at a0 + 4.
    let misaligned = [addi(A0, A0, 4), 0x00b5_32af, RET];
    assert_eq!(dies(guest_calling(&misaligned, None), SIGBUS), Some(CODE + 4));
}

#[test]
fn code_is_fetched_only_from_executable_pages() {
    // Readable and writable, but not executable: the first fetch is refused.
    let out = |prot| run_wasm(&guest_calling(&[RET], Some(prot)).finish(), &["/bin/test"], &[], b"");
    let not_exec = out(RW);
    assert_eq!(not_exec.exit_code, 128 + i32::from(SIGSEGV));
    assert!(not_exec.stdout.is_empty());
    assert_eq!(not_exec.pid1_crash().and_then(|c| c.fault_address), Some(CODE));
    // The same code runs once the page is executable.
    assert_eq!(out(RX).exit_code, 0);

    // Code that runs off the end of its page: a jump to the last instruction slot, which
    // holds zeros, is illegal; a jump past the page is a fetch from memory that is not there.
    let end = (CODE + PAGE_SIZE - TARGET).cast_signed() as i32;
    assert_eq!(dies(guest_calling(&[j_type(0, end - 4)], None), SIGILL), None);
    assert_eq!(dies(guest_calling(&[j_type(0, end)], None), SIGSEGV), Some(CODE + PAGE_SIZE));

    // A page that was executable and is not any more.
    let mut guest = guest_calling(&[RET], None);
    guest.protect(RW);
    guest.call("j_j", &[V::I64(0)], TARGET);
    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert_eq!(decode_i64s(&out.stdout), [ALIVE, CODE.cast_signed()], "both calls before mprotect return");
    assert_eq!(out.exit_code, 128 + i32::from(SIGSEGV));
}

#[test]
fn a_target_that_is_not_rv64_code_is_sigsegv() {
    for target in [0, 1, 2, CODE - 4, CODE + PAGE_SIZE, 1 << 40, u64::MAX] {
        let mut code = Code::default();
        let _ = code.func(&[RET]);
        let mut guest = Guest::new(&code);
        guest.call("j_v", &[], target);
        let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
        assert_eq!(out.exit_code, 128 + i32::from(SIGSEGV), "target {target:#x}");
        assert!(out.stdout.is_empty(), "target {target:#x}");
    }
}

#[test]
fn leaving_the_code_any_other_way_than_by_the_sentinel_ends_the_process() {
    assert_eq!(dies(guest_calling(&[EBREAK], None), SIGTRAP), None);
    // A jump to address 0.
    assert_eq!(dies(guest_calling(&[jalr(0, 0)], None), SIGSEGV), Some(0));
    // Calls out to table entries and system calls come with M4-08; until then they are an
    // illegal instruction, not something that silently does nothing.
    assert_eq!(dies(guest_calling(&[addi(T0, 0, 2), jalr(1, T0)], None), SIGILL), None);
    assert_eq!(dies(guest_calling(&[ECALL, RET], None), SIGILL), None);
}

#[test]
fn an_import_whose_type_has_no_bridge_is_sigill_when_called() {
    // Two results: `postlink` gives such a signature a gate that traps, and no import.
    let mut p = WasmProg::new();
    let import = p.import_func("submilli", "dyncall_jj_v", &[0x7e], &[0x7e, 0x7e]);
    p.u64_const(CODE);
    p.call(import);
    p.drop_top();
    p.drop_top();
    let out = run_wasm(&p.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 128 + i32::from(SIGILL));
}

/// Runs `wasm`, which reads two bytes from its terminal first. While it waits, the kernel is
/// told that its thread already has `frames` interpreter frames; then it gets its input.
fn run_with_frames(wasm: Vec<u8>, frames: u32) -> RunOutput {
    let wasm_os = Arc::new(WasmOs::new(64 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}")));
    let mut base = BaseImage::new();
    base.insert_file("/bin/test", 0o755, wasm);
    let (in_tx, in_rx) = mpsc::unbounded_channel();
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/test".to_string()],
        env: Vec::new(),
        workdir: "/".to_string(),
        interactive_tty: true,
        raw_host_tty: false,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };
    let observed = Arc::clone(&wasm_os);
    let observer = std::thread::spawn(move || {
        for _ in 0..2_000 {
            if let Some(live) = observed.active_os() {
                let mut k = live.lock_kernel().unwrap_or_else(|e| panic!("lock: {e:?}"));
                if k.threads.get(&1).is_some_and(|t| t.state == ThreadState::Blocked) {
                    for _ in 0..frames {
                        let _ = k.enter_dyncall_frame(1);
                    }
                    drop(k);
                    let _ = in_tx.send(VmInputEvent::Input(b"g\n".to_vec()));
                    return;
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("the guest never waited for its terminal");
    });
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("runtime: {e}"));
    let mut out = rt
        .block_on(wasm_os.run_vm(cfg, Some(in_rx), None))
        .unwrap_or_else(|e| panic!("run_vm: {e:?}"));
    observer.join().unwrap_or_else(|_| panic!("observer panicked"));
    // The terminal echoes the input before the guest writes anything.
    let echo = out.stdout.strip_prefix(b"g\r\n").or_else(|| out.stdout.strip_prefix(b"g\n"));
    if let Some(rest) = echo {
        out.stdout = rest.to_vec();
    }
    out
}

/// The kernel counts the interpreter frames of a thread and refuses one more than the cap on
/// nested entries (`docs/arch.md` §3.6). Nothing nests yet without calls out, so the frames
/// below the guest's own are put there by the test.
#[test]
fn calls_into_rv64_code_nest_up_to_the_cap_and_each_return_is_counted() {
    let build = || {
        let mut code = Code::default();
        let alive = code.func(&[li(A0, ALIVE)[0], li(A0, ALIVE)[1], RET]);
        let mut guest = Guest::new(&code);
        let buf = guest.p.scratch(8);
        guest.p.sys("SYS_read", &[Arg::I32(0), Arg::I64(buf), Arg::I64(2)]);
        guest.p.drop_top();
        // Two calls: if the first return were not counted, the second would be one too deep.
        guest.call("j_v", &[], alive);
        guest.call("j_v", &[], alive);
        guest.finish()
    };
    // 127 frames below: the guest's call is the 128th, the deepest allowed.
    let at_cap = run_with_frames(build(), 127);
    assert_eq!(at_cap.exit_code, 0, "crashes: {:#?}", at_cap.crashes);
    assert_eq!(decode_i64s(&at_cap.stdout), [ALIVE, ALIVE]);

    let over = run_with_frames(build(), 128);
    assert_eq!(over.exit_code, 128 + i32::from(SIGSEGV));
    assert!(over.stdout.is_empty());
}

/// RV64 code that never returns does not keep the CPU: the interpreter yields when its time
/// slice ends, so the parent runs and its `SIGKILL` ends the child.
#[test]
fn a_loop_that_never_returns_is_preempted_and_can_be_killed() {
    let mut code = Code::default();
    let spin = code.func(&[j_type(0, 0)]);
    let mut p = WasmProg::new().with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED).with_kernel_block();
    let status = p.scratch(8);
    let nap = p.data(&[0_i64.to_le_bytes(), 20_000_000_i64.to_le_bytes()].concat());
    let fork_res = p.fork_after(|_| {});
    p.in_child(fork_res, |p| {
        rv64_dyncall::map(p, &code, RX | linux::PROT_WRITE);
        rv64_dyncall::call(p, "v_v", &[], spin);
    });
    // The parent sleeps 20 ms, kills the child and reaps it.
    p.sys("SYS_nanosleep", &[Arg::I64(nap), Arg::I64(0)]);
    p.drop_top();
    p.sys("SYS_kill", &[Arg::WrapLocalI64(fork_res), Arg::I32(i32::from(SIGKILL))]);
    let killed = p.local_i64();
    p.local_set(killed);
    p.record_local_i64(killed);
    p.sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(status), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    let got = p.local_i64();
    p.load_i32_sext_at(status);
    p.local_set(got);
    p.record_local_i64(got);

    let out = run_wasm(&p.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    assert_eq!(decode_i64s(&out.stdout), [0, i64::from(SIGKILL)], "kill returns 0; wait4 reports SIGKILL");
}
