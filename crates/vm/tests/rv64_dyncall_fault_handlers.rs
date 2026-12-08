//! A fault of RV64 code goes to the process's handler, which sees the code's registers and
//! may change them (`docs/abi.md` §12.8). The code goes on from the registers the handler
//! leaves: here the handler moves `pc` past the faulting instruction and puts a value in `a0`,
//! as a WebAssembly engine's trap handler sends generated code to its landing pad.

// A failed step in a test should stop it with a message; offsets are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

mod rv64_dyncall;
mod support;

use rv64_dyncall::{A0, CODE, Code, Guest, RET, STACK_POINTER, ld, with_signal_poll};
use support::{Arg, WasmProg, decode_i64s, push_sleb, push_uleb};

// Every guest runs twice: interpreted, and translated (`docs/arch.md` §8.13).
use rv64_dyncall::run_wasm;
use wasmos_abi::signal::{
    ILL_ILLOPC, MContext, SEGV_MAPERR, SIG_BLOCK, SIGILL, SIGSEGV, SigFrame, UContext,
};

/// `mret`: no privileged instruction exists in user mode.
const MRET: u32 = 0x3020_0073;
/// What the handler leaves in `a0`.
const LANDED: i64 = 0x77;

/// Where a field of `mcontext_t` is in the signal frame.
fn mcontext(field: usize) -> u64 {
    (SigFrame::UC_OFFSET + UContext::UC_MCONTEXT_OFFSET + field) as u64
}

/// `i64.store` at `dst` of the 8 bytes at `offset` in the frame, which is in local 0.
fn copy_from_frame(b: &mut Vec<u8>, dst: i64, offset: u64, word: bool) {
    b.push(0x42);
    push_sleb(b, dst);
    // local.get 0; i64.load or i32.load + i64.extend_i32_s
    b.extend_from_slice(&[0x20, 0x00, if word { 0x29 } else { 0x28 }, if word { 0x03 } else { 0x02 }]);
    push_uleb(b, offset);
    if !word {
        b.push(0xac);
    }
    b.extend_from_slice(&[0x37, 0x03, 0x00]);
}

/// The body of `void handler(void)`: the poll has the frame in `__stack_pointer`. It records
/// `pc`, `fault_address`, the register block's address and `si_code` at `seen`, then moves
/// `gregs[0]` past the 4-byte faulting instruction and sets `gregs[10]`, `a0`, to [`LANDED`].
fn trap_handler(seen: i64) -> Vec<u8> {
    let mut b = vec![0x23, STACK_POINTER, 0x21, 0x00];
    copy_from_frame(&mut b, seen, mcontext(MContext::PC_OFFSET), true);
    copy_from_frame(&mut b, seen + 8, mcontext(MContext::FAULT_ADDRESS_OFFSET), true);
    copy_from_frame(&mut b, seen + 16, mcontext(MContext::RV64_REGS_OFFSET), true);
    copy_from_frame(&mut b, seen + 24, SigFrame::INFO_OFFSET as u64 + 8, false);
    // local 1 = the register block
    b.extend_from_slice(&[0x20, 0x00, 0x29, 0x03]);
    push_uleb(&mut b, mcontext(MContext::RV64_REGS_OFFSET));
    b.extend_from_slice(&[0x21, 0x01]);
    // gregs[0] += 4
    b.extend_from_slice(&[0x20, 0x01, 0x20, 0x01, 0x29, 0x03, 0x00, 0x42, 0x04, 0x7c, 0x37, 0x03, 0x00]);
    // gregs[10] = LANDED
    b.extend_from_slice(&[0x20, 0x01, 0x42]);
    push_sleb(&mut b, LANDED);
    b.extend_from_slice(&[0x37, 0x03]);
    push_uleb(&mut b, 80);
    b
}

/// A program with a poll and `trap_handler` for `sig`, which calls `body` at [`CODE`] as
/// `long f(void)` after `before`. Returns it and where the handler records what it saw.
fn guest(sig: u8, body: &[u32], before: impl FnOnce(&mut WasmProg)) -> (Guest, i64) {
    let mut p = WasmProg::new().with_kernel_block();
    let seen = p.scratch(32);
    let handler = p.add_table_func(&[], &[], &[(2, 0x7e)], trap_handler(seen));
    let action = p.data(&[handler.to_le_bytes(), [0; 8], [0; 8], [0; 8]].concat());
    with_signal_poll(&mut p);
    let mut code = Code::default();
    let target = code.func(body);
    let mut guest = Guest::from_prog(p, &code);
    guest.p.sys("SYS_rt_sigaction", &[Arg::I32(i32::from(sig)), Arg::I64(action), Arg::I64(0), Arg::I64(8)]);
    guest.p.drop_top();
    before(&mut guest.p);
    guest.call("j_v", &[], target);
    (guest, seen)
}

#[test]
fn a_handler_sees_the_fault_and_sends_the_code_on_with_the_registers_it_edited() {
    // A load from the null page, and an instruction the interpreter does not execute.
    for (sig, body, addr, code) in [
        (SIGSEGV, [ld(A0, 0, 8), RET], 8, SEGV_MAPERR),
        (SIGILL, [MRET, RET], CODE, ILL_ILLOPC),
    ] {
        let (mut guest, seen) = guest(sig, &body, |_| {});
        for at in 0..4 {
            guest.p.load_i64_at(seen + 8 * at);
            let loc = guest.p.local_i64();
            guest.p.local_set(loc);
            guest.p.record_local_i64(loc);
        }
        let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
        assert_eq!(out.exit_code, 0, "signal {sig}, crashes: {:#?}", out.crashes);
        let got = decode_i64s(&out.stdout);
        let [result, pc, fault_address, regs, si_code] = got[..] else { panic!("signal {sig}: {got:?}") };
        assert_eq!(result, LANDED, "signal {sig}: the code went on past the fault with a0 from the handler");
        assert_eq!((pc, fault_address, si_code), (CODE as i64, addr as i64, i64::from(code)), "signal {sig}");
        assert!(regs > 0 && regs % 16 == 0, "signal {sig}: the register block is at {regs:#x}");
    }
}

#[test]
fn a_fault_the_thread_blocks_ends_the_process_as_without_a_handler() {
    let (guest, _) = guest(SIGSEGV, &[ld(A0, 0, 8), RET], |p| {
        let mask = p.data(&(1_u64 << (SIGSEGV - 1)).to_le_bytes());
        p.sys("SYS_rt_sigprocmask", &[Arg::I32(SIG_BLOCK), Arg::I64(mask), Arg::I64(0), Arg::I64(8)]);
        p.drop_top();
    });
    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 128 + i32::from(SIGSEGV), "crashes: {:#?}", out.crashes);
    assert!(out.stdout.is_empty());
    assert_eq!(out.main_crash().and_then(|c| c.fault_address), Some(8));
}
