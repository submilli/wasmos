//! What ends a process that runs generated AArch64 code, and the faults its handlers take
//! (`docs/abi.md` §12.9). A handler sees the registers the code had at the instruction that
//! faulted, exactly, whether the code ran on the interpreter or translated, and the code
//! goes on from the registers the handler leaves: what the trap handler of a JavaScript
//! engine or a Java virtual machine relies on.

// A failed step in a test should stop it with a message; offsets are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

mod a64_dyncall;
mod support;

use a64_dyncall::asm::{
    BRK, RET, UDF, addi, b, br, cbnz, dup2d, ldr, ldxr, mov64, movz, st1x4, stp, stpd, stpq, stps, stpw, str, subsi,
};
use a64_dyncall::{CODE, Code, Guest, RW, RX, STACK_POINTER, V, with_signal_poll};
use support::{Arg, PAGE_SIZE, WasmProg, decode_i64s, linux, push_sleb, push_uleb};

// Every guest runs twice: interpreted, and translated (`docs/arch.md` §8.13).
use a64_dyncall::run_wasm;
use wasmos_abi::signal::{ILL_ILLOPC, MContext, SEGV_ACCERR, SEGV_MAPERR, SIG_BLOCK, SigFrame, UContext};
use wasmos_kernel::signal::{SIGBUS, SIGILL, SIGSEGV, SIGTRAP};

/// Marks how far a guest got: every guest here calls a function that returns this first.
const ALIVE: u16 = 0x6042;
/// Where the second function of a guest is: after the two instructions of the first.
const TARGET: u64 = CODE + 8;

/// A guest with `alive` and one more function, which it calls in that order, the second with
/// the address of the code.
fn guest_calling(body: &[u32], prot: Option<i32>) -> Guest {
    let mut code = Code::default();
    let alive = code.func(&[movz(0, ALIVE, 0), RET]);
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
    assert_eq!(decode_i64s(&out.stdout), [i64::from(ALIVE)], "the first call returns, the second does not");
    assert_eq!(out.exit_code, 128 + i32::from(sig), "crashes: {:#?}", out.crashes);
    let crash = out.main_crash().unwrap_or_else(|| panic!("no crash report"));
    assert_eq!(crash.signal, sig);
    assert!(crash.reason.description().starts_with("AArch64 code: "), "{:?}", crash.reason);
    crash.fault_address
}

/// `x9 = value` and then `rest`.
fn with_x9(value: u64, rest: &[u32]) -> Vec<u32> {
    [&mov64(9, value)[..], rest].concat()
}

#[test]
fn an_instruction_the_interpreter_does_not_execute_is_sigill() {
    assert_eq!(dies(guest_calling(&[UDF], None), SIGILL), None);
    // `msr daifset, #2`: nothing privileged exists at EL0.
    assert_eq!(dies(guest_calling(&[0xd503_42df], None), SIGILL), None);
}

#[test]
fn memory_the_code_may_not_use_is_sigsegv_with_the_address() {
    // A load from the null page, and from an address no mapping has.
    assert_eq!(dies(guest_calling(&with_x9(0, &[ldr(0, 9, 8), RET]), None), SIGSEGV), Some(8));
    let unmapped = CODE + 16 * PAGE_SIZE;
    assert_eq!(dies(guest_calling(&with_x9(unmapped, &[ldr(0, 9, 0), RET]), None), SIGSEGV), Some(unmapped));
    // A store to its own code, which is not writable; x0 is the address of the code.
    assert_eq!(dies(guest_calling(&[str(0, 0, 0), RET], None), SIGSEGV), Some(CODE));
    // An access that starts on a page it may use and ends on one it may not is refused at
    // the first byte of the second.
    let straddle = with_x9(CODE + PAGE_SIZE - 4, &[ldr(0, 9, 0), RET]);
    assert_eq!(dies(guest_calling(&straddle, None), SIGSEGV), Some(CODE + PAGE_SIZE));
    // A misaligned exclusive or acquire/release access is a bus error, and so is a misaligned instruction.
    assert_eq!(dies(guest_calling(&[addi(0, 0, 4), ldxr(9, 0), RET], None), SIGBUS), Some(CODE + 4));
    assert_eq!(dies(guest_calling(&[addi(0, 0, 4), 0xc8df_fc09, RET], None), SIGBUS), Some(CODE + 4));
    assert_eq!(dies(guest_calling(&[addi(0, 0, 2), br(0)], None), SIGBUS), Some(CODE + 2));
}

#[test]
fn code_is_fetched_only_from_executable_pages() {
    // Readable and writable, but not executable: the first fetch is refused.
    let out = |prot| run_wasm(&guest_calling(&[RET], Some(prot)).finish(), &["/bin/test"], &[], b"");
    let not_exec = out(RW);
    assert_eq!(not_exec.exit_code, 128 + i32::from(SIGSEGV));
    assert!(not_exec.stdout.is_empty());
    assert_eq!(not_exec.main_crash().and_then(|c| c.fault_address), Some(CODE));
    // The same code runs once the page is executable.
    assert_eq!(out(RX).exit_code, 0);

    // Code that runs off the end of its page: a branch to the last instruction slot, which
    // holds zeros, is illegal; a branch past the page is a fetch from memory that is not there.
    let end = (CODE + PAGE_SIZE - TARGET).cast_signed();
    assert_eq!(dies(guest_calling(&[b(end - 4)], None), SIGILL), None);
    assert_eq!(dies(guest_calling(&[b(end)], None), SIGSEGV), Some(CODE + PAGE_SIZE));

    // A page that was executable and is not any more.
    let mut guest = guest_calling(&[RET], None);
    guest.protect(RW);
    guest.call("j_j", &[V::I64(0)], TARGET);
    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert_eq!(decode_i64s(&out.stdout), [i64::from(ALIVE), CODE.cast_signed()], "both calls before mprotect return");
    assert_eq!(out.exit_code, 128 + i32::from(SIGSEGV));
}

#[test]
fn a_target_that_is_not_code_and_leaving_other_than_by_the_sentinel_end_the_process() {
    for target in [0, 1, 2, CODE - 4, CODE + PAGE_SIZE, 1 << 40, u64::MAX] {
        let mut code = Code::default();
        let _ = code.func(&[RET]);
        let mut guest = Guest::new(&code);
        guest.call("j_v", &[], target);
        let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
        let expected = if target == u64::MAX { SIGBUS } else { SIGSEGV };
        assert_eq!(out.exit_code, 128 + i32::from(expected), "target {target:#x}");
        assert!(out.stdout.is_empty(), "target {target:#x}");
    }
    assert_eq!(dies(guest_calling(&[BRK], None), SIGTRAP), None);
    // A branch to address 0. Any other value below `DYN_BASE` is a call of a table entry.
    assert_eq!(dies(guest_calling(&with_x9(0, &[br(9)]), None), SIGSEGV), Some(0));
    // A branch to the value a region returns for a signal poll is a branch like any other.
    assert_eq!(dies(guest_calling(&with_x9(u64::MAX, &[br(9)]), None), SIGBUS), Some(u64::MAX));
}

/// What the handler leaves in `x0`.
const LANDED: i64 = 0x77;

/// Where a field of `mcontext_t` is in the signal frame.
fn mcontext(field: usize) -> u64 {
    (SigFrame::UC_OFFSET + UContext::UC_MCONTEXT_OFFSET + field) as u64
}

/// `i64.store` at `dst` of the 8 bytes (or the `i32`) at `offset` from the address in `local`.
fn copy(b: &mut Vec<u8>, dst: i64, local: u8, offset: u64, word: bool) {
    b.push(0x42);
    push_sleb(b, dst);
    b.extend_from_slice(&[0x20, local, if word { 0x29 } else { 0x28 }, if word { 0x03 } else { 0x02 }]);
    push_uleb(b, offset);
    if !word {
        b.push(0xac);
    }
    b.extend_from_slice(&[0x37, 0x03, 0x00]);
}

/// The body of `void handler(void)`: the poll has the frame in `__stack_pointer`. It records
/// `pc`, `fault_address`, `si_code`, and from the register block `x9`, `x10`, `sp` and `pc`,
/// at `seen`; then it moves the block's `pc` past the faulting instruction and sets its `x0`
/// to [`LANDED`].
fn trap_handler(seen: i64) -> Vec<u8> {
    let mut b = vec![0x23, STACK_POINTER, 0x21, 0x00];
    copy(&mut b, seen, 0, mcontext(MContext::PC_OFFSET), true);
    copy(&mut b, seen + 8, 0, mcontext(MContext::FAULT_ADDRESS_OFFSET), true);
    copy(&mut b, seen + 16, 0, SigFrame::INFO_OFFSET as u64 + 8, false);
    // local 1 = the register block
    b.extend_from_slice(&[0x20, 0x00, 0x29, 0x03]);
    push_uleb(&mut b, mcontext(MContext::A64_REGS_OFFSET));
    b.extend_from_slice(&[0x21, 0x01]);
    for (slot, reg) in [(3, 9), (4, 10), (5, 31), (6, 32)] {
        copy(&mut b, seen + 8 * slot, 1, 8 * reg, true);
    }
    // regs.pc += 4
    b.extend_from_slice(&[0x20, 0x01, 0x20, 0x01, 0x29, 0x03]);
    push_uleb(&mut b, 256);
    b.extend_from_slice(&[0x42, 0x04, 0x7c, 0x37, 0x03]);
    push_uleb(&mut b, 256);
    // regs.x0 = LANDED
    b.extend_from_slice(&[0x20, 0x01, 0x42]);
    push_sleb(&mut b, LANDED);
    b.extend_from_slice(&[0x37, 0x03, 0x00]);
    b
}

const SEEN: usize = 7;

/// A program with a poll and `trap_handler` for `sig`, which calls `body` at [`CODE`] as
/// `long f(void)` after `before`. Returns it and where the handler records what it saw.
fn handling(sig: u8, body: &[u32], before: impl FnOnce(&mut WasmProg)) -> (Guest, i64) {
    let mut p = WasmProg::new().with_kernel_block();
    let seen = p.scratch(8 * SEEN);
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

/// The "exact fault" of SUB-2711. The code counts in registers through a loop, which a
/// translated region keeps in machine registers, and then faults. The handler sees the
/// counts as they were at the faulting instruction, `sp` as the code had it, and the address
/// of that instruction; the code goes on where the handler points it.
#[test]
fn a_handler_sees_the_registers_at_the_fault_exactly_and_sends_the_code_on() {
    // x9 counts 5 down to 0 and x10 up by 3 each time; then the faulting instruction.
    let counting = |fault: u32| {
        vec![movz(9, 5, 0), movz(10, 0, 0), addi(10, 10, 3), subsi(9, 9, 1), cbnz(9, -8), movz(11, 0, 0), fault, RET]
    };
    let at = CODE + 24;
    for (sig, fault, addr, code) in
        [(SIGSEGV, ldr(0, 11, 8), 8, SEGV_MAPERR), (SIGSEGV, str(10, 11, 16), 16, SEGV_MAPERR), (SIGILL, UDF, at, ILL_ILLOPC)]
    {
        let (mut guest, seen) = handling(sig, &counting(fault), |_| {});
        for slot in 0..SEEN as i64 {
            guest.p.load_i64_at(seen + 8 * slot);
            let loc = guest.p.local_i64();
            guest.p.local_set(loc);
            guest.p.record_local_i64(loc);
        }
        let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
        assert_eq!(out.exit_code, 0, "signal {sig}, crashes: {:#?}", out.crashes);
        let got = decode_i64s(&out.stdout);
        let [result, pc, fault_address, si_code, x9, x10, sp, block_pc] = got[..] else {
            panic!("signal {sig}: {got:?}")
        };
        assert_eq!(result, LANDED, "signal {sig}: the code went on past the fault with x0 from the handler");
        assert_eq!((pc, fault_address, si_code), (at as i64, addr as i64, i64::from(code)), "signal {sig}");
        assert_eq!((x9, x10, block_pc), (0, 15, at as i64), "signal {sig}: the registers at the fault");
        assert!((0x5_0000..=0x6_0000).contains(&sp) && sp % 16 == 0, "signal {sig}: sp {sp:#x}");
    }
}

#[test]
fn a_fault_the_thread_blocks_ends_the_process_as_without_a_handler() {
    let (guest, _) = handling(SIGSEGV, &with_x9(0, &[ldr(0, 9, 8), RET]), |p| {
        let mask = p.data(&(1_u64 << (SIGSEGV - 1)).to_le_bytes());
        p.sys("SYS_rt_sigprocmask", &[Arg::I32(SIG_BLOCK), Arg::I64(mask), Arg::I64(0), Arg::I64(8)]);
        p.drop_top();
    });
    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 128 + i32::from(SIGSEGV), "crashes: {:#?}", out.crashes);
    assert!(out.stdout.is_empty());
    assert_eq!(out.main_crash().and_then(|c| c.fault_address), Some(8));
}

/// A store that crosses from one page into the next, one of which it may not write, faults
/// and writes nothing, interpreted and translated: the interpreter checks the whole access
/// first, and a region stores a pair of up to 16 bytes as one host store and writes to both
/// pages before a larger store, a write that changes nothing (SUB-2733). Pairs of every
/// size, an unaligned register and four vector registers, either page read-only; the
/// handler sends the code on past the store.
#[test]
fn a_store_across_pages_one_of_which_it_may_not_write_writes_nothing() {
    let data = CODE + 16 * PAGE_SIZE;
    let boundary = data + PAGE_SIZE;
    let mut fill = [mov64(10, 0x1111_1111_1111_1111), mov64(11, 0x2222_2222_2222_2222)].concat();
    fill.extend([dup2d(0, 10), dup2d(1, 11), dup2d(2, 10), dup2d(3, 11)]);
    // The store, where it starts from the boundary, and which page is read-only.
    let cases = [
        (stp(10, 11, 9), -8, 1),
        (stp(10, 11, 9), -12, 1),
        (stpw(10, 11, 9), -4, 1),
        (stps(0, 1, 9), -4, 1),
        (stpd(0, 1, 9), -8, 1),
        (str(10, 9, 0), -4, 1),
        (stpq(0, 1, 9), -16, 1),
        (st1x4(0, 9), -32, 1),
        (stp(10, 11, 9), -4, 0),
        (str(10, 9, 0), -4, 0),
        (st1x4(0, 9), -40, 0),
    ];
    for (store, start, read_only) in cases {
        let at = boundary.wrapping_add_signed(start);
        let mut body = fill.clone();
        body.extend(mov64(9, at));
        let pc = CODE + 4 * body.len() as u64;
        body.extend([store, RET]);
        let (mut guest, seen) = handling(SIGSEGV, &body, |p| {
            let flags = linux::MAP_PRIVATE | linux::MAP_ANONYMOUS | linux::MAP_FIXED;
            let rw = linux::PROT_READ | linux::PROT_WRITE;
            let args = [Arg::U64(data), Arg::U64(2 * PAGE_SIZE), Arg::I32(rw), Arg::I32(flags), Arg::I32(-1), Arg::I64(0)];
            p.sys("SYS_mmap", &args);
            p.drop_top();
            let page = data + read_only * PAGE_SIZE;
            p.sys("SYS_mprotect", &[Arg::U64(page), Arg::U64(PAGE_SIZE), Arg::I32(linux::PROT_READ)]);
            p.drop_top();
        });
        // What the handler saw, and the 64 bytes on either side of the boundary.
        let words = (0..3).map(|slot| seen + 8 * slot).chain((0..16).map(|word| (boundary - 64 + 8 * word) as i64));
        for addr in words {
            guest.p.load_i64_at(addr);
            let loc = guest.p.local_i64();
            guest.p.local_set(loc);
            guest.p.record_local_i64(loc);
        }
        let case = format!("{store:#010x} at the boundary {start:+}, page {read_only} read-only");
        let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
        assert_eq!(out.exit_code, 0, "{case}, crashes: {:#?}", out.crashes);
        let got = decode_i64s(&out.stdout);
        let [result, fault_pc, fault_address, si_code, ref memory @ ..] = got[..] else { panic!("{case}: {got:?}") };
        let refused = if read_only == 0 { at } else { boundary };
        assert_eq!(result, LANDED, "{case}");
        assert_eq!((fault_pc, fault_address, si_code), (pc as i64, refused as i64, i64::from(SEGV_ACCERR)), "{case}");
        assert_eq!(memory, [0; 16], "{case}: nothing was written");
    }
}
