//! What the tests of `fork` under RV64 code share (`rv64_dyncall_fork.rs`): the pieces of a
//! program written as `postlink --dyncall-may-fork` leaves one (`docs/abi.md` §8.1). Every
//! function between `_start` and the fork returns when it finds the thread unwinding, and
//! when it is entered rewinding it makes the call it was in again, with only the target of a
//! gate call right.

use wasmos_abi::TargetHeader;

use super::asm::addi;
use super::{
    A0, A1, Code, RA, RET, RX, S0, SP, STACK_POINTER, T0, T1, add, fmv_d_x, fmv_x_d, jalr, ld, map, sd,
};
use super::run_wasm;
use crate::support::{Arg, WasmProg, decode_i64s, kernel_block, linux, push_sleb, push_uleb};

pub const FLAGS: u32 = TargetHeader::FLAG_FORK_INSTRUMENTED
    | TargetHeader::FLAG_FORK_FROM_TABLE
    | TargetHeader::FLAG_DYNCALL_MAY_FORK;

pub const I64: u8 = 0x7e;
pub const RUNNING: u32 = kernel_block::STATE_RUNNING;
pub const UNWINDING: u32 = kernel_block::STATE_UNWINDING;
pub const REWINDING: u32 = kernel_block::STATE_REWINDING;

// Registers the shared helpers do not name: a callee-saved one of each kind, and temporaries.
pub const S1: u8 = 9;
pub const T2: u8 = 7;
pub const T3: u8 = 28;
pub const T4: u8 = 29;
pub const A4: u8 = 14;
pub const FS0: u8 = 8;

/// What a rewinding caller passes where an argument was: the kernel must not look at it.
pub const GARBAGE: i64 = 0xbad0;
/// The argument of the code in every guest.
pub const X: i64 = 5;

/// `global.get` of the kernel block's address and of `__stack_pointer`.
pub const KB: [u8; 2] = [0x23, 0x00];
pub const STACK: [u8; 2] = [0x23, STACK_POINTER];
pub const IF: [u8; 2] = [0x04, 0x40];
pub const END: u8 = 0x0b;
pub const LOCAL_GET: u8 = 0x20;
pub const LOCAL_SET: u8 = 0x21;

pub fn i32c(value: i32) -> Vec<u8> {
    let mut bytes = vec![0x41];
    push_sleb(&mut bytes, i64::from(value));
    bytes
}

pub fn i64c(value: i64) -> Vec<u8> {
    let mut bytes = vec![0x42];
    push_sleb(&mut bytes, value);
    bytes
}

pub fn call_func(func: u32) -> Vec<u8> {
    let mut bytes = vec![0x10];
    push_uleb(&mut bytes, u64::from(func));
    bytes
}

/// `kernel_block->state == state`.
pub fn state_is(state: u32) -> Vec<u8> {
    [&KB[..], &[0x28, 0x02, 0x00], &i32c(state as i32), &[0x46]].concat()
}

/// `kernel_block->state = state`.
pub fn set_state(state: u32) -> Vec<u8> {
    [&KB[..], &i32c(state as i32), &[0x36, 0x02, 0x00]].concat()
}

/// The 8 bytes of the kernel block at `offset`.
pub fn kb_load(offset: u64) -> Vec<u8> {
    let mut bytes = [&KB[..], &[0x29, 0x03]].concat();
    push_uleb(&mut bytes, offset);
    bytes
}

/// Stores `value` in the 8 bytes of the kernel block at `offset`.
pub fn kb_store(offset: u64, value: &[u8]) -> Vec<u8> {
    let mut bytes = [&KB[..], value, &[0x37, 0x03]].concat();
    push_uleb(&mut bytes, offset);
    bytes
}

pub fn load(addr: i64) -> Vec<u8> {
    [&i64c(addr)[..], &[0x29, 0x03, 0x00]].concat()
}

pub fn store(addr: i64, value: &[u8]) -> Vec<u8> {
    [&i64c(addr)[..], value, &[0x37, 0x03, 0x00]].concat()
}

/// `if (kernel_block->state == UNWINDING) return 0;` in a function that returns a `long`.
pub fn return_if_unwinding() -> Vec<u8> {
    [&state_is(UNWINDING)[..], &IF, &i64c(0), &[0x0f, END]].concat()
}

/// Memory the guests keep what they observe in. It is copied to the child like the rest.
pub struct Cells {
    /// What `fork` returned.
    pub result: i64,
    /// `__stack_pointer` at the call of `fork`, and when `fork` had returned.
    pub at_fork: i64,
    pub after_fork: i64,
    /// `__stack_pointer` of `_start` before it called the code.
    pub start_sp: i64,
    pub status: i64,
}

impl Cells {
    pub fn new(p: &mut WasmProg) -> Self {
        let mut cell = || p.scratch(8);
        Self { result: cell(), at_fork: cell(), after_fork: cell(), start_sp: cell(), status: cell() }
    }
}

pub fn prog() -> (WasmProg, Cells) {
    let mut p = WasmProg::new().with_flags(FLAGS).with_kernel_block();
    let cells = Cells::new(&mut p);
    (p, cells)
}

/// `long forks(void)`: a C function with a 48-byte stack frame that calls `fork`, as `postlink`
/// leaves it. `linux.SYS_fork` is called through the trampoline, which ends a rewind: it puts
/// the thread back to running and returns `fork_result`.
///
/// `unwinding` is what the function does, besides returning, when the call comes back with
/// the thread unwinding.
pub fn forks(p: &mut WasmProg, cells: &Cells, unwinding: &[u8]) -> u64 {
    let sys_fork = p.import_sys("SYS_fork");
    let move_stack = |by: i64| [&STACK[..], &i64c(by), &[0x7c, 0x24, STACK_POINTER]].concat();
    let body = [
        &state_is(REWINDING)[..],
        &IF,
        &set_state(RUNNING),
        &kb_load(kernel_block::FORK_RESULT_OFFSET),
        &[LOCAL_SET, 0, 0x05],
        &move_stack(-48),
        &store(cells.at_fork, &STACK),
        &call_func(sys_fork),
        &[LOCAL_SET, 0],
        &state_is(UNWINDING),
        &IF,
        unwinding,
        &i64c(0),
        &[0x0f, END, END],
        &store(cells.result, &[LOCAL_GET, 0]),
        &store(cells.after_fork, &STACK),
        &move_stack(48),
        &[LOCAL_GET, 0],
    ]
    .concat();
    p.add_table_func(&[], &[I64], &[(1, I64)], body)
}

/// `long f(long x, long *out)`, in RV64 code: it does `fork`, which leaves the result of a
/// `fork` in `a0`, stores that at `out`, and returns `3 * x + 3`. The sum is of `x` from its
/// stack frame, `x + 1` from a callee-saved register and `x + 2` from a callee-saved float
/// register, so it is right only if the hart and its stack are what they were.
pub fn around(fork: &[u32]) -> Vec<u32> {
    let mut words = vec![
        addi(SP, SP, -32),
        sd(RA, SP, 24),
        sd(A0, SP, 8),
        addi(S0, A0, 1),
        add(S1, A1, 0),
        addi(T1, A0, 2),
        fmv_d_x(FS0, T1),
    ];
    words.extend_from_slice(fork);
    words.extend([
        sd(A0, S1, 0),
        ld(T1, SP, 8),
        add(T1, T1, S0),
        fmv_x_d(T2, FS0),
        add(A0, T1, T2),
        ld(RA, SP, 24),
        addi(SP, SP, 32),
        RET,
    ]);
    words
}

/// A call of table entry `index` that returns to the next instruction.
pub fn call_entry(index: u64) -> [u32; 2] {
    [addi(T0, 0, index as i32), jalr(RA, T0)]
}

/// The start of `_start`: what it does when it is entered for the first time, and not when it
/// is entered again to rewind. It maps the code and notes its `__stack_pointer`.
pub fn once(p: &mut WasmProg, code: &Code, cells: &Cells, more: impl FnOnce(&mut WasmProg)) {
    p.raw(&[&state_is(REWINDING)[..], &[0x45], &IF].concat());
    map(p, code, RX | linux::PROT_WRITE);
    p.raw(&store(cells.start_sp, &STACK));
    more(p);
    p.raw(&[END]);
}

/// `res = target(x, out)` through the gate import, in an instrumented `_start`: a call made
/// again while rewinding has garbage for arguments and only the target right, and a call that
/// comes back unwinding makes `_start` return. Returns the local `res` is in.
pub fn call_code(p: &mut WasmProg, target: u64, x: i64, out: i64) -> u32 {
    let gate = p.import_func("submilli", "dyncall_j_jj", &[I64, I64, I64], &[I64]);
    let res = p.local_i64();
    for arg in [x, out] {
        // select(arg, GARBAGE, state != REWINDING)
        p.raw(&[&i64c(arg)[..], &i64c(GARBAGE), &state_is(REWINDING), &[0x45, 0x1b]].concat());
    }
    p.u64_const(target);
    p.call(gate);
    p.local_set(res);
    p.raw(&[&state_is(UNWINDING)[..], &IF, &[0x0f, END]].concat());
    res
}

/// Writes the value `code` leaves on the stack to stdout.
pub fn record(p: &mut WasmProg, code: &[u8]) {
    let loc = p.local_i64();
    p.raw(code);
    p.local_set(loc);
    p.record_local_i64(loc);
}

/// `if (*result != 0) wait4(-1, &status, 0, 0);`: the parent waits, so that everything the
/// child writes comes first.
pub fn parent_waits(p: &mut WasmProg, cells: &Cells) {
    p.raw(&[&load(cells.result)[..], &[0x50, 0x45], &IF].concat());
    p.sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(cells.status), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    p.raw(&[END]);
}

/// What one process wrote after its `fork` had returned.
#[derive(Debug)]
pub struct Seen {
    pub res: i64,
    pub fork: i64,
    pub at_fork: i64,
    pub after_fork: i64,
    pub sp: i64,
    pub start_sp: i64,
    /// `state` in the kernel block when the code had returned.
    pub state: i64,
}

/// Runs a guest whose `_start` calls `target(X, &result)` once and whose code forks once, and
/// returns what the child saw, what the parent saw, and the child's wait status.
pub fn fork_once(mut p: WasmProg, cells: &Cells, code: &Code, target: u64) -> (Seen, Seen, i64) {
    once(&mut p, code, cells, |_| {});
    let res = call_code(&mut p, target, X, cells.result);
    let state = p.local_i64();
    p.raw(&[&KB[..], &[0x28, 0x02, 0x00, 0xad]].concat());
    p.local_set(state);
    parent_waits(&mut p, cells);
    p.record_local_i64(res);
    for cell in [cells.result, cells.at_fork, cells.after_fork] {
        record(&mut p, &load(cell));
    }
    record(&mut p, &STACK);
    record(&mut p, &load(cells.start_sp));
    p.record_local_i64(state);
    // The parent also writes the status it waited for.
    p.raw(&[&load(cells.result)[..], &[0x50, 0x45], &IF].concat());
    record(&mut p, &load(cells.status));
    p.raw(&[END]);

    let out = run_wasm(&p.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    assert!(out.fork_refusals.is_empty(), "{:?}", out.fork_refusals);
    let words = decode_i64s(&out.stdout);
    assert_eq!(words.len(), 15, "seven words from the child, eight from the parent: {words:?}");
    let seen = |w: &[i64]| Seen {
        res: w[0],
        fork: w[1],
        at_fork: w[2],
        after_fork: w[3],
        sp: w[4],
        start_sp: w[5],
        state: w[6],
    };
    let (child, parent) = (seen(&words[..7]), seen(&words[7..14]));
    for seen in [&child, &parent] {
        assert_eq!(seen.state, i64::from(RUNNING), "the thread runs again: {seen:?}");
    }
    (child, parent, words[14])
}
