//! M4-11: a WebAssembly exception passes through RV64 code (`docs/abi.md` §11, §12.3,
//! `docs/arch.md` §8.5).
//!
//! `longjmp` and a C++ `throw` both end in a `throw` of a tag, and the `try_table` that
//! catches it may be above code the interpreter runs. The interpreter's frames in between are
//! discarded, as the frames of WebAssembly functions are. The guests check what the catching
//! function finds afterwards, and that the kernel no longer counts the frames.

// A failed step in a test should stop it with a message; offsets are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

mod rv64_dyncall;
mod support;

use rv64_dyncall::asm::addi;
use rv64_dyncall::forking::{
    END, IF, LOCAL_GET, LOCAL_SET, REWINDING, RUNNING, STACK, UNWINDING, X, call_code, call_func, i32c,
    i64c, kb_load, load, once, parent_waits, prog, record, set_state, state_is, store,
};
use rv64_dyncall::{
    A0, CAUGHT, Code, Guest, RET, S0, SP, STACK_POINTER, T1, V, add, calling, ld, record_caught,
    record_stack_pointer, run_with_frames, sd, throwing, try_catching,
};
use support::{
    Arg, BaseImage, DynMod, NetworkConfig, PAGE_SIZE, WasmProg, decode_i64s, kernel_block, linux,
    run_wasm_with_env,
};

// Every guest runs twice: interpreted, and translated (`docs/arch.md` §8.13).
use rv64_dyncall::run_wasm;
use wasmos_kernel::signal::SIGABRT;

const I64: u8 = 0x7e;
/// What the guests throw. It has no byte a terminal would rewrite.
const THROWN: i64 = 0x6042;

/// `void throws(long v)`, which throws `tag` with `v`.
fn throws(p: &mut WasmProg, tag: u32) -> u64 {
    p.add_table_func(&[I64], &[], &[], throwing(tag, &[LOCAL_GET, 0]))
}

/// `void f(long v) { throws(v + 1); }` in RV64 code, with a stack frame of its own.
fn passes_on(throws: u64) -> Vec<u32> {
    calling(throws, 32, &[addi(A0, A0, 1)], &[])
}

/// The "done when": a function called from RV64 code throws, as `longjmp` does, and the
/// `try_table` of the function that called the code catches it, as its `setjmp` would. That
/// function has its `__stack_pointer` back, though the callee threw with its own, and the
/// interpreter runs code afterwards as before.
#[test]
fn a_throw_below_rv64_code_is_caught_above_it() {
    let mut p = WasmProg::new().with_kernel_block();
    let tag = p.add_tag();
    let throws = throws(&mut p, tag);
    let mut code = Code::default();
    let through = code.func(&passes_on(throws));
    let next = code.func(&[addi(A0, A0, 1), RET]);

    let mut guest = Guest::from_prog(p, &code);
    record_stack_pointer(&mut guest.p);
    guest.p.raw(&try_catching(tag));
    guest.call("v_j", &[V::I64(THROWN - 1)], through);
    record_caught(&mut guest.p);
    record_stack_pointer(&mut guest.p);
    guest.call("j_j", &[V::I64(1)], next);

    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    let got = decode_i64s(&out.stdout);
    let [before, caught, after, next] = got[..] else { panic!("{got:?}") };
    assert_eq!(caught, THROWN, "what the function threw, through the code");
    assert_eq!(before, after, "the catching function's __stack_pointer");
    assert_eq!(next, 2, "a call into RV64 code after the catch");
}

/// Two levels of RV64 code with a WebAssembly function between them, and a throw below the
/// inner one that only `_start` catches. With 126 frames counted below the guest's own, its
/// two are the deepest the kernel allows, so the second throw gets as deep as the first only
/// if both frames were counted out when the exception passed.
#[test]
fn a_throw_through_two_levels_of_rv64_code_leaves_no_frame_counted() {
    let mut p = WasmProg::new().with_kernel_block();
    let tag = p.add_tag();
    let gate = p.import_func("submilli", "dyncall_v_j", &[I64, I64], &[]);
    let throws = throws(&mut p, tag);
    let mut code = Code::default();
    let inner = code.func(&passes_on(throws));
    // void middle(long v) { inner(v + 1); }
    let body = [&[LOCAL_GET, 0][..], &i64c(1), &[0x7c], &i64c(inner.cast_signed()), &call_func(gate)].concat();
    let middle = p.add_table_func(&[I64], &[], &[], body);
    let outer = code.func(&passes_on(middle));

    let buf = p.scratch(8);
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(buf), Arg::I64(2)]);
    p.drop_top();
    let mut guest = Guest::from_prog(p, &code);
    for _ in 0..2 {
        guest.p.raw(&try_catching(tag));
        guest.call("v_j", &[V::I64(THROWN - 3)], outer);
        record_caught(&mut guest.p);
    }

    let out = run_with_frames(guest.finish(), 126);
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    assert_eq!(decode_i64s(&out.stdout), [THROWN, THROWN]);
}

/// A function between two levels of RV64 code catches what is thrown below the inner one.
/// Only the inner frame is discarded: the function has the `__stack_pointer` it had before
/// the call, and the outer code gets its result and goes on with its own stack and registers.
#[test]
fn a_function_between_two_levels_of_rv64_code_catches_and_the_outer_code_goes_on() {
    let mut p = WasmProg::new().with_kernel_block();
    let tag = p.add_tag();
    let gate = p.import_func("submilli", "dyncall_v_j", &[I64, I64], &[]);
    let (sp_before, sp_after) = (p.scratch(8), p.scratch(8));
    let throws = throws(&mut p, tag);
    let mut code = Code::default();
    let inner = code.func(&passes_on(throws));
    // long middle(long v) { return setjmp(env) ? caught + 100 : (inner(v), 99); }
    let body = [
        &store(sp_before, &STACK)[..],
        &try_catching(tag),
        &[LOCAL_GET, 0],
        &i64c(inner.cast_signed()),
        &call_func(gate),
        &CAUGHT,
        &[LOCAL_SET, 1],
        &store(sp_after, &STACK),
        &[LOCAL_GET, 1],
        &i64c(100),
        &[0x7c],
    ]
    .concat();
    let middle = p.add_table_func(&[I64], &[I64], &[(1, I64)], body);
    // long outer(long x) { return middle(x) + x + (x + 7); }, with `x` in its stack frame and
    // `x + 7` in a callee-saved register across the call.
    let outer = code.func(&calling(
        middle,
        32,
        &[sd(A0, SP, 8), addi(S0, A0, 7)],
        &[ld(T1, SP, 8), add(A0, A0, T1), add(A0, A0, S0)],
    ));

    let mut guest = Guest::from_prog(p, &code);
    record_stack_pointer(&mut guest.p);
    guest.call("j_j", &[V::I64(5)], outer);
    record_stack_pointer(&mut guest.p);
    for cell in [sp_before, sp_after] {
        record(&mut guest.p, &load(cell));
    }

    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    let got = decode_i64s(&out.stdout);
    let [before, res, after, middle_before, middle_after] = got[..] else { panic!("{got:?}") };
    assert_eq!(res, (5 + 1 + 100) + 5 + (5 + 7), "inner threw x + 1, and outer added what it kept");
    assert_eq!(before, after, "the __stack_pointer of `_start`");
    assert_eq!(middle_before, middle_after, "the __stack_pointer of the catching function");
    assert!(middle_before < before, "which runs below the outer code's stack");
}

/// An exception that passes RV64 code and finds no `try_table` above it ends the process
/// with `SIGABRT`, as one that only passes WebAssembly functions does (`docs/abi.md` §11).
#[test]
fn a_throw_that_nothing_above_rv64_code_catches_is_sigabrt() {
    let mut p = WasmProg::new().with_kernel_block();
    let tag = p.add_tag();
    let throws = throws(&mut p, tag);
    let mut code = Code::default();
    let through = code.func(&passes_on(throws));
    let next = code.func(&[addi(A0, A0, 1), RET]);

    let mut guest = Guest::from_prog(p, &code);
    guest.call("j_j", &[V::I64(1)], next);
    guest.call("v_j", &[V::I64(THROWN)], through);
    guest.call("j_j", &[V::I64(2)], next);

    let out = run_wasm(&guest.finish(), &["/bin/test"], &[], b"");
    assert_eq!(decode_i64s(&out.stdout), [2], "the first call returns, the second does not");
    assert_eq!(out.exit_code, 128 + i32::from(SIGABRT), "crashes: {:#?}", out.crashes);
    let crash = out.main_crash().unwrap_or_else(|| panic!("no crash report"));
    assert_eq!((crash.signal, crash.reason.description()), (SIGABRT, "uncaught exception"));
}

/// A function that RV64 code called forks, and throws when `fork` has returned: in the parent
/// from the call the kernel made again while the thread rewound, and in the child from a call
/// its process never made a first time. Both arrive at the `try_table` of `_start`, which was
/// entered again on the way back in, and `_start` has its `__stack_pointer`, which only the
/// record of the interpreter's frame still had.
#[test]
fn a_function_that_forked_below_rv64_code_throws_through_it_in_parent_and_child() {
    let (mut p, cells) = prog();
    let tag = p.add_tag();
    let sys_fork = p.import_sys("SYS_fork");
    // long forks_and_jumps(void): `fork` with 48 bytes of stack in use, then `longjmp`. It is
    // written as `postlink` leaves `fork` and its caller (`forking::forks`).
    let body = [
        &state_is(REWINDING)[..],
        &IF,
        &set_state(RUNNING),
        &kb_load(kernel_block::FORK_RESULT_OFFSET),
        &[LOCAL_SET, 0, 0x05],
        &STACK,
        &i64c(-48),
        &[0x7c, 0x24, STACK_POINTER],
        &call_func(sys_fork),
        &[LOCAL_SET, 0],
        &state_is(UNWINDING),
        &IF,
        &i64c(0),
        &[0x0f, END, END],
        &store(cells.result, &[LOCAL_GET, 0]),
        &throwing(tag, &i64c(THROWN)),
    ]
    .concat();
    let forks = p.add_table_func(&[], &[I64], &[(1, I64)], body);
    let mut code = Code::default();
    let target = code.func(&calling(forks, 32, &[], &[]));

    once(&mut p, &code, &cells, |_| {});
    p.raw(&try_catching(tag));
    let _ = call_code(&mut p, target, X, cells.result);
    p.raw(&CAUGHT);
    let caught = p.local_i64();
    p.local_set(caught);
    parent_waits(&mut p, &cells);
    p.record_local_i64(caught);
    for value in [&load(cells.result)[..], &STACK, &load(cells.start_sp)] {
        record(&mut p, value);
    }
    record(&mut p, &[&state_is(RUNNING)[..], &[0xad]].concat());

    let out = run_wasm(&p.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    assert!(out.fork_refusals.is_empty(), "{:?}", out.fork_refusals);
    let words = decode_i64s(&out.stdout);
    let [child, parent] = words.as_chunks::<5>().0 else { panic!("{words:?}") };
    assert_eq!(child[1], 0, "the child comes first: {words:?}");
    assert!(parent[1] > 1, "the parent has the child's pid: {words:?}");
    for [caught, _, sp, start_sp, running] in [child, parent] {
        assert_eq!(*caught, THROWN, "{words:?}");
        assert_eq!(sp, start_sp, "the __stack_pointer of `_start`: {words:?}");
        assert_eq!(*running, 1, "the thread runs again: {words:?}");
    }
}

/// In a dynamically linked process the tag is one the modules share (`docs/abi.md` §13): a
/// function of a shared library throws it, RV64 code of the program is in between, and the
/// program catches it and has the stack pointer the modules share back.
#[test]
fn a_library_function_throws_through_rv64_code_of_the_program() {
    /// Globals a position-independent module imports, in the order `DynMod` writes them.
    const MEMORY_BASE: u8 = 0;
    const SHARED_STACK_POINTER: u8 = 2;
    const GOT_LIB_THROWS: u8 = 4;

    let mut lib = DynMod::default();
    let tag_ty = lib.add_ty(&[I64], &[]);
    lib.tag_imports.push(("env", "__c_longjmp", tag_ty));
    // void lib_throws(long v), which throws `__c_longjmp` with `v`.
    lib.add_fn(tag_ty, &[], "lib_throws", throwing(0, &[LOCAL_GET, 0]));

    let mut pie = DynMod {
        needed: vec!["libthrow.so"],
        extra_global_imports: vec![("GOT.func", "lib_throws")],
        ..DynMod::default()
    };
    let tag_ty = pie.add_ty(&[I64], &[]);
    pie.tag_imports.push(("env", "__c_longjmp", tag_ty));
    let (mmap, write, exit) =
        (pie.import_sys("SYS_mmap"), pie.import_sys("SYS_write"), pie.import_sys("SYS_exit_group"));
    let gate_ty = pie.add_ty(&[I64, I64, I64], &[]);
    let gate = pie.import_fn("submilli", "dyncall_v_jj", gate_ty);
    let start_ty = pie.add_ty(&[], &[]);

    // *memory_base = value; write(1, memory_base, 8);
    let put = |value: &[u8]| {
        let base = [0x23, MEMORY_BASE];
        [&base[..], value, &[0x37, 0x03, 0x00], &i32c(1), &base, &i64c(8), &call_func(write), &[0x1a]].concat()
    };
    let rwx = linux::PROT_READ | linux::PROT_WRITE | linux::PROT_EXEC;
    // Locals: 0 is the code, 1 the stack pointer before the call, 2 what was caught.
    let body = [
        // code = mmap(0, PAGE_SIZE, RWX, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        &i64c(0)[..],
        &i64c(PAGE_SIZE.cast_signed()),
        &i32c(rwx),
        &i32c(linux::MAP_PRIVATE | linux::MAP_ANONYMOUS),
        &i32c(-1),
        &i64c(0),
        &call_func(mmap),
        &[LOCAL_SET, 0],
        // The code: `addi sp, sp, -32; jalr x0, 0(a1)`, which calls the table entry in `a1`
        // with 32 bytes of the stack in use.
        &[LOCAL_GET, 0],
        &i32c(0xfe01_0113_u32.cast_signed()),
        &[0x36, 0x02, 0x00],
        &[LOCAL_GET, 0],
        &i32c(0x0005_8067),
        &[0x36, 0x02, 0x04],
        &[0x23, SHARED_STACK_POINTER, LOCAL_SET, 1],
        // if (!setjmp(env)) code(THROWN, &lib_throws);
        &try_catching(0),
        &i64c(THROWN),
        &[0x23, GOT_LIB_THROWS, LOCAL_GET, 0],
        &call_func(gate),
        &CAUGHT,
        &[LOCAL_SET, 2],
        // What was caught, and how far the stack pointer is from where it was.
        &put(&[LOCAL_GET, 2]),
        &put(&[0x23, SHARED_STACK_POINTER, LOCAL_GET, 1, 0x7d]),
        &i32c(0),
        &call_func(exit),
        &[0x1a],
    ]
    .concat();
    pie.add_fn(start_ty, &[(3, I64)], "_start", body);

    let mut base = BaseImage::new();
    base.insert_file("/lib/libthrow.so", 0o755, lib.encode());
    let out = run_wasm_with_env(
        &pie.encode(),
        base,
        Vec::new(),
        NetworkConfig::default(),
        vec!["/bin/pie".to_string()],
        vec!["LD_LIBRARY_PATH=/lib".to_string()],
    );
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    assert_eq!(decode_i64s(&out.stdout), [THROWN, 0], "what the library threw, and the stack pointer");
}
