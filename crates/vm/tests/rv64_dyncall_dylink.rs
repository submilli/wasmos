//! M4-08 and M4-09 in a dynamically linked process. A position-independent module imports its
//! function table, so the kernel binds its gate imports with the table of the process, and
//! again with the new table when it builds the process a `fork` creates (`docs/abi.md` §12.3,
//! §13). The signal poll it calls for RV64 code is libc's, in another module (§10.2). And a
//! `fork` under RV64 frames (M4-10) goes through the one `__stack_pointer` its modules share.

#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

mod rv64_dyncall;
mod support;

use rv64_dyncall::asm::addi;
use rv64_dyncall::{A0, A1, RA, RET, S0, SP, add, jalr, ld, sd};
use support::{
    BaseImage, DynMod, NetworkConfig, PAGE_SIZE, TargetHeader, decode_i64s, kernel_block, linux,
    push_sleb, push_uleb, run_wasm_with_env,
};

const I64: u8 = 0x7e;

/// Globals a position-independent module imports, in the order `DynMod` writes them.
const MEMORY_BASE: u8 = 0;
const STACK_POINTER: u8 = 2;
const KERNEL_BLOCK: u8 = 3;
const GOT_TWICE: u8 = 4;

fn i32_const(b: &mut Vec<u8>, value: i32) {
    b.push(0x41);
    push_sleb(b, i64::from(value));
}

fn i64_const(b: &mut Vec<u8>, value: i64) {
    b.push(0x42);
    push_sleb(b, value);
}

fn call(b: &mut Vec<u8>, func: u32) {
    b.push(0x10);
    push_uleb(b, u64::from(func));
}

/// The parent and the forked child each map a page, write one RV64 instruction into it and
/// call it. The instruction is a tail call of the table entry in `a1`, which is a function
/// of a shared library that the dynamic linker gave a slot.
#[test]
fn rv64_code_calls_a_library_function_in_a_dynamic_process_and_in_its_forked_child() {
    let mut lib = DynMod::default();
    let unary = lib.add_ty(&[I64], &[I64]);
    // long twice(long x) { return x + x; }
    lib.add_fn(unary, &[], "twice", vec![0x20, 0x00, 0x20, 0x00, 0x7c]);

    let mut pie = DynMod {
        needed: vec!["libplug.so"],
        target_flags: TargetHeader::FLAG_FORK_INSTRUMENTED,
        extra_global_imports: vec![("GOT.func", "twice")],
        ..DynMod::default()
    };
    let (mmap, fork, wait4) = (pie.import_sys("SYS_mmap"), pie.import_sys("SYS_fork"), pie.import_sys("SYS_wait4"));
    let (write, exit) = (pie.import_sys("SYS_write"), pie.import_sys("SYS_exit_group"));
    let gate_ty = pie.add_ty(&[I64, I64, I64], &[I64]);
    let gate = pie.import_fn("submilli", "dyncall_j_jj", gate_ty);
    let start_ty = pie.add_ty(&[], &[]);

    // Locals: 0 is what `fork` returned, 1 the code, 2 the result.
    let mut b = Vec::new();
    // if (kernel_block->state == REWINDING) { local0 = fork_result; state = RUNNING; }
    // else { SYS_fork(); if (kernel_block->state == UNWINDING) return; }
    b.extend_from_slice(&[0x23, KERNEL_BLOCK, 0x28, 0x02, 0x00]);
    i32_const(&mut b, 2);
    b.extend_from_slice(&[0x46, 0x04, 0x40, 0x23, KERNEL_BLOCK, 0x29, 0x03]);
    push_uleb(&mut b, kernel_block::FORK_RESULT_OFFSET);
    b.extend_from_slice(&[0x21, 0x00, 0x23, KERNEL_BLOCK]);
    i32_const(&mut b, 0);
    b.extend_from_slice(&[0x36, 0x02, 0x00, 0x05]);
    call(&mut b, fork);
    b.extend_from_slice(&[0x1a, 0x23, KERNEL_BLOCK, 0x28, 0x02, 0x00]);
    i32_const(&mut b, 1);
    b.extend_from_slice(&[0x46, 0x04, 0x40, 0x0f, 0x0b, 0x0b]);

    // code = mmap(0, PAGE_SIZE, RWX, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    i64_const(&mut b, 0);
    i64_const(&mut b, PAGE_SIZE.cast_signed());
    i32_const(&mut b, linux::PROT_READ | linux::PROT_WRITE | linux::PROT_EXEC);
    i32_const(&mut b, linux::MAP_PRIVATE | linux::MAP_ANONYMOUS);
    i32_const(&mut b, -1);
    i64_const(&mut b, 0);
    call(&mut b, mmap);
    b.extend_from_slice(&[0x21, 0x01]);
    // *(uint32_t *)code = `jalr x0, 0(a1)`;
    b.extend_from_slice(&[0x20, 0x01]);
    i32_const(&mut b, 0x0005_8067);
    b.extend_from_slice(&[0x36, 0x02, 0x00]);
    // result = code(local0 == 0 ? 21 : 100, &twice);
    i64_const(&mut b, 21);
    i64_const(&mut b, 100);
    b.extend_from_slice(&[0x20, 0x00, 0x50, 0x1b]);
    b.extend_from_slice(&[0x23, GOT_TWICE, 0x20, 0x01]);
    call(&mut b, gate);
    b.extend_from_slice(&[0x21, 0x02]);
    // The parent waits, so the child's output comes first.
    b.extend_from_slice(&[0x20, 0x00, 0x50, 0x45, 0x04, 0x40]);
    i32_const(&mut b, -1);
    b.extend_from_slice(&[0x23, MEMORY_BASE]);
    i64_const(&mut b, 16);
    b.push(0x7c);
    i32_const(&mut b, 0);
    i64_const(&mut b, 0);
    call(&mut b, wait4);
    b.extend_from_slice(&[0x1a, 0x0b]);
    // *memory_base = result; write(1, memory_base, 8); exit_group(0);
    b.extend_from_slice(&[0x23, MEMORY_BASE, 0x20, 0x02, 0x37, 0x03, 0x00]);
    i32_const(&mut b, 1);
    b.extend_from_slice(&[0x23, MEMORY_BASE]);
    i64_const(&mut b, 8);
    call(&mut b, write);
    b.push(0x1a);
    i32_const(&mut b, 0);
    call(&mut b, exit);
    b.push(0x1a);
    pie.add_fn(start_ty, &[(3, I64)], "_start", b);

    let mut base = BaseImage::new();
    base.insert_file("/lib/libplug.so", 0o755, lib.encode());
    let out = run_wasm_with_env(
        &pie.encode(),
        base,
        Vec::new(),
        NetworkConfig::default(),
        vec!["/bin/pie".to_string()],
        vec!["LD_LIBRARY_PATH=/lib".to_string()],
    );
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    assert_eq!(decode_i64s(&out.stdout), [42, 200], "the child's call, then the parent's");
}

/// M4-09 in a dynamically linked process: the poll the kernel calls for RV64 code is the one
/// a shared library exports, as libc does, not one of the module that called the code. The
/// code raises a signal with an `ecall`, and the library's handler writes 7 before the code
/// returns 0 to the program, which writes that.
#[test]
fn rv64_code_in_a_dynamic_process_runs_the_handlers_of_the_library_poll() {
    let mut lib = DynMod::default();
    let (deliver, sigreturn) = (lib.import_sys("SYS_sigdeliver"), lib.import_sys("SYS_rt_sigreturn"));
    let lib_write = lib.import_sys("SYS_write");
    let void = lib.add_ty(&[], &[]);
    // void __submilli_signal_poll(void), for handlers of type void(void) (`docs/abi.md` §10.3).
    let mut b = vec![0x03, 0x40, 0x23, STACK_POINTER];
    call(&mut b, deliver);
    b.extend_from_slice(&[0x22, 0x00, 0x50, 0x04, 0x40, 0x0f, 0x0b]);
    b.extend_from_slice(&[0x23, STACK_POINTER, 0x21, 0x01, 0x20, 0x00, 0x24, STACK_POINTER]);
    b.extend_from_slice(&[0x20, 0x00, 0x29, 0x03, 0x00, 0x11]);
    push_uleb(&mut b, u64::from(void));
    b.extend_from_slice(&[0x00, 0x20, 0x01, 0x24, STACK_POINTER, 0x20, 0x00]);
    call(&mut b, sigreturn);
    b.extend_from_slice(&[0x1a, 0x0c, 0x00, 0x0b]);
    lib.add_fn(void, &[(2, I64)], wasmos_abi::EXPORT_SIGNAL_POLL, b);
    // void on_signal(void) { *memory_base = 7; write(1, memory_base, 8); }
    let mut b = vec![0x23, MEMORY_BASE];
    i64_const(&mut b, 7);
    b.extend_from_slice(&[0x37, 0x03, 0x00]);
    i32_const(&mut b, 1);
    b.extend_from_slice(&[0x23, MEMORY_BASE]);
    i64_const(&mut b, 8);
    call(&mut b, lib_write);
    b.push(0x1a);
    lib.add_fn(void, &[], "on_signal", b);

    let mut pie = DynMod {
        needed: vec!["libsig.so"],
        extra_global_imports: vec![("GOT.func", "on_signal")],
        ..DynMod::default()
    };
    const GOT_ON_SIGNAL: u8 = 4;
    let (mmap, sigaction) = (pie.import_sys("SYS_mmap"), pie.import_sys("SYS_rt_sigaction"));
    let (write, exit) = (pie.import_sys("SYS_write"), pie.import_sys("SYS_exit_group"));
    let gate_ty = pie.add_ty(&[I64], &[I64]);
    let gate = pie.import_fn("submilli", "dyncall_j_v", gate_ty);
    let start_ty = pie.add_ty(&[], &[]);

    // Locals: 0 is the code, 1 the result.
    // memory_base[2] = on_signal; rt_sigaction(SIGUSR1, &memory_base[2], NULL, 8);
    let mut b = vec![0x23, MEMORY_BASE];
    i64_const(&mut b, 16);
    b.extend_from_slice(&[0x7c, 0x23, GOT_ON_SIGNAL, 0x37, 0x03, 0x00]);
    i32_const(&mut b, i32::from(wasmos_abi::signal::SIGUSR1));
    b.extend_from_slice(&[0x23, MEMORY_BASE]);
    i64_const(&mut b, 16);
    b.push(0x7c);
    i64_const(&mut b, 0);
    i64_const(&mut b, 8);
    call(&mut b, sigaction);
    b.push(0x1a);
    // code = mmap(0, PAGE_SIZE, RWX, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    i64_const(&mut b, 0);
    i64_const(&mut b, PAGE_SIZE.cast_signed());
    i32_const(&mut b, linux::PROT_READ | linux::PROT_WRITE | linux::PROT_EXEC);
    i32_const(&mut b, linux::MAP_PRIVATE | linux::MAP_ANONYMOUS);
    i32_const(&mut b, -1);
    i64_const(&mut b, 0);
    call(&mut b, mmap);
    b.extend_from_slice(&[0x21, 0x00]);
    // The code: kill(getpid(), SIGUSR1).
    let words: [u32; 6] = [
        0x0ac0_0893, // li a7, 172 (getpid)
        0x0000_0073, // ecall
        0x00a0_0593, // li a1, 10 (SIGUSR1)
        0x0810_0893, // li a7, 129 (kill)
        0x0000_0073, // ecall
        0x0000_8067, // ret
    ];
    for (i, word) in words.into_iter().enumerate() {
        b.extend_from_slice(&[0x20, 0x00]);
        i32_const(&mut b, word.cast_signed());
        b.extend_from_slice(&[0x36, 0x02]);
        push_uleb(&mut b, 4 * i as u64);
    }
    // *memory_base = code(); write(1, memory_base, 8); exit_group(0);
    b.extend_from_slice(&[0x20, 0x00]);
    call(&mut b, gate);
    b.extend_from_slice(&[0x21, 0x01, 0x23, MEMORY_BASE, 0x20, 0x01, 0x37, 0x03, 0x00]);
    i32_const(&mut b, 1);
    b.extend_from_slice(&[0x23, MEMORY_BASE]);
    i64_const(&mut b, 8);
    call(&mut b, write);
    b.push(0x1a);
    i32_const(&mut b, 0);
    call(&mut b, exit);
    b.push(0x1a);
    pie.add_fn(start_ty, &[(2, I64)], "_start", b);

    let mut base = BaseImage::new();
    base.insert_file("/lib/libsig.so", 0o755, lib.encode());
    let out = run_wasm_with_env(
        &pie.encode(),
        base,
        Vec::new(),
        NetworkConfig::default(),
        vec!["/bin/pie".to_string()],
        vec!["LD_LIBRARY_PATH=/lib".to_string()],
    );
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    assert_eq!(decode_i64s(&out.stdout), [7, 0], "the handler, then the result of `kill`");
}

/// M4-10 in a dynamically linked process: the program calls RV64 code, which calls a function
/// of a shared library, which forks. Both modules are written as `postlink --dyncall-may-fork`
/// leaves them. The code returns what `fork` returned plus the 1000 it kept in a callee-saved
/// register, in the parent and in the child, and the program has its stack pointer back.
#[test]
fn a_library_function_forks_under_rv64_code_in_a_dynamic_process() {
    const FLAGS: u32 = TargetHeader::FLAG_FORK_INSTRUMENTED | TargetHeader::FLAG_DYNCALL_MAY_FORK;
    const GARBAGE: i64 = 0xbad0;
    let state = [0x23, KERNEL_BLOCK, 0x28, 0x02, 0x00];
    // The address `offset` bytes into the module's own memory.
    let own = |b: &mut Vec<u8>, offset: i64| {
        b.extend_from_slice(&[0x23, MEMORY_BASE]);
        i64_const(b, offset);
        b.push(0x7c);
    };

    // long lib_forks(void): `fork`, as the trampoline around `linux.SYS_fork` leaves it.
    let mut lib = DynMod { target_flags: FLAGS, ..DynMod::default() };
    let sys_fork = lib.import_sys("SYS_fork");
    let nullary = lib.add_ty(&[], &[I64]);
    let mut b = state.to_vec();
    i32_const(&mut b, 2);
    b.extend_from_slice(&[0x46, 0x04, I64, 0x23, KERNEL_BLOCK]);
    i32_const(&mut b, 0);
    b.extend_from_slice(&[0x36, 0x02, 0x00, 0x23, KERNEL_BLOCK, 0x29, 0x03]);
    push_uleb(&mut b, kernel_block::FORK_RESULT_OFFSET);
    b.push(0x05);
    call(&mut b, sys_fork);
    b.push(0x0b);
    lib.add_fn(nullary, &[], "lib_forks", b);

    // long code(long x, long (*g)(void)) { return g() + x; }, with `x` in s0 across the call.
    let words = [
        addi(SP, SP, -16),
        sd(RA, SP, 8),
        add(S0, A0, 0),
        jalr(RA, A1),
        add(A0, A0, S0),
        ld(RA, SP, 8),
        addi(SP, SP, 16),
        RET,
    ];
    let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();

    // The program's memory: 0 what it writes, 8 the address of the code, 16 the wait status,
    // 24 its stack pointer before the call, 64 the code to copy.
    let mut pie = DynMod {
        mem_size: 128,
        needed: vec!["libplug.so"],
        target_flags: FLAGS,
        extra_global_imports: vec![("GOT.func", "lib_forks")],
        rodata: vec![(64, code.clone())],
        ..DynMod::default()
    };
    let (mmap, wait4) = (pie.import_sys("SYS_mmap"), pie.import_sys("SYS_wait4"));
    let (write, exit) = (pie.import_sys("SYS_write"), pie.import_sys("SYS_exit_group"));
    let gate_ty = pie.add_ty(&[I64, I64, I64], &[I64]);
    let gate = pie.import_fn("submilli", "dyncall_j_jj", gate_ty);
    let start_ty = pie.add_ty(&[], &[]);

    // if (kernel_block->state != REWINDING) { map the code; note the stack pointer; }
    let mut b = state.to_vec();
    i32_const(&mut b, 2);
    b.extend_from_slice(&[0x47, 0x04, 0x40]);
    own(&mut b, 8);
    i64_const(&mut b, 0);
    i64_const(&mut b, PAGE_SIZE.cast_signed());
    i32_const(&mut b, linux::PROT_READ | linux::PROT_WRITE | linux::PROT_EXEC);
    i32_const(&mut b, linux::MAP_PRIVATE | linux::MAP_ANONYMOUS);
    i32_const(&mut b, -1);
    i64_const(&mut b, 0);
    call(&mut b, mmap);
    b.extend_from_slice(&[0x37, 0x03, 0x00]);
    own(&mut b, 8);
    b.extend_from_slice(&[0x29, 0x03, 0x00]);
    own(&mut b, 64);
    i64_const(&mut b, code.len() as i64);
    b.extend_from_slice(&[0xfc, 0x0a, 0x00, 0x00]);
    own(&mut b, 24);
    b.extend_from_slice(&[0x23, STACK_POINTER, 0x37, 0x03, 0x00, 0x0b]);
    // res = code(1000, &lib_forks); made again while rewinding with only the target right.
    for arg in [&[0x42, 0xe8, 0x07][..], &[0x23, GOT_TWICE]] {
        b.extend_from_slice(arg);
        i64_const(&mut b, GARBAGE);
        b.extend_from_slice(&state);
        i32_const(&mut b, 2);
        b.extend_from_slice(&[0x47, 0x1b]);
    }
    own(&mut b, 8);
    b.extend_from_slice(&[0x29, 0x03, 0x00]);
    call(&mut b, gate);
    b.extend_from_slice(&[0x21, 0x00]);
    // if (kernel_block->state == UNWINDING) return;
    b.extend_from_slice(&state);
    i32_const(&mut b, 1);
    b.extend_from_slice(&[0x46, 0x04, 0x40, 0x0f, 0x0b]);
    // The parent waits, so the child's output comes first.
    b.extend_from_slice(&[0x20, 0x00]);
    i64_const(&mut b, 1000);
    b.extend_from_slice(&[0x52, 0x04, 0x40]);
    i32_const(&mut b, -1);
    own(&mut b, 16);
    i32_const(&mut b, 0);
    i64_const(&mut b, 0);
    call(&mut b, wait4);
    b.extend_from_slice(&[0x1a, 0x0b]);
    // Write the result, then the stack pointer less what it was before the call.
    let put = |b: &mut Vec<u8>, value: &[u8]| {
        b.extend_from_slice(&[0x23, MEMORY_BASE]);
        b.extend_from_slice(value);
        b.extend_from_slice(&[0x37, 0x03, 0x00]);
        i32_const(b, 1);
        b.extend_from_slice(&[0x23, MEMORY_BASE]);
        i64_const(b, 8);
        call(b, write);
        b.push(0x1a);
    };
    put(&mut b, &[0x20, 0x00]);
    let mut moved = vec![0x23, STACK_POINTER];
    own(&mut moved, 24);
    moved.extend_from_slice(&[0x29, 0x03, 0x00, 0x7d]);
    put(&mut b, &moved);
    i32_const(&mut b, 0);
    call(&mut b, exit);
    b.push(0x1a);
    pie.add_fn(start_ty, &[(1, I64)], "_start", b);

    let mut base = BaseImage::new();
    base.insert_file("/lib/libplug.so", 0o755, lib.encode());
    let out = run_wasm_with_env(
        &pie.encode(),
        base,
        Vec::new(),
        NetworkConfig::default(),
        vec!["/bin/pie".to_string()],
        vec!["LD_LIBRARY_PATH=/lib".to_string()],
    );
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    assert!(out.fork_refusals.is_empty(), "{:?}", out.fork_refusals);
    let words = decode_i64s(&out.stdout);
    assert_eq!(words.len(), 4, "{words:?}");
    assert_eq!(words.first().copied(), Some(1000), "the child: fork returned 0");
    assert!(words.get(2).is_some_and(|&res| res > 1001), "the parent: fork returned a pid: {words:?}");
    assert_eq!((words.get(1).copied(), words.get(3).copied()), (Some(0), Some(0)), "both have their stack pointer");
}
