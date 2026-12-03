//! M4-08 in a dynamically linked process: a position-independent module imports its function
//! table, so the kernel binds its gate imports with the table of the process, and again with
//! the new table when it builds the process a `fork` creates (`docs/abi.md` §12.3, §13).

#![allow(clippy::panic)]

mod support;

use support::{
    BaseImage, DynMod, NetworkConfig, PAGE_SIZE, TargetHeader, decode_i64s, kernel_block, linux,
    push_sleb, push_uleb, run_wasm_with_env,
};

const I64: u8 = 0x7e;

/// Globals a position-independent module imports, in the order `DynMod` writes them.
const MEMORY_BASE: u8 = 0;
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
