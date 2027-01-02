//! The compile half, through what it gives the runtime: the layout of a context, the
//! artifact, and an error for every input it does not accept (`docs/wasm-engine.md` §3, §5).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use wasmos_wasm_compile::layout::{self, GlobalPlace, MemoryPlan};
use wasmos_wasm_compile::{
    AddrType, CompileError, Compiler, FuncType, Options, TrampolineKind, TrapCode, ValType,
};

fn compiler() -> Compiler {
    Compiler::for_host(&Options::default()).unwrap()
}

fn wasm(wat: &str) -> Vec<u8> {
    wat::parse_str(wat).unwrap()
}

/// Two types, one imported function, a table, a memory, an imported global and two of its
/// own, and functions that are exported, in the table, the start, and none of those.
const MODULE: &str = r#"(module
  (type $unary (func (param i32) (result i32)))
  (type $nullary (func))
  (import "env" "f" (func $imported (type $unary)))
  (import "env" "g" (global $g i32))
  (table 4 funcref)
  (memory 1 2)
  (global $a (mut i64) (i64.const 7))
  (global $b f32 (f32.const 1))
  (func $exported (export "exported") (type $unary)
    (i32.div_u (i32.load (local.get 0)) (call $private (local.get 0))))
  (func $private (type $unary) (call $imported (local.get 0)))
  (func $in_table (type $nullary) unreachable)
  (func $start (type $nullary))
  (elem (i32.const 1) $in_table $imported)
  (start $start))"#;

#[test]
fn the_thread_context_is_the_documented_one() {
    assert_eq!(layout::thread::STACK_LIMIT, 0);
    assert_eq!(layout::thread::FUEL, 8);
    assert_eq!(layout::thread::ENTRY_SP, 16);
    assert_eq!(layout::thread::ENTRY_FP, 24);
    assert_eq!(layout::thread::ENTRY_PC, 32);
    assert_eq!((layout::thread::EPOCH, layout::thread::DEADLINE), (40, 48));
    assert_eq!((layout::thread::GLOBALS, layout::thread::SAFEPOINT_PAGE), (56, 64));
    assert_eq!((layout::thread::SAFEPOINT_CALL, layout::thread::SAFEPOINT_ANSWER), (72, 80));
    assert_eq!(layout::thread::WORDS, 11);
    assert_eq!((layout::func_ref::CODE, layout::func_ref::CONTEXT), (0, 8));
    assert_eq!((layout::func_ref::TYPE_ID, layout::func_ref::SIZE), (16, 32));
    assert_eq!(layout::VALUE_SLOT, 16);
    assert_eq!(MemoryPlan::default().guard, MemoryPlan::FULL_GUARD);
    let plan = MemoryPlan::default();
    assert_eq!(plan.mapping(AddrType::I32), Some((1 << 33) + 65536));
    assert_eq!(plan.mapping(AddrType::I64), Some((1 << 34) + (1 << 32) + 65536));
}

#[test]
fn a_plan_admits_only_the_memory_it_describes() {
    let plan = MemoryPlan { guard: 0x1_0000, reservation64: 1 << 30 };
    assert!(plan.admits(AddrType::I32, 1 << 32, 0x1_0000));
    assert!(plan.admits(AddrType::I64, 1 << 30, 0x1_0000));
    // A longer guard is more than was asked for; a shorter one is less.
    assert!(plan.admits(AddrType::I64, 1 << 30, 0x2_0000));
    assert!(!plan.admits(AddrType::I64, 1 << 30, 0xf000));
    // Compiled code clamps an index to the plan's reservation, so no other will do.
    assert!(!plan.admits(AddrType::I64, 1 << 31, 0x1_0000));
    assert!(!plan.admits(AddrType::I32, 1 << 30, 0x1_0000));
    // Not a power of two, less than a page of memory, and past the address space.
    for reservation64 in [3 << 29, 0x8000, 0] {
        let plan = MemoryPlan { guard: 0x1_0000, reservation64 };
        assert!(!plan.admits(AddrType::I64, reservation64, 0x1_0000), "{reservation64:#x}");
    }
    let plan = MemoryPlan { guard: u64::MAX, reservation64: 1 << 30 };
    assert!(!plan.admits(AddrType::I64, 1 << 30, u64::MAX));
}

#[test]
fn an_instance_context_is_laid_out_in_the_documented_order() {
    let artifact = compiler().compile(&wasm(MODULE)).unwrap();
    let layout = &artifact.layout;
    // Header, then 8 bytes per type.
    assert_eq!((layout.type_id(0), layout.type_id(1), layout.type_id(2)), (Some(16), Some(24), None));
    // 24 bytes per imported function (code, context, record), 16 per table and memory.
    assert_eq!((layout.imported_func(0), layout.imported_func(1)), (Some(32), None));
    assert_eq!((layout.table(0), layout.table(1)), (Some(56), None));
    assert_eq!((layout.memory(0), layout.memory(1)), (Some(72), None));
    // The imported global is an address; the module's own are 16-byte cells on a multiple of 16.
    assert_eq!(layout.global(0), Some(GlobalPlace::Indirect(88)));
    assert_eq!(layout.global(1), Some(GlobalPlace::Inline(96)));
    assert_eq!(layout.global(2), Some(GlobalPlace::Inline(112)));
    assert_eq!(layout.global(3), None);
    // A record for each function that is exported, in a table or the start; none for the
    // private one, and none for the imported one, whose record is its exporter's.
    assert_eq!(layout.escaping_funcs(), [1, 3, 4]);
    assert_eq!((layout.func_ref(1), layout.func_ref(3), layout.func_ref(4)), (Some(128), Some(160), Some(192)));
    assert_eq!((layout.func_ref(0), layout.func_ref(2)), (None, None));
    // And back: only the first byte of a record is a record's place.
    assert_eq!((layout.func_of_record(128), layout.func_of_record(160), layout.func_of_record(192)), (Some(1), Some(3), Some(4)));
    assert_eq!((layout.func_of_record(112), layout.func_of_record(136), layout.func_of_record(224)), (None, None, None));
    assert_eq!(layout.func_of_record(-8), None);
    assert_eq!(layout.size(), 224);
}

#[test]
fn an_artifact_has_its_functions_and_trap_sites_in_the_text() {
    let artifact = compiler().compile(&wasm(MODULE)).unwrap();
    let text = u32::try_from(artifact.code.text.len()).unwrap();
    assert_eq!(artifact.funcs.len(), 4, "one offset for each function the module defines");
    assert!(artifact.funcs.windows(2).all(|pair| pair[0] < pair[1]), "in the module's order");
    assert!(artifact.funcs.iter().all(|offset| *offset < text && offset % artifact.code.align == 0));
    assert!(artifact.code.align.is_power_of_two());

    let traps = &artifact.code.traps;
    assert!(traps.windows(2).all(|pair| pair[0].offset <= pair[1].offset), "sorted by offset");
    assert!(traps.iter().all(|site| site.offset < text));
    let has = |code| traps.iter().any(|site| site.code == code);
    assert!(has(TrapCode::MemoryOutOfBounds), "the load");
    assert!(has(TrapCode::IntegerDivideByZero), "the division");
    assert!(has(TrapCode::Unreachable), "the unreachable");
    assert!(has(TrapCode::StackExhausted), "the stack limit of each function");
    // No host instruction is missing on the processor this runs on.
    assert!(artifact.code.libcalls.is_empty());
}

#[test]
fn compiling_in_parallel_gives_one_result() {
    // Enough functions that every worker gets some.
    let mut wat = String::from("(module (memory 1)");
    for index in 0..200 {
        wat.push_str(&format!(
            "(func (param i32) (result i32) (i32.add (i32.load (local.get 0)) (i32.const {index})))"
        ));
    }
    wat.push(')');
    let bytes = wasm(&wat);
    let first = compiler().compile(&bytes).unwrap();
    for _ in 0..4 {
        let again = compiler().compile(&bytes).unwrap();
        assert_eq!(again.code.text, first.code.text);
        assert_eq!(again.funcs, first.funcs);
        assert_eq!(again.code.traps, first.code.traps);
    }
}

#[test]
fn a_small_guard_compiles_a_comparison() {
    let far = wasm("(module (memory 1) (func (param i32) (result i32) (i32.load offset=0x10000 (local.get 0))))");
    let guarded = compiler().compile(&far).unwrap();
    let small = MemoryPlan { guard: 0x1000, ..MemoryPlan::default() };
    let small = Options { memory: small, ..Options::default() };
    let compared = Compiler::for_host(&small).unwrap().compile(&far).unwrap();
    assert_eq!(Compiler::for_host(&small).unwrap().memory_plan().guard, 0x1000);
    // The comparison is code, and a trap site of its own.
    assert!(compared.code.text.len() > guarded.code.text.len());
    assert!(out_of_bounds_sites(&compared.code) > out_of_bounds_sites(&guarded.code));
}

fn out_of_bounds_sites(code: &wasmos_wasm_compile::Code) -> usize {
    code.traps.iter().filter(|site| site.code == TrapCode::MemoryOutOfBounds).count()
}

/// The two forms of an access to a memory indexed by `i64` (`docs/wasm-engine.md` §3.4).
#[test]
fn a_64_bit_index_is_clamped_or_compared() {
    let load = |offset: u64| {
        wasm(&format!(
            "(module (memory i64 1) (func (param i64) (result i32) (i32.load offset={offset} (local.get 0))))"
        ))
    };
    let compiler = compiler();
    let guard = compiler.memory_plan().guard;
    // Within the guard: the only place that can trap is the access itself.
    for offset in [0, 8, guard - 4] {
        let code = compiler.compile(&load(offset)).unwrap().code;
        assert_eq!(out_of_bounds_sites(&code), 1, "offset {offset:#x}");
    }
    // Past it: the sum that can overflow, the comparison, and the access. An offset that
    // no index can make fit has a sum more.
    for (offset, sites) in [(guard - 3, 3), (1 << 40, 3), (u64::MAX - 3, 4), (u64::MAX, 4)] {
        let code = compiler.compile(&load(offset)).unwrap().code;
        assert_eq!(out_of_bounds_sites(&code), sites, "offset {offset:#x}");
    }
    // An `i32` index cannot pass its reservation, so nothing is clamped: the same access
    // is less code.
    let narrow = wasm("(module (memory 1) (func (param i32) (result i32) (i32.load (local.get 0))))");
    let narrow = compiler.compile(&narrow).unwrap().code.text.len();
    assert!(compiler.compile(&load(0)).unwrap().code.text.len() > narrow);
}

#[test]
fn tail_calls_and_atomics_compile() {
    let module = wasm(
        r#"(module
          (type $t (func (param i64) (result i64)))
          (import "env" "f" (func $imported (type $t)))
          (table i64 2 funcref)
          (memory i64 1)
          (elem (i64.const 0) $direct $imported)
          (func $direct (type $t) (return_call $direct (local.get 0)))
          (func (type $t) (return_call $imported (local.get 0)))
          (func (type $t) (return_call_indirect (type $t) (local.get 0) (local.get 0)))
          (func (param i64) (result i32)
            (i32.atomic.rmw.cmpxchg (local.get 0) (i32.const 1) (i32.const 2)))
          (func (param i64) (result i32)
            (memory.atomic.notify (local.get 0) (i32.const 1)))
          (func (param i64) (result i32)
            (memory.atomic.wait64 (local.get 0) (i64.const 1) (i64.const -1))))"#,
    );
    let code = compiler().compile(&module).unwrap().code;
    let sites = |wanted: TrapCode| code.traps.iter().filter(|site| site.code == wanted).count();
    // One test of alignment in each of the three atomic functions, and one `wait` that
    // cannot do anything else.
    assert_eq!(sites(TrapCode::UnalignedAtomic), 3);
    assert_eq!(sites(TrapCode::ExpectedSharedMemory), 1);
    assert_eq!(sites(TrapCode::UndefinedElement), 1);
}

#[test]
fn the_baseline_processor_calls_the_runtime_to_round_where_it_must() {
    let round = wasm("(module (func (param f64) (result f64) (f64.nearest (local.get 0))))");
    let baseline = Options { baseline: true, ..Options::default() };
    let artifact = Compiler::for_host(&baseline).unwrap().compile(&round).unwrap();
    let libcalls = artifact.code.libcalls.len();
    // The least x86-64 has no instruction for it; every arm64 has.
    assert_eq!(libcalls, usize::from(cfg!(target_arch = "x86_64")));
    let text = artifact.code.text.len();
    assert!(artifact.code.libcalls.iter().all(|site| usize::try_from(site.offset).unwrap() + 8 <= text));
}

#[test]
fn the_small_proposals_compile() {
    let module = wasm(
        r#"(module
          (global (export "g") (mut i32) (i32.add (i32.const 1) (i32.mul (i32.const 2) (i32.const 3))))
          (memory 1)
          (table $t0 2 funcref)
          (table $t1 2 externref)
          (data "hello")
          (elem func $f)
          (elem declare func $f)
          (func $f (param i32 f64 externref) (result i32 i64 funcref)
            (memory.init 0 (i32.const 0) (i32.const 0) (i32.const 5))
            (memory.copy (i32.const 8) (i32.const 0) (i32.const 5))
            (memory.fill (i32.const 16) (i32.const 42) (i32.const 4))
            (data.drop 0)
            (table.init $t0 0 (i32.const 0) (i32.const 0) (i32.const 1))
            (table.copy $t0 $t0 (i32.const 1) (i32.const 0) (i32.const 1))
            (table.fill $t1 (i32.const 0) (local.get 2) (i32.const 2))
            (elem.drop 0)
            (drop (table.grow $t1 (ref.null extern) (i32.const 1)))
            (drop (table.size $t1))
            (drop (ref.is_null (table.get $t1 (i32.const 0))))
            (table.set $t1 (i32.const 0) (local.get 2))
            (i32.extend8_s (local.get 0))
            (i64.trunc_sat_f64_s (local.get 1))
            (ref.func $f)))"#,
    );
    let artifact = compiler().compile(&module).unwrap();
    assert_eq!(artifact.layout.escaping_funcs(), [0]);
}

#[test]
fn simd_compiles_and_v128_trampolines_build() {
    let module = wasm(
        r#"(module
          (memory 1)
          (global (export "v") (mut v128) (v128.const i32x4 1 2 3 4))
          (func (export "work") (param v128 v128) (result v128)
            (local v128)
            (local.set 2 (i32x4.add (local.get 0) (local.get 1)))
            (v128.store (i32.const 0) (local.get 2))
            (i8x16.swizzle
              (v128.load (i32.const 0))
              (i8x16.shuffle 0 1 2 3 4 5 6 7 16 17 18 19 20 21 22 23
                (global.get 0) (local.get 2)))))"#,
    );
    compiler().compile(&module).unwrap();
    let ty = FuncType::new([ValType::V128, ValType::I32], [ValType::V128, ValType::V128]);
    compiler().trampoline(&ty, TrampolineKind::Entry).unwrap();
    compiler().trampoline(&ty, TrampolineKind::Host).unwrap();
}

/// A call inside a `try_table` has a handler, a call outside one has none, and a throw of
/// the function's own needs none: the artifact says where each handler is, and keeps
/// that when it is written and read.
#[test]
fn a_call_inside_a_try_table_has_a_handler() {
    let module = wasm(
        r#"(module
          (tag $t (param i32))
          (func $throw (param i32) (throw $t (local.get 0)))
          (func (param i32) (result i32)
            (call $throw (i32.const 0))
            (block $h (result i32)
              (try_table (catch $t $h)
                (call $throw (local.get 0))
                (call $throw (local.get 0))
                (throw $t (i32.const 1)))
              (unreachable))))"#,
    );
    let artifact = compiler().compile(&module).unwrap();
    let handlers = &artifact.code.handlers;
    assert_eq!(handlers.len(), 2, "{handlers:?}");
    let text = u32::try_from(artifact.code.text.len()).unwrap();
    // Both are in the second function, the one with the `try_table`.
    let inside = *artifact.funcs.last().unwrap();
    for site in handlers {
        let within = |offset: u32| offset > inside && offset < text;
        assert!(within(site.ret) && within(site.handler), "{site:?}");
        assert_eq!(site.frame % 16, 0, "{site:?}");
    }
    assert!(handlers.windows(2).all(|pair| pair[0].ret < pair[1].ret));
    let read = wasmos_wasm_compile::Artifact::decode(&artifact.encode()).unwrap();
    assert_eq!(&read.code.handlers, handlers);
    assert_eq!((read.desc.tags.as_slice(), read.desc.imported_tags), (&[0][..], 0));

    // A reference to an exception where it leaves its function is refused by that name,
    // in a binary and in a description an embedder made.
    let escapes = wasm("(module (func (param exnref)))");
    let refused = compiler().compile(&escapes).map(|_| ());
    assert!(matches!(refused, Err(CompileError::ExceptionEscapes(_))), "{refused:?}");
    let mut desc = read.desc.clone();
    let ty = wasmos_wasm_compile::GlobalType { content: ValType::ExnRef, mutable: true };
    desc.globals.push(ty);
    assert!(matches!(desc.restriction(), Err(CompileError::ExceptionEscapes("a global"))));
}

#[test]
fn a_module_of_a_later_proposal_is_refused() {
    let later = [
        ("a second memory", "(module (memory 1) (memory 1))"),
        ("a shared memory", "(module (memory 1 1 shared))"),
        (
            "relaxed SIMD",
            "(module (func (param v128 v128) (result v128) (i8x16.relaxed_swizzle (local.get 0) (local.get 1))))",
        ),
        ("a memory of other pages", "(module (memory 1 (pagesize 1)))"),
        ("typed function reference", "(module (type $t (func)) (func (param (ref null $t))))"),
        ("the older exception instructions", "(module (tag $e) (func try nop catch $e end))"),
        ("GC struct", "(module (type (struct (field i32))))"),
    ];
    for (what, wat) in later {
        match compiler().compile(&wasm(wat)) {
            Err(CompileError::Invalid { .. } | CompileError::Malformed { .. }) => {}
            other => panic!("{what} was not refused: {:?}", other.map(|_| ())),
        }
    }
}

/// The input is untrusted: whatever the bytes, the answer is an artifact or an error.
#[test]
fn broken_input_is_an_error_and_never_a_panic() {
    let compiler = compiler();
    let good = wasm(MODULE);
    assert!(compiler.compile(&[]).is_err());
    // Cut anywhere. A cut between two sections can leave a module; a cut inside the header
    // or inside the last section, the code, cannot.
    let cut = |len: usize| compiler.compile(&good[..len]).is_ok();
    let still_modules = (0..good.len()).filter(|len| cut(*len)).count();
    assert!((0..8).all(|len| !cut(len)) && cut(8), "the header alone is the empty module");
    assert!(!cut(good.len() - 1) && still_modules < 16, "{still_modules} cuts left a module");
    // Every byte, changed three ways. Most are refused and some are still a module.
    let mut accepted = 0usize;
    for at in 0..good.len() {
        for change in [0x01u8, 0x80, 0xff] {
            let mut bytes = good.clone();
            bytes[at] ^= change;
            accepted += usize::from(compiler.compile(&bytes).is_ok());
        }
    }
    assert!(accepted < good.len() * 3);
}

#[test]
fn a_type_gets_its_two_trampolines() {
    let ty = FuncType::new([ValType::I32, ValType::I64, ValType::F32, ValType::F64], [ValType::F64]);
    let entry = compiler().trampoline(&ty, TrampolineKind::Entry).unwrap();
    let host = compiler().trampoline(&ty, TrampolineKind::Host).unwrap();
    for trampoline in [&entry, &host] {
        assert!(trampoline.at < u32::try_from(trampoline.code.text.len()).unwrap());
    }
    assert_ne!(entry.code.text, host.code.text);
    // A host function that does not return normally ends in a trap the trampoline raises.
    assert!(host.code.traps.iter().any(|site| site.code == TrapCode::Host));
    // And for a type of no values at all.
    for kind in [TrampolineKind::Entry, TrampolineKind::Host] {
        compiler().trampoline(&FuncType::new([], []), kind).unwrap();
    }
}
