//! The harness, run on inputs that are made here: it has to find modules to compare, and the
//! two engines have to agree on every one.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::arithmetic_side_effects)]

use wasmparser::{Parser, Payload, Validator, WasmFeatures};

use super::generate::Call;
use super::{
    compare, compare_linked, ours, plan, upstream, Compared, Instantiated, Outcome, Plan,
    Refused, Trace, Trap, Value,
};

/// SplitMix64: the bytes of input number `seed`.
fn input(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let mut bytes = Vec::with_capacity(len);
    while bytes.len() < len {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        bytes.extend_from_slice(&(z ^ (z >> 31)).to_le_bytes());
    }
    bytes.truncate(len);
    bytes
}

/// What a generated module has of the proposals: a memory indexed by `i64`, a tail call, an
/// atomic instruction, a bulk-memory or table instruction, a sign-extension or saturating
/// conversion, a multi-value type, a reference instruction, a 128-bit SIMD instruction, an
/// exception instruction. `None` if a memory is shared.
fn proposals(wasm: &[u8]) -> Option<[bool; 9]> {
    let mut has = [false; 9];
    for payload in Parser::new(0).parse_all(wasm) {
        match payload.ok()? {
            Payload::TypeSection(reader) => {
                for ty in reader.into_iter_err_on_gc_types() {
                    let ty = ty.ok()?;
                    has[5] |= ty.results().len() > 1;
                }
            }
            Payload::MemorySection(reader) => {
                for memory in reader {
                    let memory = memory.ok()?;
                    if memory.shared {
                        return None;
                    }
                    has[0] |= memory.memory64;
                }
            }
            Payload::ElementSection(reader) => {
                for elem in reader {
                    let elem = elem.ok()?;
                    has[3] |= !matches!(elem.kind, wasmparser::ElementKind::Active { .. });
                }
            }
            Payload::DataSection(reader) => {
                for data in reader {
                    let data = data.ok()?;
                    has[3] |= !matches!(data.kind, wasmparser::DataKind::Active { .. });
                }
            }
            Payload::CodeSectionEntry(body) => {
                for op in body.get_operators_reader().ok()? {
                    let name = format!("{:?}", op.ok()?);
                    has[1] |= name.starts_with("ReturnCall");
                    has[2] |= name.contains("Atomic");
                    has[3] |= name.starts_with("MemoryCopy")
                        || name.starts_with("MemoryFill")
                        || name.starts_with("MemoryInit")
                        || name.starts_with("DataDrop")
                        || name.starts_with("TableCopy")
                        || name.starts_with("TableFill")
                        || name.starts_with("TableInit")
                        || name.starts_with("ElemDrop");
                    has[4] |= name.contains("Extend8S")
                        || name.contains("Extend16S")
                        || name.contains("Extend32S")
                        || name.contains("TruncSat");
                    has[6] |= name.starts_with("Ref")
                        || name.starts_with("TableGet")
                        || name.starts_with("TableSet")
                        || name.starts_with("TableGrow")
                        || name.starts_with("TableSize");
                    has[7] |= name.starts_with("V128")
                        || name.starts_with("I8x16")
                        || name.starts_with("I16x8")
                        || name.starts_with("I32x4")
                        || name.starts_with("I64x2")
                        || name.starts_with("F32x4")
                        || name.starts_with("F64x2");
                    has[8] |= name.starts_with("Throw") || name.starts_with("TryTable");
                }
            }
            _ => {}
        }
    }
    Some(has)
}

#[test]
fn a_generated_module_is_of_what_the_engine_has_and_exports_what_is_compared() {
    let features = WasmFeatures::MVP
        | WasmFeatures::MUTABLE_GLOBAL
        | WasmFeatures::SIGN_EXTENSION
        | WasmFeatures::SATURATING_FLOAT_TO_INT
        | WasmFeatures::MULTI_VALUE
        | WasmFeatures::EXTENDED_CONST
        | WasmFeatures::BULK_MEMORY
        | WasmFeatures::REFERENCE_TYPES
        | WasmFeatures::MEMORY64
        | WasmFeatures::TAIL_CALL
        | WasmFeatures::THREADS
        | WasmFeatures::SIMD
        | WasmFeatures::EXCEPTIONS;
    let mut made = 0usize;
    let mut with = [0usize; 9];
    for seed in 0..200 {
        let Some(plan) = plan(&input(seed, 2048)) else { continue };
        let valid = Validator::new_with_features(features).validate_all(&plan.wasm);
        let invalid = valid.err().map(|err| err.to_string());
        assert!(invalid.is_none(), "input {seed} made a module the engine has not: {invalid:?}");
        assert!(!plan.calls.is_empty(), "input {seed} made a module with no function");
        let has = proposals(&plan.wasm);
        let has = has.unwrap_or_else(|| panic!("input {seed} made a module with a shared memory"));
        for (count, has) in with.iter_mut().zip(has) {
            *count = count.saturating_add(usize::from(has));
        }
        made = made.saturating_add(1);
    }
    assert!(made >= 150, "only {made} of 200 inputs made a module");
    println!(
        "of {made} modules: {with:?} (memory64, tail-call, atomics, bulk, ext/sat, multi-value, \
         refs, simd, exceptions)"
    );
    assert!(with.iter().all(|count| *count >= 10), "{with:?}");
}

/// Both engines on a module written here: each export called with its arguments.
fn by_hand(wat: &str, calls: &[(&str, &[Value])]) -> (Trace, Trace) {
    by_hand_with_tags(wat, calls, &[])
}

/// The same for a module that exports these tags, in the order of their indices.
pub(super) fn by_hand_with_tags(wat: &str, calls: &[(&str, &[Value])], tags: &[&str]) -> (Trace, Trace) {
    let wasm = wat::parse_str(wat).unwrap_or_else(|err| panic!("{err}"));
    let calls = calls
        .iter()
        .map(|(export, args)| Call { export: (*export).to_string(), args: args.to_vec() })
        .collect();
    let plan = Plan {
        wasm,
        imports: Vec::new(),
        calls,
        memory: Some("m".to_string()),
        tables: Vec::new(),
        globals: Vec::new(),
        tags: tags.iter().map(|name| (*name).to_string()).collect(),
    };
    let run = |veneers| ours::run(&plan, veneers).unwrap_or_else(|why| panic!("this engine: {why}"));
    let ours = run(false);
    assert_eq!(run(true), ours, "with every call through a veneer");
    let upstream = upstream::run(&plan).unwrap_or_else(|why| panic!("upstream: {why}"));
    (ours, upstream)
}

/// A chain of tail calls is far longer than any stack is deep, and exhausts it in neither
/// engine: of every kind, and with arguments that come and go on the stack.
#[test]
fn a_long_chain_of_tail_calls_exhausts_the_stack_in_neither() {
    let wat = r#"(module
      (type $count (func (param i64 i64) (result i64)))
      (type $wide (func (param i64 i64 i64 i64 i64 i64 i64 i64 i64 i64) (result i64)))
      (memory (export "m") 1 1)
      (table 2 2 funcref)
      (elem (i32.const 0) $through_table $wide)
      (func $count (export "count") (type $count)
        (if (i64.eqz (local.get 0)) (then (return (local.get 1))))
        (return_call $count (i64.sub (local.get 0) (i64.const 1)) (i64.add (local.get 1) (i64.const 3))))
      (func $even (export "even") (type $count)
        (if (i64.eqz (local.get 0)) (then (return (local.get 1))))
        (return_call $odd (i64.sub (local.get 0) (i64.const 1)) (i64.add (local.get 1) (i64.const 1))))
      (func $odd (type $count)
        (if (i64.eqz (local.get 0)) (then (return (i64.sub (i64.const 0) (local.get 1)))))
        (return_call $even (i64.sub (local.get 0) (i64.const 1)) (i64.add (local.get 1) (i64.const 1))))
      (func $through_table (export "through-table") (type $count)
        (if (i64.eqz (local.get 0)) (then (return (local.get 1))))
        (return_call_indirect (type $count)
          (i64.sub (local.get 0) (i64.const 1)) (i64.add (local.get 1) (i64.const 1)) (i32.const 0)))
      (func $narrow (export "widening") (type $count)
        (if (i64.eqz (local.get 0)) (then (return (local.get 1))))
        (return_call_indirect (type $wide)
          (i64.sub (local.get 0) (i64.const 1)) (local.get 1) (i64.const 1) (i64.const 2)
          (i64.const 3) (i64.const 4) (i64.const 5) (i64.const 6) (i64.const 7) (i64.const 8)
          (i32.const 1)))
      (func $wide (type $wide)
        (return_call $narrow (local.get 0)
          (i64.add (local.get 1) (i64.add (local.get 2) (i64.add (local.get 3) (local.get 9))))))
      ;; The same depth without tail calls, which no stack holds.
      (func $deep (export "deep") (type $count)
        (if (i64.eqz (local.get 0)) (then (return (local.get 1))))
        (i64.add (i64.const 1) (call $deep (i64.sub (local.get 0) (i64.const 1)) (local.get 1)))))"#;
    const LONG: i64 = 3_000_000;
    let args = [Value::I64(LONG), Value::I64(0)];
    let odd = [Value::I64(LONG + 1), Value::I64(0)];
    let calls: [(&str, &[Value]); 5] = [
        ("count", &args),
        ("even", &args),
        ("even", &odd),
        ("through-table", &args),
        ("widening", &args),
    ];
    let (ours, upstream) = by_hand(wat, &calls);
    let returned = |value| Outcome::Returned(vec![Value::I64(value)]);
    let wanted = [LONG * 3, LONG, -(LONG + 1), LONG, LONG * 11];
    let wanted: Vec<Outcome> = wanted.into_iter().map(returned).collect();
    assert_eq!(ours.calls, wanted);
    assert_eq!(upstream.calls, wanted);
    let compared = compare(&ours, &upstream).unwrap();
    assert_eq!((compared.calls, compared.stack_exhausted), (5, false));
    // And the chain is what did it: the same depth of ordinary calls ends both.
    let (ours, upstream) = by_hand(wat, &[("deep", &args)]);
    let exhausted = vec![Outcome::Trapped(Trap::StackExhausted)];
    assert_eq!((ours.calls, upstream.calls), (exhausted.clone(), exhausted));
}

/// The atomic instructions where they trap, on a memory indexed by `i32` and one by `i64`.
#[test]
fn atomic_accesses_trap_alike() {
    for index in ["i32", "i64"] {
        let wat = format!(
            r#"(module
          (memory (export "m") {index} 1 1)
          (func (export "add") (param {index}) (result i32)
            (i32.atomic.rmw.add (local.get 0) (i32.const 1)))
          (func (export "far") (param {index}) (result i64)
            (i64.atomic.rmw.cmpxchg offset=0xfffffff1 (local.get 0) (i64.const 0) (i64.const 1)))
          (func (export "notify") (param {index}) (result i32)
            (memory.atomic.notify (local.get 0) (i32.const 1)))
          (func (export "wait") (param {index}) (result i32)
            (memory.atomic.wait64 offset=8 (local.get 0) (i64.const 0) (i64.const -1))))"#
        );
        let at = |value: u32| match index {
            "i32" => [Value::I32(value.cast_signed())],
            _ => [Value::I64(i64::from(value))],
        };
        let mut calls: Vec<(&str, [Value; 1])> = Vec::new();
        for export in ["add", "notify", "wait"] {
            let near = [0, 1, 2, 4, 8, 0xfff0, 0xfff4, 0xfff8, 0xfffc, 0x1_0000, 0x1_0002];
            for value in near.into_iter().chain([u32::MAX - 3, u32::MAX]) {
                calls.push((export, at(value)));
            }
        }
        // An index and an offset whose sum is aligned: in a 32-bit memory it passes 2^32.
        calls.push(("far", at(7)));
        calls.push(("far", at(15)));
        let calls: Vec<(&str, &[Value])> = calls.iter().map(|(export, args)| (*export, &args[..])).collect();
        let (ours, upstream) = by_hand(&wat, &calls);
        let compared = compare(&ours, &upstream).unwrap_or_else(|why| panic!("{index}: {why}"));
        let count = |trap: Trap| compared.by_trap[trap as usize];
        assert!(count(Trap::UnalignedAtomic) >= 6 && count(Trap::MemoryOutOfBounds) >= 6);
        // A `wait` at an address a word could be read at is a trap all the same, for the
        // memory is not shared.
        assert_eq!(count(Trap::ExpectedSharedMemory), 3, "{index}");
        assert!(compared.calls > compared.traps);
    }
}

/// Where the two are allowed to differ, they do: if this fails because upstream says what
/// the specification says, `same_outcome` has nothing left to allow.
#[test]
fn an_unaligned_sum_past_the_index_type_is_out_of_bounds_upstream() {
    let wat = r#"(module
      (memory (export "m") 1 1)
      (func (export "notify") (param i32) (result i32)
        (memory.atomic.notify offset=0xfffffff1 (local.get 0) (i32.const 1)))
      (func (export "load") (param i32) (result i32)
        (i32.atomic.load offset=0xfffffff1 (local.get 0))))"#;
    // 0xfffffff1 + 16 is 2^32 + 1: not aligned, and not a number of 32 bits. The sum with
    // 1 is both. An access is tested for alignment first by both, whatever the sum.
    let (far, near) = ([Value::I32(16)], [Value::I32(1)]);
    let calls: [(&str, &[Value]); 4] = [("notify", &far), ("notify", &near), ("load", &far), ("load", &near)];
    let (ours, upstream) = by_hand(wat, &calls);
    let unaligned = Outcome::Trapped(Trap::UnalignedAtomic);
    let outside = Outcome::Trapped(Trap::MemoryOutOfBounds);
    assert_eq!(ours.calls, vec![unaligned.clone(); 4]);
    assert_eq!(upstream.calls, vec![outside, unaligned.clone(), unaligned.clone(), unaligned]);
    assert_eq!(compare(&ours, &upstream).map(|c| c.traps), Ok(4));
    // The other way around is a difference.
    assert!(compare(&upstream, &ours).is_err());
}

#[test]
fn the_engine_agrees_with_upstream_wasmtime_on_generated_modules() {
    agrees(false);
}

/// The same with every call between two functions through a veneer, as in a module of more
/// than 128 MiB of code. Only arm64 has veneers.
#[cfg(target_arch = "aarch64")]
#[test]
fn the_engine_agrees_with_upstream_wasmtime_with_every_call_through_a_veneer() {
    agrees(true);
}

fn agrees(force_veneers: bool) {
    // About half of what is generated lets a reference to an exception out of its function,
    // and is only compiled.
    let inputs: u64 = std::env::var("WASM_DIFF_INPUTS").ok().and_then(|n| n.parse().ok()).unwrap_or(3000);
    let mut total = Compared::default();
    let (mut modules, mut instantiated, mut exhausted) = (0usize, 0usize, 0usize);
    let mut restricted = 0usize;
    for seed in 0..inputs {
        let len = 512usize.saturating_add(usize::try_from(seed % 7).unwrap_or(0).saturating_mul(1024));
        match compare_linked(&input(seed, len), force_veneers) {
            Ok(compared) => {
                modules = modules.saturating_add(usize::from(compared.module));
                instantiated = instantiated.saturating_add(usize::from(compared.instantiated));
                exhausted = exhausted.saturating_add(usize::from(compared.stack_exhausted));
                restricted = restricted.saturating_add(usize::from(compared.restricted));
                total.calls = total.calls.saturating_add(compared.calls);
                total.traps = total.traps.saturating_add(compared.traps);
                total.exceptions = total.exceptions.saturating_add(compared.exceptions);
                for (sum, count) in total.by_trap.iter_mut().zip(compared.by_trap) {
                    *sum = sum.saturating_add(count);
                }
            }
            Err(why) => {
                eprintln!("input {seed} ({len} bytes): {why}");
                std::process::abort();
            }
        }
    }
    println!(
        "compared with upstream Wasmtime (every call through a veneer: {force_veneers}): \
         {inputs} inputs, {modules} modules, {restricted} refused for a reference to an exception that leaves its function, {instantiated} \
         instantiated, {} calls of which {} trapped and {} threw, {exhausted} ended by the \
         stack\n  traps (unreachable, memory, divide by zero, overflow, conversion, undefined \
         element, uninitialized element, type mismatch, stack, unaligned atomic, expected \
         shared memory, null exception): {:?}",
        total.calls, total.traps, total.exceptions, total.by_trap
    );
    // The harness must not agree by doing nothing.
    assert!(instantiated.saturating_mul(3) >= usize::try_from(inputs).unwrap_or(0));
    assert!(restricted > 0 && restricted < instantiated.saturating_mul(2));
    assert!(total.exceptions > 0);
    assert!(total.calls > instantiated.saturating_mul(2));
    assert!(total.traps > 0 && total.traps < total.calls);
}

pub(super) fn trace(calls: Vec<Outcome>, memory: &[u8]) -> Trace {
    Trace {
        refused: None,
        instantiated: Some(Instantiated::Yes),
        calls,
        memory: Some(memory.to_vec()),
        tables: vec![vec![false, true]],
        globals: vec![Value::I64(1)],
    }
}

/// The comparison itself: it sees each kind of difference, and stops where it should.
#[test]
fn a_difference_is_seen() {
    let returned = |bits| Outcome::Returned(vec![Value::F32(bits)]);
    let trapped = Outcome::Trapped;
    let threw = |tag, value| Outcome::Threw(tag, vec![Value::I32(value)]);
    let same = compare(&trace(vec![returned(1)], b"ab"), &trace(vec![returned(1)], b"ab"));
    assert_eq!(same.map(|c| (c.instantiated, c.calls, c.traps)), Ok((true, 1, 0)));

    // One bit of a float, a different trap, a trap against a value, a byte of memory, a table slot.
    let mut diff_table = trace(vec![returned(1)], b"ab");
    diff_table.tables = vec![vec![true, true]];
    let pairs = [
        (trace(vec![returned(1)], b"ab"), trace(vec![returned(0x8000_0001)], b"ab")),
        (
            trace(vec![trapped(Trap::IntegerOverflow)], b"ab"),
            trace(vec![trapped(Trap::IntegerDivideByZero)], b"ab"),
        ),
        (trace(vec![returned(1)], b"ab"), trace(vec![trapped(Trap::Unreachable)], b"ab")),
        (trace(vec![returned(1)], b"ab"), trace(vec![returned(1)], b"ac")),
        (trace(vec![returned(1)], b"ab"), trace(vec![returned(1)], b"abc")),
        (trace(vec![returned(1)], b"ab"), trace(vec![returned(1), returned(1)], b"ab")),
        (trace(vec![returned(1)], b"ab"), diff_table),
        (
            trace(vec![Outcome::Returned(vec![Value::V128(1)])], b"ab"),
            trace(vec![Outcome::Returned(vec![Value::V128(1 << 127)])], b"ab"),
        ),
        // An exception with another tag, with another value, and against a trap.
        (trace(vec![threw(0, 1)], b"ab"), trace(vec![threw(1, 1)], b"ab")),
        (trace(vec![threw(0, 1)], b"ab"), trace(vec![threw(0, 2)], b"ab")),
        (trace(vec![threw(0, 1)], b"ab"), trace(vec![trapped(Trap::Unreachable)], b"ab")),
        (trace(vec![threw(0, 1)], b"ab"), trace(vec![Outcome::Returned(vec![Value::I32(1)])], b"ab")),
    ];
    for (ours, upstream) in &pairs {
        assert!(compare(ours, upstream).is_err(), "{ours:?} and {upstream:?} compare equal");
    }

    // A module only one of the two takes, and one only one of the two instantiates.
    let mut refused = trace(Vec::new(), b"");
    refused.refused = Some(Refused::Other("no".to_string()));
    assert!(compare(&refused, &trace(Vec::new(), b"")).is_err());
    let mut failed = trace(Vec::new(), b"");
    failed.instantiated = Some(Instantiated::StartTrapped(Trap::Unreachable));
    assert!(compare(&failed, &trace(Vec::new(), b"")).is_err());
    // Both trapping identically during instantiation is agreement.
    let mut failed_mem = trace(Vec::new(), b"");
    failed_mem.instantiated = Some(Instantiated::StartTrapped(Trap::MemoryOutOfBounds));
    assert_eq!(compare(&failed_mem, &failed_mem).map(|c| c.instantiated), Ok(false));
    assert!(compare(&failed, &failed_mem).is_err());

    // What follows a call that exhausted the stack in either is not compared.
    let deep = trace(vec![returned(1), trapped(Trap::StackExhausted), returned(2)], b"ab");
    let deeper = trace(vec![returned(1), returned(7), returned(3)], b"zz");
    let stopped = compare(&deep, &deeper).map(|c| (c.calls, c.stack_exhausted));
    assert_eq!(stopped, Ok((1, true)));
}
