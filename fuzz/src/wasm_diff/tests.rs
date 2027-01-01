//! The harness, run on inputs that are made here: it has to find modules to compare, and the
//! two engines have to agree on every one.

use super::{
    compare, compare_wasm_engines, plan, Compared, Instantiated, Outcome, Trace, Trap, Value,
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

#[test]
fn a_generated_module_is_of_webassembly_1_0_and_exports_what_is_compared() {
    let features = wasmparser::WasmFeatures::MVP;
    let mut made = 0usize;
    for seed in 0..200 {
        let Some(plan) = plan(&input(seed, 2048)) else { continue };
        let valid = wasmparser::Validator::new_with_features(features).validate_all(&plan.wasm);
        let invalid = valid.err().map(|err| err.to_string());
        assert!(invalid.is_none(), "input {seed} made a module that is not of 1.0: {invalid:?}");
        assert!(!plan.calls.is_empty(), "input {seed} made a module with no function");
        made = made.saturating_add(1);
    }
    assert!(made >= 150, "only {made} of 200 inputs made a module");
}

#[test]
fn the_engine_agrees_with_upstream_wasmtime_on_generated_modules() {
    let inputs: u64 = std::env::var("WASM_DIFF_INPUTS").ok().and_then(|n| n.parse().ok()).unwrap_or(1500);
    let mut total = Compared::default();
    let (mut modules, mut instantiated, mut exhausted) = (0usize, 0usize, 0usize);
    for seed in 0..inputs {
        let len = 512usize.saturating_add(usize::try_from(seed % 7).unwrap_or(0).saturating_mul(1024));
        match compare_wasm_engines(&input(seed, len)) {
            Ok(compared) => {
                modules = modules.saturating_add(usize::from(compared.module));
                instantiated = instantiated.saturating_add(usize::from(compared.instantiated));
                exhausted = exhausted.saturating_add(usize::from(compared.stack_exhausted));
                total.calls = total.calls.saturating_add(compared.calls);
                total.traps = total.traps.saturating_add(compared.traps);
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
        "compared with upstream Wasmtime: {inputs} inputs, {modules} modules, {instantiated} \
         instantiated, {} calls of which {} trapped, {exhausted} ended by the stack\n  traps \
         (unreachable, memory, divide by zero, overflow, conversion, undefined element, \
         uninitialized element, type mismatch, stack): {:?}",
        total.calls, total.traps, total.by_trap
    );
    // The harness must not agree by doing nothing.
    assert!(instantiated.saturating_mul(2) >= usize::try_from(inputs).unwrap_or(0));
    assert!(total.calls > instantiated.saturating_mul(2));
    assert!(total.traps > 0 && total.traps < total.calls);
}

fn trace(calls: Vec<Outcome>, memory: &[u8]) -> Trace {
    Trace {
        refused: None,
        instantiated: Some(Instantiated::Yes),
        calls,
        memory: Some(memory.to_vec()),
        globals: vec![Value::I64(1)],
    }
}

/// The comparison itself: it sees each kind of difference, and stops where it should.
#[test]
fn a_difference_is_seen() {
    let returned = |bits| Outcome::Returned(vec![Value::F32(bits)]);
    let trapped = Outcome::Trapped;
    let same = compare(&trace(vec![returned(1)], b"ab"), &trace(vec![returned(1)], b"ab"));
    assert_eq!(same.map(|c| (c.instantiated, c.calls, c.traps)), Ok((true, 1, 0)));

    // One bit of a float, a different trap, a trap against a value, a byte of memory.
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
    ];
    for (ours, upstream) in &pairs {
        assert!(compare(ours, upstream).is_err(), "{ours:?} and {upstream:?} compare equal");
    }

    // A module only one of the two takes, and one only one of the two instantiates.
    let mut refused = trace(Vec::new(), b"");
    refused.refused = Some("no".to_string());
    assert!(compare(&refused, &trace(Vec::new(), b"")).is_err());
    let mut failed = trace(Vec::new(), b"");
    failed.instantiated = Some(Instantiated::StartTrapped(Trap::Unreachable));
    assert!(compare(&failed, &trace(Vec::new(), b"")).is_err());
    // A segment out of bounds is a refusal here and a trap upstream.
    let mut unlinked = trace(Vec::new(), b"");
    unlinked.instantiated = Some(Instantiated::SegmentOutOfBounds);
    failed.instantiated = Some(Instantiated::StartTrapped(Trap::MemoryOutOfBounds));
    assert_eq!(compare(&unlinked, &failed).map(|c| c.instantiated), Ok(false));

    // What follows a call that exhausted the stack in either is not compared.
    let deep = trace(vec![returned(1), trapped(Trap::StackExhausted), returned(2)], b"ab");
    let deeper = trace(vec![returned(1), returned(7), returned(3)], b"zz");
    let stopped = compare(&deep, &deeper).map(|c| (c.calls, c.stack_exhausted));
    assert_eq!(stopped, Ok((1, true)));
}
