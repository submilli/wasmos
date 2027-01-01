//! The harness on exceptions, with modules that are written here.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::arithmetic_side_effects)]

use super::tests::{by_hand_with_tags, trace};
use super::{compare, ours, upstream, Outcome, Plan, Refused, Trap, Value};

/// Exceptions where an embedder sees them: one that nothing catches, by its tag and its
/// values bit for bit, a null reference thrown, and what a module did before and after.
#[test]
fn exceptions_end_alike() {
    let wat = r#"(module
      (tag $a (export "e0") (param i32 f32))
      (tag $b (export "e1") (param i32 f32))
      (tag $wide (export "e2") (param v128 i64 f64))
      (memory (export "m") 1 1)
      (func $throw (param i32)
        (i32.store (i32.const 0) (local.get 0))
        (if (i32.and (local.get 0) (i32.const 1))
          (then (throw $a (local.get 0) (f32.const nan:0x200001)))
          (else (throw $b (local.get 0) (f32.const -0)))))
      (func (export "uncaught") (param i32) (call $throw (local.get 0)))
      (func (export "wide") (param i64)
        (throw $wide (v128.const i64x2 -1 7) (local.get 0) (f64.const nan:0x4000000000001)))
      (func (export "caught") (param i32) (result i32 f32)
        (block $h (result i32 f32)
          (try_table (catch $a $h) (call $throw (local.get 0)))
          (unreachable)))
      (func (export "again") (param i32) (local exnref)
        (block $h (result exnref)
          (try_table (catch_all_ref $h) (call $throw (local.get 0)))
          (unreachable))
        (local.set 1)
        (i32.store (i32.const 4) (i32.const -1))
        (throw_ref (local.get 1)))
      (func (export "null") (local exnref) (throw_ref (local.get 0)))
      (func (export "after-a-trap") (param i32) (result i32)
        (block $h
          (try_table (catch_all $h) (drop (i32.div_u (i32.const 1) (local.get 0))))
          (return (i32.const 1)))
        (i32.const 2)))"#;
    let (one, two, zero, long) = ([Value::I32(1)], [Value::I32(2)], [Value::I32(0)], [Value::I64(-9)]);
    let calls: [(&str, &[Value]); 9] = [
        ("uncaught", &one),
        ("uncaught", &two),
        ("wide", &long),
        ("caught", &one),
        ("caught", &two),
        ("again", &two),
        ("null", &[]),
        ("after-a-trap", &one),
        ("after-a-trap", &zero),
    ];
    let (ours, upstream) = by_hand_with_tags(wat, &calls, &["e0", "e1", "e2"]);
    let a = |value| Outcome::Threw(0, vec![Value::I32(value), Value::F32(0x7fa0_0001)]);
    let b = |value| Outcome::Threw(1, vec![Value::I32(value), Value::F32(0x8000_0000)]);
    let wide = vec![
        Value::V128(u128::from(u64::MAX) | 7 << 64),
        Value::I64(-9),
        Value::F64(0x7ff4_0000_0000_0001),
    ];
    let wanted = vec![
        a(1),
        b(2),
        Outcome::Threw(2, wide),
        Outcome::Returned(vec![Value::I32(1), Value::F32(0x7fa0_0001)]),
        b(2),
        b(2),
        Outcome::Trapped(Trap::NullException),
        Outcome::Returned(vec![Value::I32(1)]),
        // A trap is no exception: no clause takes it.
        Outcome::Trapped(Trap::IntegerDivideByZero),
    ];
    assert_eq!(ours.calls, wanted);
    assert_eq!(upstream.calls, wanted);
    let compared = compare(&ours, &upstream).unwrap();
    assert_eq!((compared.calls, compared.exceptions, compared.traps), (9, 5, 2));
}

/// A module this engine refuses for its restriction and upstream takes is counted, and is
/// the only refusal that is no difference.
#[test]
fn a_module_outside_the_restriction_is_counted() {
    for wat in [
        "(module (global (mut exnref) (ref.null exn)))",
        "(module (table 1 1 exnref))",
        "(module (func (param exnref)))",
        "(module (tag (param exnref)))",
    ] {
        let plan = plan_of(wat);
        let ours = ours::run(&plan, false).unwrap();
        assert_eq!(ours.refused, Some(Refused::Restriction), "{wat}");
        let upstream = upstream::compile(&plan);
        assert_eq!(upstream.refused, None, "{wat}");
        let compared = compare(&ours, &upstream).unwrap();
        assert!(compared.restricted && !compared.instantiated, "{wat}");
    }
    // Upstream refusing it too is a difference, and so is any other refusal of ours.
    let mut restricted = trace(Vec::new(), b"");
    restricted.refused = Some(Refused::Restriction);
    let mut refused = trace(Vec::new(), b"");
    refused.refused = Some(Refused::Other("no".to_string()));
    assert!(compare(&restricted, &refused).is_err());
    assert!(compare(&refused, &trace(Vec::new(), b"")).is_err());
    assert!(compare(&trace(Vec::new(), b""), &restricted).is_err());
}

fn plan_of(wat: &str) -> Plan {
    Plan {
        wasm: wat::parse_str(wat).unwrap(),
        imports: Vec::new(),
        calls: Vec::new(),
        memory: None,
        tables: Vec::new(),
        globals: Vec::new(),
        tags: Vec::new(),
    }
}
