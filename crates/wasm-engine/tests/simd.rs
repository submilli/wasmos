//! 128-bit SIMD integration tests: `v128` across API boundaries (params, results,
//! multi-value, tail calls, host functions, locals, globals), the 32-register AArch64
//! global bank, canonicalization across control flow, trapping stores, and relaxed SIMD
//! refusal (`docs/wasm-engine.md` §1, §3.3, §4.2).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::arithmetic_side_effects)]

use std::fmt::Write;

use wasmos_wasm_engine::{
    Config, Engine, Error, Extern, Func, FuncType, Global, GlobalType, Instance, Module, Store,
    Thread, TrapCode, Val, ValType,
};

fn engine() -> Engine {
    Engine::new(&Config::default()).unwrap()
}

fn vec_i32x4(a: i32, b: i32, c: i32, d: i32) -> u128 {
    let mut bytes = [0u8; 16];
    bytes[0..4].copy_from_slice(&a.to_le_bytes());
    bytes[4..8].copy_from_slice(&b.to_le_bytes());
    bytes[8..12].copy_from_slice(&c.to_le_bytes());
    bytes[12..16].copy_from_slice(&d.to_le_bytes());
    u128::from_le_bytes(bytes)
}

#[test]
fn v128_params_results_multivalue_tail_calls_and_host_functions() {
    let engine = engine();
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();

    // Host function taking two v128s and returning two v128s (XOR and lane-swap).
    let host_ty = FuncType::new([ValType::V128, ValType::V128], [ValType::V128, ValType::V128]);
    let host_fn = Func::new(&store, host_ty, |_, args, results| {
        let (Val::V128(a), Val::V128(b)) = (args[0], args[1]) else {
            panic!("expected v128 args");
        };
        results[0] = Val::V128(a ^ b);
        results[1] = Val::V128(a.rotate_left(64));
        Ok(())
    })
    .unwrap();

    let wat = r#"(module
      (import "host" "mix" (func $mix (param v128 v128) (result v128 v128)))
      (type $mv (func (param i32 v128 v128) (result v128 v128)))
      (table 1 funcref)
      (elem (i32.const 0) $tail_step)

      (func $tail_step (export "tail") (type $mv)
        (if (i32.eqz (local.get 0))
          (then (return_call $mix (local.get 1) (local.get 2))))
        (return_call_indirect (type $mv)
          (i32.sub (local.get 0) (i32.const 1))
          (i32x4.add (local.get 1) (v128.const i32x4 1 2 3 4))
          (local.get 2)
          (i32.const 0)))

      ;; Local of v128 starts zeroed; select and blocks carry mixed lane types.
      (func (export "control") (param i32 v128 v128) (result v128)
        (local $z v128)
        (local $tmp v128)
        (local.set $tmp
          (if (result v128) (local.get 0)
            (then (f32x4.add (local.get 1) (local.get 2)))
            (else (i64x2.add (local.get 1) (local.get 2)))))
        (select (result v128)
          (i16x8.add (local.get $tmp) (local.get $z))
          (f64x2.neg (local.get $tmp))
          (i32.and (local.get 0) (i32.const 1)))))"#;

    let module = Module::new(&engine, &wat::parse_str(wat).unwrap()).unwrap();
    let instance =
        Instance::new(&store, &module, &[Extern::Func(host_fn)], &mut thread).unwrap();

    // Tail call chain of 100 steps into host function returning multi-value v128.
    let tail = instance.func(&store, "tail").unwrap().unwrap();
    let a = vec_i32x4(10, 20, 30, 40);
    let b = vec_i32x4(0x1111_2222, 0x3333_4444, 0x5555_6666, 0x7777_8888);
    let got = thread.call(tail, &[Val::I32(100), Val::V128(a), Val::V128(b)]).unwrap();
    let expected_a = vec_i32x4(110, 220, 330, 440);
    assert_eq!(got, vec![Val::V128(expected_a ^ b), Val::V128(expected_a.rotate_left(64))]);

    // Control flow canonicalizing f32x4 / i64x2 / i16x8 / f64x2 across if and select.
    let control = instance.func(&store, "control").unwrap().unwrap();
    let ones_f32 = u128::from_le_bytes({
        let mut out = [0u8; 16];
        for i in 0..4 {
            out[i * 4..(i + 1) * 4].copy_from_slice(&1.5f32.to_le_bytes());
        }
        out
    });
    let twos_f32 = u128::from_le_bytes({
        let mut out = [0u8; 16];
        for i in 0..4 {
            out[i * 4..(i + 1) * 4].copy_from_slice(&2.25f32.to_le_bytes());
        }
        out
    });
    let sum_f32 = u128::from_le_bytes({
        let mut out = [0u8; 16];
        for i in 0..4 {
            out[i * 4..(i + 1) * 4].copy_from_slice(&3.75f32.to_le_bytes());
        }
        out
    });
    assert_eq!(
        thread.call(control, &[Val::I32(1), Val::V128(ones_f32), Val::V128(twos_f32)]).unwrap(),
        vec![Val::V128(sum_f32)]
    );
}

/// Thirty-two mutable `v128` globals (as translated AArch64 code holds `v0`–`v31`),
/// plus imported immutable and mutable `v128` globals.
#[test]
fn thirty_two_v128_globals_and_imports() {
    let engine = engine();
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();

    let imported_const = Global::new(
        &store,
        GlobalType { content: ValType::V128, mutable: false },
        Val::V128(0xdead_beef_cafe_babe_0123_4567_89ab_cdef),
    )
    .unwrap();
    let imported_mut = Global::new(
        &store,
        GlobalType { content: ValType::V128, mutable: true },
        Val::V128(0),
    )
    .unwrap();

    let mut wat = String::from(
        r#"(module
          (import "env" "c" (global $ic v128))
          (import "env" "m" (global $im (mut v128)))
          (global (export "copy_c") v128 (global.get $ic))
        "#,
    );
    for i in 0..32u64 {
        let lo = i.wrapping_mul(0x0101_0101_0101_0101);
        let hi = (!lo) ^ i;
        writeln!(
            wat,
            "  (global $v{i} (export \"v{i}\") (mut v128) (v128.const i64x2 {lo} {hi}))",
            lo = lo.cast_signed(),
            hi = hi.cast_signed()
        )
        .unwrap();
    }
    wat.push_str("  (func (export \"xor_all\") (param $mask v128)\n");
    for i in 0..32 {
        writeln!(wat, "    (global.set $v{i} (v128.xor (global.get $v{i}) (local.get $mask)))")
            .unwrap();
    }
    wat.push_str("    (global.set $im (v128.xor (global.get $ic) (local.get $mask)))))\n");

    let module = Module::new(&engine, &wat::parse_str(&wat).unwrap()).unwrap();
    let instance = Instance::new(
        &store,
        &module,
        &[Extern::Global(imported_const), Extern::Global(imported_mut)],
        &mut thread,
    )
    .unwrap();

    let Some(Extern::Global(copy_c)) = instance.export(&store, "copy_c").unwrap() else {
        panic!("missing copy_c");
    };
    assert_eq!(
        copy_c.get(&store).unwrap(),
        Val::V128(0xdead_beef_cafe_babe_0123_4567_89ab_cdef)
    );

    let mask: u128 = 0xf0e1_d2c3_b4a5_9687_7869_5a4b_3c2d_1e0f;
    let xor_all = instance.func(&store, "xor_all").unwrap().unwrap();
    thread.call(xor_all, &[Val::V128(mask)]).unwrap();

    assert_eq!(
        imported_mut.get(&store).unwrap(),
        Val::V128(0xdead_beef_cafe_babe_0123_4567_89ab_cdef ^ mask)
    );

    for i in 0..32u64 {
        let Some(Extern::Global(g)) = instance.export(&store, &format!("v{i}")).unwrap() else {
            panic!("missing v{i}");
        };
        let lo = i.wrapping_mul(0x0101_0101_0101_0101);
        let hi = (!lo) ^ i;
        let initial = u128::from(lo) | (u128::from(hi) << 64);
        assert_eq!(g.get(&store).unwrap(), Val::V128(initial ^ mask), "v{i}");
        let replacement = initial.wrapping_add(1);
        g.set(&store, Val::V128(replacement)).unwrap();
        assert_eq!(g.get(&store).unwrap(), Val::V128(replacement), "v{i} after host set");
    }
}

#[test]
fn v128_store_across_end_writes_nothing_and_reports_fault_address() {
    let engine = engine();
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();
    let wat = r#"(module
      (memory (export "m") 1 1)
      (func (export "store") (param i32 v128) (v128.store (local.get 0) (local.get 1)))
      (func (export "load") (param i32) (result v128) (v128.load (local.get 0))))"#;
    let module = Module::new(&engine, &wat::parse_str(wat).unwrap()).unwrap();
    let instance = Instance::new(&store, &module, &[], &mut thread).unwrap();
    let memory = instance.memory(&store, "m").unwrap().unwrap();
    let store_fn = instance.func(&store, "store").unwrap().unwrap();
    let load_fn = instance.func(&store, "load").unwrap().unwrap();

    memory.write(&store, 0xfff0, &[0xaa; 16]).unwrap();
    // Crossing 0x10000 by 8 bytes must trap and leave memory untouched.
    let err = thread
        .call(store_fn, &[Val::I32(0xfff8), Val::V128(u128::MAX)])
        .unwrap_err();
    let trap = err.as_trap().unwrap();
    assert_eq!(trap.code(), TrapCode::MemoryOutOfBounds);
    assert_eq!(trap.fault_address(), Some(0x1_0000));

    let mut bytes = [0u8; 16];
    memory.read(&store, 0xfff0, &mut bytes).unwrap();
    assert_eq!(bytes, [0xaa; 16]);

    // Exact last 16 bytes succeed.
    let val = 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10u128;
    thread.call(store_fn, &[Val::I32(0xfff0), Val::V128(val)]).unwrap();
    assert_eq!(thread.call(load_fn, &[Val::I32(0xfff0)]).unwrap(), vec![Val::V128(val)]);
}

#[test]
fn v128_type_errors_and_relaxed_simd_refused() {
    let engine = engine();
    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();

    let ty = GlobalType { content: ValType::V128, mutable: true };
    assert!(matches!(Global::new(&store, ty, Val::I64(0)), Err(Error::Arguments(_))));
    let g = Global::new(&store, ty, Val::V128(1)).unwrap();
    assert!(matches!(g.set(&store, Val::I32(1)), Err(Error::Arguments(_))));

    let wants_i64 = Module::new(
        &engine,
        &wat::parse_str(r#"(module (import "m" "g" (global (mut i64))))"#).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        Instance::new(&store, &wants_i64, &[Extern::Global(g)], &mut thread),
        Err(Error::Link(_))
    ));

    // Relaxed SIMD instructions must be refused at validation.
    for op in [
        "(i8x16.relaxed_swizzle (local.get 0) (local.get 1))",
        "(f32x4.relaxed_min (local.get 0) (local.get 1))",
        "(f64x2.relaxed_max (local.get 0) (local.get 1))",
        "(i16x8.relaxed_q15mulr_s (local.get 0) (local.get 1))",
        "(i16x8.relaxed_dot_i8x16_i7x16_s (local.get 0) (local.get 1))",
        "(i32x4.relaxed_trunc_f32x4_s (local.get 0))",
    ] {
        let wat = format!("(module (func (param v128 v128) (result v128) {op}))");
        let wasm = wat::parse_str(&wat).unwrap();
        assert!(matches!(Module::new(&engine, &wasm), Err(Error::Compile(_))), "{op} was accepted");
    }
}
