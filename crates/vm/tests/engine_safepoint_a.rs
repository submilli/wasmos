//! M0-20: safepoints in compiled code, as a `Host` compiles it (`docs/arch.md` §10.1, §15;
//! `docs/wasm-engine.md` §3.7). Each module is compiled by `Host::compile`, which names
//! `__submilli_signal_poll` to the engine as the function a requested poll calls, and run on
//! a store of the Host's engine one time slice at a time. The engine's own tests of the
//! mechanism, with names of its own, are `crates/wasm-engine/tests/safepoints.rs` and
//! `exceptions.rs`.

#![allow(clippy::panic)]

mod safepoint_rig;
mod wasm_builders;

use wasmos_abi::EXPORT_SIGNAL_POLL;
use wasmos_wasm_engine::{Instance, Progress, Store, Thread, Val};

use safepoint_rig::{Sliced, Ticker, compile, func, global, host};
use wasm_builders::{TestResult, WasmMod, op_call, op_i32, op_i64, push_uleb};

/// A module of the ABI with nothing imported.
fn module() -> WasmMod {
    WasmMod { target_flags: Some(0), ..WasmMod::default() }
}

// M0-20 Test 1: Fast-path loop execution has no spurious polls across normal epoch ticks,
// and runs the poll only when requested on the Store.
#[test]
fn safepoint_fast_path_loop_matches_unpolled_module_without_spurious_polls() -> TestResult {
    let host = host()?;

    let build_sum_mod = |with_poll: bool| -> Vec<u8> {
        let mut m = module();
        let ty_sum = m.add_type(&[0x7e], &[]); // (i64) -> () (writes result to global 0)
        let ty_poll = m.add_type(&[], &[]); // () -> ()
        m.globals.push((0x7e, true, 0)); // global 0: result_sum

        // locals: param 0 = n (i64), local 1 = i (i64), local 2 = acc (i64)
        let mut sum_ops = Vec::new();
        sum_ops.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // block { loop {
        sum_ops.extend_from_slice(&[0x20, 0x01, 0x20, 0x00, 0x51]); // i == n
        sum_ops.extend_from_slice(&[0x0d, 0x01]); // br_if 1
        sum_ops.extend_from_slice(&[0x20, 0x01]);
        op_i64(&mut sum_ops, 1);
        sum_ops.extend_from_slice(&[0x7c, 0x22, 0x01]); // i = i + 1
        sum_ops.extend_from_slice(&[0x20, 0x02, 0x7c, 0x21, 0x02]); // acc += i
        sum_ops.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]); // br 0; end; end
        sum_ops.extend_from_slice(&[0x20, 0x02, 0x24, 0x00]); // global 0 = acc
        m.defined_funcs.push((ty_sum, vec![(2, 0x7e)], sum_ops));
        m.exports.push(("sum", 0x00, 0));
        m.exports.push(("result_sum", 0x03, 0));

        if with_poll {
            m.globals.push((0x7f, true, 0)); // global 1: poll_calls
            let mut poll_ops = Vec::new();
            poll_ops.extend_from_slice(&[0x23, 0x01]);
            op_i32(&mut poll_ops, 1);
            poll_ops.extend_from_slice(&[0x6a, 0x24, 0x01]); // poll_calls += 1
            m.defined_funcs.push((ty_poll, Vec::new(), poll_ops));
            m.exports.push((EXPORT_SIGNAL_POLL, 0x00, 1));
            m.exports.push(("poll_calls", 0x03, 1));
        }
        m.encode()
    };

    let mod_unpolled = compile(&host, &build_sum_mod(false))?;
    let mod_polled = compile(&host, &build_sum_mod(true))?;
    assert!(mod_unpolled.code_len() > 0 && mod_polled.code_len() > 0);
    let engine = mod_polled.engine().clone();
    let instantiate = |module| -> Result<(Store, Instance), wasm_builders::TestError> {
        let store = Store::new(&engine);
        let instance = Instance::new(&store, module, &[], &mut Thread::new(&store)?)?;
        Ok((store, instance))
    };

    // Nobody advances the epoch: the loop runs to its end in one slice.
    let (store_u, inst_u) = instantiate(&mod_unpolled)?;
    let mut run_u = Sliced::new(&store_u, func(&store_u, inst_u, "sum")?, &[Val::I64(5_000_000)])?;
    assert_eq!(run_u.finish()?, 0);

    let (store_p, inst_p) = instantiate(&mod_polled)?;
    let sum_p = func(&store_p, inst_p, "sum")?;
    let res_p_g = global(&store_p, inst_p, "result_sum")?;
    let poll_calls_g = global(&store_p, inst_p, "poll_calls")?;

    // Run across forced epoch ticks WITHOUT requesting a signal poll: zero polls may fire.
    let mut run_p = Sliced::new(&store_p, sum_p, &[Val::I64(5_000_000)])?;
    engine.increment_epoch();
    let ticks = run_p.finish()?;
    assert!(ticks >= 1, "expected at least one epoch yield");
    let res_u_g = global(&store_u, inst_u, "result_sum")?;
    assert_eq!(run_u.global(res_u_g)?.i64(), Some(12_500_002_500_000));
    assert_eq!(run_p.global(res_p_g)?.i64(), Some(12_500_002_500_000));
    assert_eq!(run_p.global(poll_calls_g)?.i32(), Some(0));

    // Now request a signal poll and step across one epoch tick: exactly 1 poll fires. The
    // tick is a yield of its own first, and the poll is run by the safepoint it yielded at.
    let mut run_p2 = Sliced::new(&store_p, sum_p, &[Val::I64(1000)])?;
    engine.increment_epoch();
    run_p2.request_poll();
    assert_eq!(run_p2.step()?, Progress::Yielded);
    assert_eq!(run_p2.global(poll_calls_g)?.i32(), Some(0));
    assert_eq!(run_p2.step()?, Progress::Returned(Vec::new()));
    assert_eq!(run_p2.global(res_p_g)?.i64(), Some(500_500));
    assert_eq!(run_p2.global(poll_calls_g)?.i32(), Some(1));

    // With no tick in the way the poll is all that happens: once, at the entry.
    let mut run_p3 = Sliced::new(&store_p, sum_p, &[Val::I64(1000)])?;
    run_p3.request_poll();
    assert_eq!(run_p3.step()?, Progress::Returned(Vec::new()));
    assert_eq!(run_p3.global(poll_calls_g)?.i32(), Some(1));
    Ok(())
}

// A poll requested while a module that has no `__submilli_signal_poll` is running cannot
// be made, and must not stop that module from being preempted.
#[test]
fn requested_poll_in_a_module_without_one_keeps_it_preemptible() -> TestResult {
    let host = host()?;
    let mut m = module();
    let ty_sum = m.add_type(&[0x7e], &[]); // (i64) -> ()
    m.globals.push((0x7e, true, 0)); // global 0: result
                                     // param 0 = n, local 1 = i, local 2 = acc; no call inside the loop
    let mut ops = Vec::new();
    ops.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // block { loop {
    ops.extend_from_slice(&[0x20, 0x01, 0x20, 0x00, 0x51, 0x0d, 0x01]); // br_if i == n
    ops.extend_from_slice(&[0x20, 0x01]);
    op_i64(&mut ops, 1);
    ops.extend_from_slice(&[0x7c, 0x22, 0x01]); // i = i + 1
    ops.extend_from_slice(&[0x20, 0x02, 0x7c, 0x21, 0x02]); // acc += i
    ops.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]); // br 0 } }
    ops.extend_from_slice(&[0x20, 0x02, 0x24, 0x00]); // result = acc
    m.defined_funcs.push((ty_sum, vec![(2, 0x7e)], ops));
    m.exports.push(("sum", 0x00, 0));
    m.exports.push(("result", 0x03, 0));
    let module = compile(&host, &m.encode())?;
    let engine = module.engine().clone();

    let store = Store::new(&engine);
    let inst = Instance::new(&store, &module, &[], &mut Thread::new(&store)?)?;
    let result = global(&store, inst, "result")?;

    // Long enough to span many ticks. Every safepoint of the loop takes its slow half while
    // the poll waits for something that can run it, which is what makes this long.
    let n: i64 = 40_000_000;
    let mut run = Sliced::new(&store, func(&store, inst, "sum")?, &[Val::I64(n)])?;
    run.request_poll();
    let ticker = Ticker::new(&engine);
    let outcome = run.finish();
    drop(ticker);
    let suspensions = outcome?;

    let expected = n
        .checked_mul(n.saturating_add(1))
        .and_then(|x| x.checked_div(2));
    assert_eq!(run.global(result)?.i64(), expected);
    assert!(
        suspensions >= 2,
        "the loop was preempted {suspensions} times after the poll request"
    );
    Ok(())
}

// M0-20 Test 3: `siglongjmp` (`throw $__c_longjmp`) from a safepoint-invoked signal handler
// unwinds out of an uninstrumented `for(;;){}` callee and reaches `sigsetjmp` in its caller.
#[test]
fn siglongjmp_from_safepoint_handler_reaches_caller_sigsetjmp() -> TestResult {
    let host = host()?;
    let mut m = WasmMod {
        table64_min: Some(4),
        ..module()
    };
    let ty_void = m.add_type(&[], &[]); // 0
    let ty_jmp = m.add_type(&[0x7e], &[]); // 1: tag (param i64)
    let ty_handler = m.add_type(&[0x7f], &[]); // 2: (i32) -> ()
    m.tags.push(ty_jmp); // tag 0 = __c_longjmp
    m.globals.push((0x7f, true, 0)); // global 0 = sig_depth
    m.globals.push((0x7e, true, 0)); // global 1 = jumped_val
    m.globals.push((0x7f, true, 0)); // global 2 = in_spin

    // Func 0: `spin_forever` — marks `in_spin = 1`, then pure `(loop (br 0))` (no calls, no try_table!)
    let mut f_spin = Vec::new();
    op_i32(&mut f_spin, 1);
    f_spin.extend_from_slice(&[0x24, 0x02, 0x03, 0x40, 0x0c, 0x00, 0x0b]);

    // Func 1: `caller_with_sigsetjmp` — saves sig_depth, wraps `call $spin_forever` in
    // `try_table (catch $c_longjmp $caught)`, restores sig_depth on catch, stores payload.
    let mut f_caller = Vec::new();
    f_caller.extend_from_slice(&[0x23, 0x00, 0x21, 0x00]); // local 0 = saved sig_depth
    f_caller.extend_from_slice(&[0x02, 0x7e]); // block $caught (result i64)
    f_caller.extend_from_slice(&[0x1f, 0x40, 0x01, 0x00, 0x00, 0x00]); // try_table (catch 0 0)
    op_call(&mut f_caller, 0); // call spin_forever
    f_caller.push(0x0b); // end try_table
    op_i64(&mut f_caller, -1);
    f_caller.push(0x0b); // end block $caught
    f_caller.extend_from_slice(&[0x24, 0x01]); // jumped_val = payload
    f_caller.extend_from_slice(&[0x20, 0x00, 0x24, 0x00]); // restore sig_depth = local 0

    // Func 2: `__submilli_signal_poll` — increments sig_depth, calls table[2](10)
    let mut f_poll = Vec::new();
    f_poll.extend_from_slice(&[0x23, 0x00]);
    op_i32(&mut f_poll, 1);
    f_poll.extend_from_slice(&[0x6a, 0x24, 0x00]);
    op_i32(&mut f_poll, 10);
    op_i64(&mut f_poll, 2);
    f_poll.push(0x11);
    push_uleb(&mut f_poll, u64::from(ty_handler));
    push_uleb(&mut f_poll, 0);

    // Func 3: `handler(signo)` at table[2] — executes `siglongjmp`: `throw 0 (0x5afe_c0de)`
    let mut f_handler = Vec::new();
    op_i64(&mut f_handler, 0x5afe_c0de);
    f_handler.extend_from_slice(&[0x08, 0x00]);

    m.defined_funcs = vec![
        (ty_void, Vec::new(), f_spin),
        (ty_void, vec![(1, 0x7f)], f_caller),
        (ty_void, Vec::new(), f_poll),
        (ty_handler, Vec::new(), f_handler),
    ];
    m.elem_at_2 = vec![3];
    m.exports = vec![
        ("caller", 0x00, 1),
        (EXPORT_SIGNAL_POLL, 0x00, 2),
        ("sig_depth", 0x03, 0),
        ("jumped_val", 0x03, 1),
        ("in_spin", 0x03, 2),
    ];

    let module = compile(&host, &m.encode())?;
    let store = Store::new(module.engine());
    let inst = Instance::new(&store, &module, &[], &mut Thread::new(&store)?)?;
    let sig_depth_g = global(&store, inst, "sig_depth")?;
    let jumped_val_g = global(&store, inst, "jumped_val")?;
    let in_spin_g = global(&store, inst, "in_spin")?;

    let mut run = Sliced::new(&store, func(&store, inst, "caller")?, &[])?;
    run.step_until_global_eq(in_spin_g, 1)?;
    run.request_poll();
    // Nothing advances the epoch any more, so at most the tick that was on its way yields
    // once more; the loop has no other way out than the handler's jump.
    assert!(run.finish()? <= 1);
    assert_eq!(run.global(jumped_val_g)?.i64(), Some(0x5afe_c0de));
    assert_eq!(run.global(sig_depth_g)?.i32(), Some(0));
    Ok(())
}

// M0-20 Test 4: A safepoint poll inside a `try_table` region with zero explicit calls is
// covered by that `try_table`'s catch clauses, and the loop after the catch still reaches
// its safepoints.
#[test]
fn safepoint_poll_inside_try_table_is_caught_by_enclosing_catch_clause() -> TestResult {
    let host = host()?;
    let mut m = module();
    let ty_void = m.add_type(&[], &[]); // 0
    let ty_tag = m.add_type(&[0x7e], &[]); // 1
    m.tags.push(ty_tag); // tag 0
    m.globals.push((0x7e, true, 0)); // global 0: out_val
    m.globals.push((0x7f, true, 0)); // global 1: in_try_loop

    let mut f_run = Vec::new();
    f_run.extend_from_slice(&[0x02, 0x7e]); // block (result i64)
    f_run.extend_from_slice(&[0x1f, 0x40, 0x01, 0x00, 0x00, 0x00]); // try_table (catch 0 0)
    op_i32(&mut f_run, 1);
    f_run.extend_from_slice(&[0x24, 0x01]); // in_try_loop = 1 (zero calls inside try_table!)
    f_run.extend_from_slice(&[0x03, 0x40, 0x0c, 0x00, 0x0b]); // loop { br 0 }
    f_run.push(0x0b); // end try_table
    op_i64(&mut f_run, -1);
    f_run.push(0x0b); // end block
    f_run.extend_from_slice(&[0x21, 0x00]); // local 0 (val) = caught value (777)

    f_run.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // post-catch loop: local 1 = i
    f_run.extend_from_slice(&[0x20, 0x01]);
    op_i64(&mut f_run, 100);
    f_run.extend_from_slice(&[0x51, 0x0d, 0x01, 0x20, 0x01]);
    op_i64(&mut f_run, 1);
    f_run.extend_from_slice(&[0x7c, 0x22, 0x01, 0x20, 0x00, 0x7c, 0x21, 0x00]);
    f_run.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);
    f_run.extend_from_slice(&[0x20, 0x00, 0x24, 0x00]); // out_val = val (5827)

    let mut f_poll = Vec::new();
    op_i64(&mut f_poll, 777);
    f_poll.extend_from_slice(&[0x08, 0x00]);

    m.defined_funcs = vec![
        (ty_void, vec![(2, 0x7e)], f_run),
        (ty_void, Vec::new(), f_poll),
    ];
    m.exports = vec![
        ("run", 0x00, 0),
        (EXPORT_SIGNAL_POLL, 0x00, 1),
        ("out_val", 0x03, 0),
        ("in_try_loop", 0x03, 1),
    ];

    let module = compile(&host, &m.encode())?;
    let store = Store::new(module.engine());
    let inst = Instance::new(&store, &module, &[], &mut Thread::new(&store)?)?;
    let out_g = global(&store, inst, "out_val")?;
    let in_try_g = global(&store, inst, "in_try_loop")?;

    let mut run = Sliced::new(&store, func(&store, inst, "run")?, &[])?;
    run.step_until_global_eq(in_try_g, 1)?;

    run.request_poll();
    let _ticker = Ticker::new(module.engine());
    run.finish()?;
    assert_eq!(run.global(out_g)?.i64(), Some(5827));
    Ok(())
}
