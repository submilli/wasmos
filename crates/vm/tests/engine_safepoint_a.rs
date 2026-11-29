#![allow(clippy::panic)]

mod wasm_builders;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use wasmos_abi::EXPORT_SIGNAL_POLL;
use wasmtime::{Engine, FiberStep, Global, Linker, Module, Store};

use wasm_builders::{
    op_call, op_i32, op_i64, push_uleb, run_async, safepoint_engine, TestResult, WasmMod,
};

fn step_fiber_until_global_eq(
    engine: &Engine,
    store: &mut Store<()>,
    fid: u64,
    flag_global: &Global,
    expected: i32,
) -> TestResult {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let eng_bg = engine.clone();
    let handle = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(1));
            eng_bg.increment_epoch();
        }
    });
    let res = (|| -> TestResult {
        loop {
            let step = run_async(store.step_task_fiber(fid))?;
            assert_eq!(step, FiberStep::Suspended);
            if flag_global.get(&mut *store).i32() == Some(expected) {
                return Ok(());
            }
        }
    })();
    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    res
}

// M0-20 Test 1: Fast-path loop execution has no spurious polls across normal epoch ticks,
// and runs the poll only when requested on the Store.
#[test]
fn safepoint_fast_path_loop_matches_unpolled_module_without_spurious_polls() -> TestResult {
    let engine = safepoint_engine()?;

    let build_sum_mod = |with_poll: bool| -> Vec<u8> {
        let mut m = WasmMod::default();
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

    let mod_unpolled = Module::new(&engine, build_sum_mod(false))?;
    let mod_polled = Module::new(&engine, build_sum_mod(true))?;
    assert!(!mod_unpolled.serialize()?.is_empty());
    assert!(!mod_polled.serialize()?.is_empty());

    let mut store_u = Store::new(&engine, ());
    store_u.epoch_deadline_release_task_fiber(1);
    store_u.set_epoch_deadline(1);
    let inst_u = run_async(Linker::new(&engine).instantiate_async(&mut store_u, &mod_unpolled))?;
    let sum_u = inst_u.get_typed_func::<i64, ()>(&mut store_u, "sum")?;
    let res_u_g = inst_u
        .get_global(&mut store_u, "result_sum")
        .ok_or_else(|| wasmtime::Error::msg("missing result_sum"))?;
    let fid_u = store_u.spawn_task_fiber(sum_u, 5_000_000_i64)?;
    loop {
        match run_async(store_u.step_task_fiber(fid_u))? {
            FiberStep::Completed => break,
            FiberStep::Suspended => {}
        }
    }

    let mut store_p = Store::new(&engine, ());
    store_p.epoch_deadline_release_task_fiber(1);
    store_p.set_epoch_deadline(1);
    let inst_p = run_async(Linker::new(&engine).instantiate_async(&mut store_p, &mod_polled))?;
    let sum_p = inst_p.get_typed_func::<i64, ()>(&mut store_p, "sum")?;
    let res_p_g = inst_p
        .get_global(&mut store_p, "result_sum")
        .ok_or_else(|| wasmtime::Error::msg("missing result_sum"))?;
    let poll_calls_g = inst_p
        .get_global(&mut store_p, "poll_calls")
        .ok_or_else(|| wasmtime::Error::msg("missing poll_calls"))?;

    // Run across forced epoch ticks WITHOUT requesting a signal poll: zero polls may fire.
    engine.increment_epoch();
    let fid_p = store_p.spawn_task_fiber(sum_p.clone(), 5_000_000_i64)?;
    let mut ticks = 0_u32;
    loop {
        match run_async(store_p.step_task_fiber(fid_p))? {
            FiberStep::Completed => break,
            FiberStep::Suspended => {
                ticks = ticks.saturating_add(1);
            }
        }
    }
    assert!(ticks >= 1, "expected at least one epoch yield");
    assert_eq!(res_u_g.get(&mut store_u).i64(), Some(12_500_002_500_000));
    assert_eq!(res_p_g.get(&mut store_p).i64(), Some(12_500_002_500_000));
    assert_eq!(poll_calls_g.get(&mut store_p).i32(), Some(0));

    // Now request a signal poll and step across one epoch tick: exactly 1 poll fires.
    store_p.set_epoch_deadline(1);
    engine.increment_epoch();
    store_p.request_signal_poll();
    let fid_p2 = store_p.spawn_task_fiber(sum_p, 1000_i64)?;
    assert_eq!(
        run_async(store_p.step_task_fiber(fid_p2))?,
        FiberStep::Completed
    );
    assert_eq!(res_p_g.get(&mut store_p).i64(), Some(500_500));
    assert_eq!(poll_calls_g.get(&mut store_p).i32(), Some(1));
    Ok(())
}

// A poll requested while a module that has no `__submilli_signal_poll` is running cannot
// be made, and must not stop that module from being preempted.
#[test]
fn requested_poll_in_a_module_without_one_keeps_it_preemptible() -> TestResult {
    let engine = safepoint_engine()?;
    let mut m = WasmMod::default();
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
    let module = Module::new(&engine, m.encode())?;

    let mut store = Store::new(&engine, ());
    store.epoch_deadline_release_task_fiber(1);
    store.set_epoch_deadline(1);
    let inst = run_async(Linker::new(&engine).instantiate_async(&mut store, &module))?;
    let sum = inst.get_typed_func::<i64, ()>(&mut store, "sum")?;
    let result = inst
        .get_global(&mut store, "result")
        .ok_or_else(|| wasmtime::Error::msg("missing result"))?;

    let stop = Arc::new(AtomicBool::new(false));
    let ticker = {
        let (engine, stop) = (engine.clone(), Arc::clone(&stop));
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(1));
                engine.increment_epoch();
            }
        })
    };
    // Long enough to span many ticks.
    let n: i64 = 400_000_000;
    store.request_signal_poll();
    let fid = store.spawn_task_fiber(sum, n)?;
    let mut suspensions = 0_u32;
    let outcome = loop {
        match run_async(store.step_task_fiber(fid)) {
            Ok(FiberStep::Completed) => break Ok(()),
            Ok(FiberStep::Suspended) => suspensions = suspensions.saturating_add(1),
            Err(e) => break Err(e),
        }
    };
    stop.store(true, Ordering::Relaxed);
    let _ = ticker.join();
    outcome?;

    let expected = n
        .checked_mul(n.saturating_add(1))
        .and_then(|x| x.checked_div(2));
    assert_eq!(result.get(&mut store).i64(), expected);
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
    let engine = safepoint_engine()?;
    let mut m = WasmMod {
        table64_min: Some(4),
        ..WasmMod::default()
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

    let module = Module::new(&engine, m.encode())?;
    let mut store = Store::new(&engine, ());
    let inst = run_async(Linker::new(&engine).instantiate_async(&mut store, &module))?;
    let caller_fn = inst.get_typed_func::<(), ()>(&mut store, "caller")?;
    let sig_depth_g = inst
        .get_global(&mut store, "sig_depth")
        .ok_or_else(|| wasmtime::Error::msg("missing sig_depth"))?;
    let jumped_val_g = inst
        .get_global(&mut store, "jumped_val")
        .ok_or_else(|| wasmtime::Error::msg("missing jumped_val"))?;
    let in_spin_g = inst
        .get_global(&mut store, "in_spin")
        .ok_or_else(|| wasmtime::Error::msg("missing in_spin"))?;

    store.epoch_deadline_release_task_fiber(1);
    store.set_epoch_deadline(1);
    let fid = store.spawn_task_fiber(caller_fn, ())?;
    step_fiber_until_global_eq(&engine, &mut store, fid, &in_spin_g, 1)?;
    store.request_signal_poll();
    assert_eq!(run_async(store.step_task_fiber(fid))?, FiberStep::Completed);
    assert_eq!(jumped_val_g.get(&mut store).i64(), Some(0x5afe_c0de));
    assert_eq!(sig_depth_g.get(&mut store).i32(), Some(0));
    Ok(())
}

// M0-20 Test 4: A safepoint poll inside a `try_table` region with zero explicit calls is
// covered by that `try_table`'s catch clauses, and leaves `epoch_deadline_var` valid on catch.
#[test]
fn safepoint_poll_inside_try_table_is_caught_by_enclosing_catch_clause() -> TestResult {
    let engine = safepoint_engine()?;
    let mut m = WasmMod::default();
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

    let module = Module::new(&engine, m.encode())?;
    let mut store = Store::new(&engine, ());
    let inst = run_async(Linker::new(&engine).instantiate_async(&mut store, &module))?;
    let run_fn = inst.get_typed_func::<(), ()>(&mut store, "run")?;
    let out_g = inst
        .get_global(&mut store, "out_val")
        .ok_or_else(|| wasmtime::Error::msg("missing out_val"))?;
    let in_try_g = inst
        .get_global(&mut store, "in_try_loop")
        .ok_or_else(|| wasmtime::Error::msg("missing in_try_loop"))?;

    store.epoch_deadline_release_task_fiber(1);
    store.set_epoch_deadline(1);
    let fid = store.spawn_task_fiber(run_fn, ())?;
    step_fiber_until_global_eq(&engine, &mut store, fid, &in_try_g, 1)?;

    store.request_signal_poll();
    loop {
        match run_async(store.step_task_fiber(fid))? {
            FiberStep::Completed => break,
            FiberStep::Suspended => {}
        }
    }
    assert_eq!(out_g.get(&mut store).i64(), Some(5827));
    Ok(())
}
