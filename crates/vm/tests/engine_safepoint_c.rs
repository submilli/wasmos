//! M0-20: no poll during a fork's unwind or rewind, and no frame of the host under a handler
//! a safepoint runs (`docs/arch.md` §3.6, §10.1, §15; `docs/wasm-engine.md` §3.7, §6.6).

#![allow(clippy::panic)]

mod safepoint_rig;
mod wasm_builders;

use std::sync::{Arc, Mutex, PoisonError};

use wasmos_abi::{kernel_block, TargetHeader, EXPORT_SIGNAL_POLL};
use wasmos_kernel::vfs::BaseImage;
use wasmos_vm::{Host, HostConfig, KernelError, OsConfig};
use wasmos_wasm_engine::{
    Config, Engine, Extern, Func, FuncType, Instance, Memory, MemoryType, Module, ModuleOptions,
    Progress, Store, Thread, TrapCode, Val, ValType,
};

use safepoint_rig::{Sliced, func, global};
use wasm_builders::{
    op_call, op_i32, op_i64, op_mem, push_uleb, run_async, TestResult, WasmMod,
};

fn build_v2_signal_poll_ops(
    deliver_idx: u32,
    sigreturn_idx: u32,
    handler_ty: u32,
    sp_global: u32,
    kb_global: u32,
) -> (Vec<(u32, u8)>, Vec<u8>) {
    let mut b = Vec::new();
    b.extend_from_slice(&[0x03, 0x40]); // loop
    b.push(0x23);
    push_uleb(&mut b, u64::from(sp_global));
    op_call(&mut b, deliver_idx);
    b.extend_from_slice(&[0x22, 0x00, 0x50, 0x04, 0x40, 0x0f, 0x0b]); // local.tee 0; eqz; if { return }
                                                                      // saved_sp = sp; sp = frame
    b.push(0x23);
    push_uleb(&mut b, u64::from(sp_global));
    b.extend_from_slice(&[0x21, 0x01, 0x20, 0x00, 0x24]);
    push_uleb(&mut b, u64::from(sp_global));
    // kb.sig_depth += 1
    b.push(0x23);
    push_uleb(&mut b, u64::from(kb_global));
    b.push(0x23);
    push_uleb(&mut b, u64::from(kb_global));
    op_mem(&mut b, 0x28, 2, kernel_block::SIG_DEPTH_OFFSET);
    op_i32(&mut b, 1);
    b.push(0x6a);
    op_mem(&mut b, 0x36, 2, kernel_block::SIG_DEPTH_OFFSET);
    // call_indirect(i32.load(frame + 12), i64.load(frame + 0))
    b.extend_from_slice(&[0x20, 0x00]);
    op_mem(&mut b, 0x28, 2, 12);
    b.extend_from_slice(&[0x20, 0x00]);
    op_mem(&mut b, 0x29, 3, 0);
    b.push(0x11);
    push_uleb(&mut b, u64::from(handler_ty));
    push_uleb(&mut b, 0);
    // kb.sig_depth -= 1
    b.push(0x23);
    push_uleb(&mut b, u64::from(kb_global));
    b.push(0x23);
    push_uleb(&mut b, u64::from(kb_global));
    op_mem(&mut b, 0x28, 2, kernel_block::SIG_DEPTH_OFFSET);
    op_i32(&mut b, 1);
    b.push(0x6b);
    op_mem(&mut b, 0x36, 2, kernel_block::SIG_DEPTH_OFFSET);
    // sp = saved_sp; SYS_rt_sigreturn(frame); drop; br 0; end loop
    b.extend_from_slice(&[0x20, 0x01, 0x24]);
    push_uleb(&mut b, u64::from(sp_global));
    b.extend_from_slice(&[0x20, 0x00]);
    op_call(&mut b, sigreturn_idx);
    b.extend_from_slice(&[0x1a, 0x0c, 0x00, 0x0b]);
    (vec![(2, 0x7e)], b)
}

// M0-20 Test 5: No signal poll runs during a fork unwind (`STATE_UNWINDING`) or rewind
// (`STATE_REWINDING`), even when an unmasked handled signal is pending across epoch slices;
// once `STATE_RUNNING` resumes, the pending signal is delivered.
#[test]
fn no_safepoint_poll_runs_during_fork_unwind_or_rewind() -> TestResult {
    let mut m = WasmMod {
        target_flags: Some(TargetHeader::FLAG_FORK_INSTRUMENTED),
        import_mem64_min: Some(4),
        import_kb_global: true,
        table64_min: Some(4),
        ..WasmMod::default()
    };
    let ty_sigact = m.add_type(&[0x7f, 0x7e, 0x7e, 0x7e], &[0x7e]);
    let ty_getpid = m.add_type(&[], &[0x7e]);
    let ty_kill = m.add_type(&[0x7f, 0x7f], &[0x7e]);
    let ty_i64_i64 = m.add_type(&[0x7e], &[0x7e]);
    let ty_wait4 = m.add_type(&[0x7f, 0x7e, 0x7f, 0x7e], &[0x7e]);
    let ty_write = m.add_type(&[0x7f, 0x7e, 0x7e], &[0x7e]);
    let ty_exit = m.add_type(&[0x7f], &[0x7e]);
    let ty_void = m.add_type(&[], &[]);
    let ty_handler = m.add_type(&[0x7f], &[]);

    m.import_funcs = vec![
        ("linux", "SYS_rt_sigaction", ty_sigact),  // 0
        ("linux", "SYS_getpid", ty_getpid),        // 1
        ("linux", "SYS_kill", ty_kill),            // 2
        ("linux", "SYS_fork", ty_getpid),          // 3
        ("linux", "SYS_sigdeliver", ty_i64_i64),   // 4
        ("linux", "SYS_rt_sigreturn", ty_i64_i64), // 5
        ("linux", "SYS_wait4", ty_wait4),          // 6
        ("linux", "SYS_write", ty_write),          // 7
        ("linux", "SYS_exit_group", ty_exit),      // 8
    ];
    m.globals = vec![(0x7e, true, 0x3_0000), (0x7e, true, 0x1_0000)];

    let emit_multi_epoch_spin = |b: &mut Vec<u8>, counter_local: u8| {
        op_i64(b, 15_000_000);
        b.extend_from_slice(&[0x21, counter_local, 0x03, 0x40, 0x20, counter_local]);
        op_i64(b, 1);
        b.extend_from_slice(&[0x7d, 0x22, counter_local]);
        op_i64(b, 0);
        b.extend_from_slice(&[0x55, 0x0d, 0x00, 0x0b]);
    };

    let mut f_dofork = Vec::new();
    f_dofork.extend_from_slice(&[0x23, 0x00]);
    op_mem(&mut f_dofork, 0x28, 2, kernel_block::STATE_OFFSET);
    op_i32(&mut f_dofork, 2);
    f_dofork.extend_from_slice(&[0x46, 0x04, 0x7e]);
    emit_multi_epoch_spin(&mut f_dofork, 0);
    f_dofork.extend_from_slice(&[0x23, 0x00]);
    op_mem(&mut f_dofork, 0x29, 3, kernel_block::FORK_RESULT_OFFSET);
    f_dofork.extend_from_slice(&[0x21, 0x01, 0x23, 0x00]);
    op_i32(&mut f_dofork, 0);
    op_mem(&mut f_dofork, 0x36, 2, kernel_block::STATE_OFFSET);
    f_dofork.extend_from_slice(&[0x20, 0x01, 0x05]);
    // Send SIGUSR1 right before `SYS_fork` inside `f_dofork` so there is no Wasm
    // function entry or loop header between `SYS_kill` and `SYS_fork` entering `STATE_UNWINDING`.
    op_call(&mut f_dofork, 1);
    f_dofork.push(0xa7);
    op_i32(&mut f_dofork, 10);
    op_call(&mut f_dofork, 2);
    f_dofork.push(0x1a);
    op_call(&mut f_dofork, 3);
    f_dofork.extend_from_slice(&[0x21, 0x01, 0x23, 0x00]);
    op_mem(&mut f_dofork, 0x28, 2, kernel_block::STATE_OFFSET);
    op_i32(&mut f_dofork, 1);
    f_dofork.extend_from_slice(&[0x46, 0x04, 0x40]);
    emit_multi_epoch_spin(&mut f_dofork, 0);
    f_dofork.extend_from_slice(&[0x0b, 0x20, 0x01, 0x0b]);

    let mut f_start = Vec::new();
    f_start.extend_from_slice(&[0x23, 0x00]);
    op_mem(&mut f_start, 0x28, 2, kernel_block::STATE_OFFSET);
    op_i32(&mut f_start, 2);
    f_start.extend_from_slice(&[0x47, 0x04, 0x40]);
    op_i64(&mut f_start, 0x1_2000);
    op_i64(&mut f_start, 2);
    op_mem(&mut f_start, 0x37, 3, 0);
    op_i32(&mut f_start, 10);
    op_i64(&mut f_start, 0x1_2000);
    op_i64(&mut f_start, 0);
    op_i64(&mut f_start, 8);
    op_call(&mut f_start, 0);
    f_start.extend_from_slice(&[0x1a, 0x0b]);

    op_call(&mut f_start, 9);
    f_start.extend_from_slice(&[0x21, 0x00, 0x23, 0x00]);
    op_mem(&mut f_start, 0x28, 2, kernel_block::STATE_OFFSET);
    op_i32(&mut f_start, 1);
    f_start.extend_from_slice(&[0x46, 0x04, 0x40, 0x0f, 0x0b]);

    f_start.extend_from_slice(&[0x20, 0x00, 0x50, 0x04, 0x40]);
    op_i64(&mut f_start, 0x1_2400);
    op_mem(&mut f_start, 0x28, 2, 0);
    f_start.extend_from_slice(&[0x04, 0x40]);
    op_i32(&mut f_start, 98);
    op_call(&mut f_start, 8);
    f_start.extend_from_slice(&[0x1a, 0x0b]);
    op_i32(&mut f_start, 0);
    op_call(&mut f_start, 8);
    f_start.extend_from_slice(&[0x1a, 0x0b]);

    f_start.extend_from_slice(&[0x03, 0x40]);
    op_i64(&mut f_start, 0x1_2400);
    op_mem(&mut f_start, 0x28, 2, 0);
    f_start.extend_from_slice(&[0x45, 0x0d, 0x00, 0x0b, 0x20, 0x00, 0xa7]);

    op_i64(&mut f_start, 0x1_2500);
    op_i32(&mut f_start, 0);
    op_i64(&mut f_start, 0);
    op_call(&mut f_start, 6);
    f_start.push(0x1a);
    op_i64(&mut f_start, 0x1_2500);
    op_mem(&mut f_start, 0x28, 2, 0);
    f_start.extend_from_slice(&[0x04, 0x40]);
    op_i32(&mut f_start, 97);
    op_call(&mut f_start, 8);
    f_start.extend_from_slice(&[0x1a, 0x0b]);

    op_i32(&mut f_start, 1);
    op_i64(&mut f_start, 0x1_2600);
    op_i64(&mut f_start, 18);
    op_call(&mut f_start, 7);
    f_start.push(0x1a);
    op_i32(&mut f_start, 0);
    op_call(&mut f_start, 8);
    f_start.push(0x1a);

    let (poll_locals, mut f_poll) = build_v2_signal_poll_ops(4, 5, ty_handler, 1, 0);
    let mut guarded_poll = Vec::new();
    guarded_poll.extend_from_slice(&[0x23, 0x00]);
    op_mem(&mut guarded_poll, 0x28, 2, kernel_block::STATE_OFFSET);
    guarded_poll.extend_from_slice(&[0x04, 0x40]);
    op_i32(&mut guarded_poll, 99);
    op_call(&mut guarded_poll, 8);
    guarded_poll.extend_from_slice(&[0x1a, 0x0b]);
    guarded_poll.append(&mut f_poll);

    let mut f_handler = Vec::new();
    f_handler.extend_from_slice(&[0x23, 0x00]);
    op_mem(&mut f_handler, 0x28, 2, kernel_block::STATE_OFFSET);
    f_handler.extend_from_slice(&[0x04, 0x40]);
    op_i32(&mut f_handler, 99);
    op_call(&mut f_handler, 8);
    f_handler.extend_from_slice(&[0x1a, 0x0b]);
    op_i64(&mut f_handler, 0x1_2400);
    op_i32(&mut f_handler, 1);
    op_mem(&mut f_handler, 0x36, 2, 0);

    m.defined_funcs = vec![
        (ty_getpid, vec![(2, 0x7e)], f_dofork),
        (ty_void, vec![(1, 0x7e)], f_start),
        (ty_void, poll_locals, guarded_poll),
        (ty_handler, Vec::new(), f_handler),
    ];
    m.elem_at_2 = vec![12];
    m.exports = vec![
        ("_start", 0x00, 10),
        (EXPORT_SIGNAL_POLL, 0x00, 11),
        ("__stack_pointer", 0x03, 1),
        ("__tls_base", 0x03, 2),
        ("__indirect_function_table", 0x01, 0),
    ];
    m.data_segs = vec![(0x1_2600, b"FORK_SAFEPOINT_OK\n".to_vec())];

    let mut rootfs = BaseImage::new();
    rootfs.insert_file("/bin/fork_sig", 0o755, m.encode());
    let cfg = OsConfig {
        rootfs,
        argv: vec!["/bin/fork_sig".to_string()],
        memory_max: 64 << 20,
        ..OsConfig::default()
    };
    let host = Arc::new(Host::new(HostConfig::default()).map_err(|e| format!("{e:?}"))?);
    let (out, budget) = run_async(async {
        let handle = host.create_os(cfg)?.start().await?;
        let budget = Arc::clone(handle.budget());
        Ok::<_, KernelError>((handle.wait().await, budget))
    })
    .map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        out.exit_code, 0,
        "fork_sig failed with exit {}",
        out.exit_code
    );
    assert_eq!(out.stdout, b"FORK_SAFEPOINT_OK\n");
    assert_eq!(budget.used(), 0);
    Ok(())
}

// M0-20 Test 6: No host frame sits under a safepoint-invoked signal handler (even nested
// handlers and imported `env.__submilli_signal_poll`): with a cap of one entry into compiled
// code, which the thread's own call is, the handlers still run, while a host function that
// calls back into compiled code from any of them is refused.
#[test]
fn safepoint_handler_has_no_host_frame_and_preserves_nesting_cap() -> TestResult {
    #[derive(Default)]
    struct DepthState {
        noop: Option<Func>,
        reentry_rejected: bool,
        /// The stage of each handler, and whether a call back from it was refused.
        recorded: Vec<(i32, bool)>,
    }

    // The Host's engine allows 128 entries. One is what shows that a handler has none.
    let engine = Engine::new(&Config { safepoints: true, entry_depth: 1, ..Config::default() })?;
    let options = ModuleOptions { poll: Some(EXPORT_SIGNAL_POLL.to_string()), ..ModuleOptions::default() };
    let store = Store::new(&engine);
    let state = Arc::new(Mutex::new(DepthState::default()));
    let noop_of = |state: &Arc<Mutex<DepthState>>| state.lock().unwrap_or_else(PoisonError::into_inner).noop;
    // Whether a call back into compiled code from a host function is refused for its depth.
    let refused = |caller: &mut wasmos_wasm_engine::Caller<'_>, noop: Option<Func>| {
        let Some(noop) = noop else { return false };
        let result = caller.call(noop, &[]);
        result.err().and_then(|e| e.as_trap().map(wasmos_wasm_engine::Trap::code)) == Some(TrapCode::StackExhausted)
    };

    let verify_reentry_blocked = {
        let (state, engine) = (Arc::clone(&state), engine.clone());
        Func::new(&store, FuncType::new([], [ValType::I32]), move |caller, _, results| {
            let blocked = refused(caller, noop_of(&state));
            if blocked {
                state.lock().unwrap_or_else(PoisonError::into_inner).reentry_rejected = true;
                engine.increment_epoch();
            }
            if let Some(result) = results.first_mut() {
                *result = Val::I32(i32::from(blocked));
            }
            Ok(())
        })?
    };
    let record_depth = {
        let (state, engine) = (Arc::clone(&state), engine.clone());
        Func::new(&store, FuncType::new([ValType::I32], []), move |caller, args, _| {
            let stage = args.first().and_then(Val::i32).unwrap_or(-1);
            let blocked = refused(caller, noop_of(&state));
            state.lock().unwrap_or_else(PoisonError::into_inner).recorded.push((stage, blocked));
            if stage == 1 {
                engine.increment_epoch();
                caller.handle().request_poll();
            }
            Ok(())
        })?
    };

    let mut m = WasmMod {
        import_mem64_min: Some(1),
        ..WasmMod::default()
    };
    let ty_check = m.add_type(&[], &[0x7f]); // 0
    let ty_rec = m.add_type(&[0x7f], &[]); // 1
    let ty_void = m.add_type(&[], &[]); // 2
    m.import_funcs = vec![
        ("host", "verify_reentry_blocked", ty_check), // 0
        ("host", "record_depth", ty_rec),             // 1
    ];
    m.globals = vec![
        (0x7f, true, 0), // global 0: poll_stage (0 -> 1 -> 2 -> 3)
        (0x7f, true, 0), // global 1: done
        (0x7f, true, 0), // global 2: run_result
    ];

    let mut f_run = Vec::new();
    op_call(&mut f_run, 0);
    op_i32(&mut f_run, 1);
    f_run.extend_from_slice(&[0x47, 0x04, 0x40]);
    op_i32(&mut f_run, -10);
    f_run.extend_from_slice(&[0x24, 0x02, 0x0f, 0x0b]);
    f_run.extend_from_slice(&[0x03, 0x40, 0x23, 0x01, 0x45, 0x0d, 0x00, 0x0b]);
    op_i32(&mut f_run, 77);
    f_run.extend_from_slice(&[0x24, 0x02]);

    let mut f_sig_handler = Vec::new();
    f_sig_handler.extend_from_slice(&[0x20, 0x00]);
    op_call(&mut f_sig_handler, 1);
    f_sig_handler.extend_from_slice(&[0x20, 0x00]);
    op_i32(&mut f_sig_handler, 1);
    f_sig_handler.extend_from_slice(&[0x46, 0x04, 0x40]);
    f_sig_handler.extend_from_slice(&[0x03, 0x40, 0x23, 0x01, 0x45, 0x0d, 0x00, 0x0b, 0x05]);
    op_i32(&mut f_sig_handler, 1);
    f_sig_handler.extend_from_slice(&[0x24, 0x01, 0x0b]);

    let mut f_poll = Vec::new();
    f_poll.extend_from_slice(&[0x23, 0x00]);
    op_i32(&mut f_poll, 1);
    f_poll.extend_from_slice(&[0x6a, 0x24, 0x00, 0x23, 0x00]);
    op_call(&mut f_poll, 4);

    m.defined_funcs = vec![
        (ty_void, Vec::new(), Vec::new()),   // 2: noop
        (ty_void, Vec::new(), f_run),        // 3: run
        (ty_rec, Vec::new(), f_sig_handler), // 4: sig_handler
        (ty_void, Vec::new(), f_poll),       // 5: __submilli_signal_poll
    ];
    m.exports = vec![
        ("noop", 0x00, 2),
        ("run", 0x00, 3),
        (EXPORT_SIGNAL_POLL, 0x00, 5),
        ("run_result", 0x03, 2),
    ];

    let mut setup = Thread::new(&store)?;
    let mem = Memory::new(&store, MemoryType::new64(1, None))?;
    let module = Module::with_options(&engine, &m.encode(), &options)?;
    let imports = [Extern::Memory(mem), Extern::Func(verify_reentry_blocked), Extern::Func(record_depth)];
    let inst = Instance::new(&store, &module, &imports, &mut setup)?;
    let run_res_g = global(&store, inst, "run_result")?;
    state.lock().unwrap_or_else(PoisonError::into_inner).noop = Some(func(&store, inst, "noop")?);

    let poll_fn = func(&store, inst, EXPORT_SIGNAL_POLL)?;
    let mut app_m = WasmMod::default();
    let app_void = app_m.add_type(&[], &[]);
    app_m
        .import_funcs
        .push(("env", EXPORT_SIGNAL_POLL, app_void));
    let mut app_bounded = Vec::new();
    app_bounded.extend_from_slice(&[0x02, 0x40, 0x03, 0x40, 0x20, 0x00]);
    op_i32(&mut app_bounded, 1000);
    app_bounded.extend_from_slice(&[0x46, 0x0d, 0x01, 0x20, 0x00]);
    op_i32(&mut app_bounded, 1);
    app_bounded.extend_from_slice(&[0x6a, 0x21, 0x00, 0x0c, 0x00, 0x0b, 0x0b]);
    app_m
        .defined_funcs
        .push((app_void, vec![(1, 0x7f)], app_bounded));
    app_m.exports.push(("app_loop", 0x00, 1));
    let app_mod = Module::with_options(&engine, &app_m.encode(), &options)?;
    let app_inst = Instance::new(&store, &app_mod, &[Extern::Func(poll_fn)], &mut setup)?;

    // `run` asks the host to call back, which is refused, and the tick that host function
    // made yields the loop that follows.
    let mut run = Sliced::new(&store, func(&store, inst, "run")?, &[])?;
    assert_eq!(run.step()?, Progress::Yielded);
    assert!(
        state.lock().unwrap_or_else(PoisonError::into_inner).reentry_rejected,
        "a call back into compiled code from a host function must fail at cap 1"
    );

    // The handler of stage 1 asks for a poll of its own and loops: the second handler runs
    // inside the first. A call that were entered for either would be a second entry.
    run.request_poll();
    run.finish()?;
    assert_eq!(run.global(run_res_g)?.i32(), Some(77));

    let mut app = Sliced::new(&store, func(&store, app_inst, "app_loop")?, &[])?;
    engine.increment_epoch();
    app.request_poll();
    app.finish()?;

    assert_eq!(
        state.lock().unwrap_or_else(PoisonError::into_inner).recorded,
        vec![(1, true), (2, true), (3, true)],
        "outer, nested, and cross-module imported safepoint handlers must all run at host entry depth 1"
    );
    Ok(())
}
