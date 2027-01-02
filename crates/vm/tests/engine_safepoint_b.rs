//! M0-20: a handler interrupts a loop that calls nothing, and a thread's entry runs no poll
//! (`docs/arch.md` §10.1, §15; `docs/wasm-engine.md` §3.7). The modules are compiled by
//! `Host::compile`, which names the poll function and the unpolled entries to the engine; see
//! `engine_safepoint_a.rs`.

#![allow(clippy::panic)]

mod safepoint_rig;
mod wasm_builders;

use std::sync::Arc;

use wasmos_abi::{kernel_block, EXPORT_SIGNAL_POLL};
use wasmos_kernel::vfs::BaseImage;
use wasmos_vm::{Host, HostConfig, KernelError, OsConfig};
use wasmos_wasm_engine::{Extern, FuncType, Instance, Progress, Store, Tag, Thread, ValType};

use safepoint_rig::{Sliced, compile, func, global};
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

// M0-20 Test 2: A handler interrupts literal `for(;;){}` (`(loop (br 0))`) both when
// `__submilli_signal_poll` is defined/exported (end-to-end in an `Os`) and when it is
// imported (`env.__submilli_signal_poll` across linked modules).
#[test]
fn engine_safepoint_interrupts_call_free_infinite_loop_static_and_imported() -> TestResult {
    let mut m = WasmMod {
        target_flags: Some(0),
        import_mem64_min: Some(4),
        import_kb_global: true,
        table64_min: Some(4),
        ..WasmMod::default()
    };
    let ty_sigact = m.add_type(&[0x7f, 0x7e, 0x7e, 0x7e], &[0x7e]);
    let ty_tclone = m.add_type(&[0x7e, 0x7e, 0x7e, 0x7e, 0x7e], &[0x7e]);
    let ty_getpid = m.add_type(&[], &[0x7e]);
    let ty_kill = m.add_type(&[0x7f, 0x7f], &[0x7e]);
    let ty_sleep = m.add_type(&[0x7e, 0x7e], &[0x7e]);
    let ty_i64_i64 = m.add_type(&[0x7e], &[0x7e]);
    let ty_write = m.add_type(&[0x7f, 0x7e, 0x7e], &[0x7e]);
    let ty_exit = m.add_type(&[0x7f], &[0x7e]);
    let ty_void = m.add_type(&[], &[]);
    let ty_i64_void = m.add_type(&[0x7e], &[]);
    let ty_handler = m.add_type(&[0x7f], &[]);

    m.import_funcs = vec![
        ("linux", "SYS_rt_sigaction", ty_sigact),  // 0
        ("linux", "SYS_thread_clone", ty_tclone),  // 1
        ("linux", "SYS_getpid", ty_getpid),        // 2
        ("linux", "SYS_kill", ty_kill),            // 3
        ("linux", "SYS_nanosleep", ty_sleep),      // 4
        ("linux", "SYS_sigdeliver", ty_i64_i64),   // 5
        ("linux", "SYS_rt_sigreturn", ty_i64_i64), // 6
        ("linux", "SYS_write", ty_write),          // 7
        ("linux", "SYS_exit", ty_exit),            // 8
        ("linux", "SYS_exit_group", ty_exit),      // 9
    ];

    // global 0 = imported submilli.__kernel_block, global 1 = __stack_pointer, global 2 = __tls_base
    m.globals = vec![(0x7e, true, 0x3_0000), (0x7e, true, 0x1_0000)];

    // Func 10: `_start` -> install SIGUSR1 (10) handler = table slot 2 (func 14), spawn worker, `(loop (br 0))`!
    let mut f_start = Vec::new();
    op_i64(&mut f_start, 0x1_2000);
    op_i64(&mut f_start, 2);
    op_mem(&mut f_start, 0x37, 3, 0);
    op_i32(&mut f_start, 10);
    op_i64(&mut f_start, 0x1_2000);
    op_i64(&mut f_start, 0);
    op_i64(&mut f_start, 8);
    op_call(&mut f_start, 0);
    f_start.push(0x1a);
    op_i64(&mut f_start, 0x1_1010);
    op_i64(&mut f_start, 0x1_0800);
    op_mem(&mut f_start, 0x37, 3, 0);
    op_i64(&mut f_start, 0x0121_0f00);
    op_i64(&mut f_start, 0x2_8000);
    op_i64(&mut f_start, 0);
    op_i64(&mut f_start, 0x1_1000);
    op_i64(&mut f_start, 0x1_1100);
    op_call(&mut f_start, 1);
    f_start.push(0x1a);
    op_i64(&mut f_start, 0x1_2100);
    op_i32(&mut f_start, 1);
    op_mem(&mut f_start, 0x36, 2, 0);
    // Literal `for(;;){}`: zero calls and zero memory loads inside the loop!
    f_start.extend_from_slice(&[0x03, 0x40, 0x0c, 0x00, 0x0b]);

    // Func 11: `__submilli_thread_start(boot: i64)`
    let mut f_worker = Vec::new();
    f_worker.extend_from_slice(&[0x03, 0x40]);
    op_i64(&mut f_worker, 0x1_2100);
    op_mem(&mut f_worker, 0x28, 2, 0);
    f_worker.extend_from_slice(&[0x45, 0x0d, 0x00, 0x0b]);
    op_i64(&mut f_worker, 0x1_2208);
    op_i64(&mut f_worker, 6_000_000);
    op_mem(&mut f_worker, 0x37, 3, 0);
    op_i64(&mut f_worker, 0x1_2200);
    op_i64(&mut f_worker, 0);
    op_call(&mut f_worker, 4);
    f_worker.push(0x1a);
    op_call(&mut f_worker, 2);
    f_worker.push(0xa7);
    op_i32(&mut f_worker, 10);
    op_call(&mut f_worker, 3);
    f_worker.extend_from_slice(&[0x1a, 0x03, 0x40]);
    op_i64(&mut f_worker, 0x1_2300);
    op_mem(&mut f_worker, 0x28, 2, 0);
    f_worker.extend_from_slice(&[0x45, 0x0d, 0x00, 0x0b]);
    op_i64(&mut f_worker, 0x1_2200);
    op_i64(&mut f_worker, 0);
    op_call(&mut f_worker, 4);
    f_worker.push(0x1a);
    op_call(&mut f_worker, 2);
    f_worker.push(0xa7);
    op_i32(&mut f_worker, 10);
    op_call(&mut f_worker, 3);
    f_worker.push(0x1a);
    op_i32(&mut f_worker, 0);
    op_call(&mut f_worker, 8);
    f_worker.push(0x1a);

    let f_tls = vec![0x20, 0x00, 0x24, 0x02];
    let (poll_locals, f_poll) = build_v2_signal_poll_ops(5, 6, ty_handler, 1, 0);

    let mut f_handler = Vec::new();
    f_handler.extend_from_slice(&[0x20, 0x00]);
    op_i32(&mut f_handler, 10);
    f_handler.extend_from_slice(&[0x47, 0x04, 0x40]);
    op_i32(&mut f_handler, 55);
    op_call(&mut f_handler, 9);
    f_handler.extend_from_slice(&[0x1a, 0x0b, 0x23, 0x00]);
    op_mem(&mut f_handler, 0x28, 2, kernel_block::SIG_DEPTH_OFFSET);
    op_i32(&mut f_handler, 1);
    f_handler.extend_from_slice(&[0x47, 0x04, 0x40]);
    op_i32(&mut f_handler, 56);
    op_call(&mut f_handler, 9);
    f_handler.extend_from_slice(&[0x1a, 0x0b]);

    op_i64(&mut f_handler, 0x1_2300);
    op_i64(&mut f_handler, 0x1_2300);
    op_mem(&mut f_handler, 0x28, 2, 0);
    op_i32(&mut f_handler, 1);
    f_handler.push(0x6a);
    op_mem(&mut f_handler, 0x36, 2, 0);

    op_i64(&mut f_handler, 0x1_2300);
    op_mem(&mut f_handler, 0x28, 2, 0);
    op_i32(&mut f_handler, 1);
    f_handler.extend_from_slice(&[0x46, 0x04, 0x40]);
    op_i32(&mut f_handler, 1);
    op_i64(&mut f_handler, 0x1_2400);
    op_i64(&mut f_handler, 4);
    op_call(&mut f_handler, 7);
    f_handler.extend_from_slice(&[0x1a, 0x05]);
    op_i32(&mut f_handler, 1);
    op_i64(&mut f_handler, 0x1_2404);
    op_i64(&mut f_handler, 4);
    op_call(&mut f_handler, 7);
    f_handler.push(0x1a);
    op_i32(&mut f_handler, 0);
    op_call(&mut f_handler, 9);
    f_handler.extend_from_slice(&[0x1a, 0x0b]);

    m.defined_funcs = vec![
        (ty_void, Vec::new(), f_start),
        (ty_i64_void, Vec::new(), f_worker),
        (ty_i64_void, Vec::new(), f_tls),
        (ty_void, poll_locals, f_poll),
        (ty_handler, Vec::new(), f_handler),
    ];
    m.elem_at_2 = vec![14];
    m.exports = vec![
        ("_start", 0x00, 10),
        ("__submilli_thread_start", 0x00, 11),
        ("__wasm_init_tls", 0x00, 12),
        (EXPORT_SIGNAL_POLL, 0x00, 13),
        ("__stack_pointer", 0x03, 1),
        ("__tls_base", 0x03, 2),
        ("__indirect_function_table", 0x01, 0),
    ];
    m.data_segs = vec![(0x1_2400, b"ONE\nTWO\n".to_vec())];

    let mut rootfs = BaseImage::new();
    rootfs.insert_file("/bin/spin_sig", 0o755, m.encode());
    let cfg = OsConfig {
        rootfs,
        argv: vec!["/bin/spin_sig".to_string()],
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
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout, b"ONE\nTWO\n");
    assert_eq!(budget.used(), 0);

    // Part B: Imported `env.__submilli_signal_poll` interrupts `(loop (br 0))` in a separate module.
    let mut libc_m = WasmMod { target_flags: Some(0), ..WasmMod::default() };
    let libc_void = libc_m.add_type(&[], &[]);
    let libc_tag_ty = libc_m.add_type(&[0x7e], &[]);
    libc_m.import_tags.push(("env", "done", libc_tag_ty));
    let mut libc_poll_ops = Vec::new();
    op_i64(&mut libc_poll_ops, 42);
    libc_poll_ops.extend_from_slice(&[0x08, 0x00]); // throw tag 0
    libc_m
        .defined_funcs
        .push((libc_void, Vec::new(), libc_poll_ops));
    libc_m.exports.push((EXPORT_SIGNAL_POLL, 0x00, 0));

    let mut app_m = WasmMod { target_flags: Some(0), ..WasmMod::default() };
    let app_void = app_m.add_type(&[], &[]);
    let app_tag_ty = app_m.add_type(&[0x7e], &[]);
    app_m
        .import_funcs
        .push(("env", EXPORT_SIGNAL_POLL, app_void)); // func 0
    app_m.import_tags.push(("env", "done", app_tag_ty)); // tag 0
    app_m.globals.push((0x7e, true, 0)); // global 0: caught_val
    app_m.globals.push((0x7f, true, 0)); // global 1: in_loop
    let mut app_spin = Vec::new();
    app_spin.extend_from_slice(&[0x02, 0x7e, 0x1f, 0x40, 0x01, 0x00, 0x00, 0x00]);
    op_i32(&mut app_spin, 1);
    app_spin.extend_from_slice(&[0x24, 0x01, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b]);
    op_i64(&mut app_spin, -1);
    app_spin.extend_from_slice(&[0x0b, 0x24, 0x00]);
    app_m.defined_funcs.push((app_void, Vec::new(), app_spin));
    app_m.exports.push(("run", 0x00, 1));
    app_m.exports.push(("caught_val", 0x03, 0));
    app_m.exports.push(("in_loop", 0x03, 1));

    let libc_mod = compile(&host, &libc_m.encode())?;
    let app_mod = compile(&host, &app_m.encode())?;
    let store = Store::new(libc_mod.engine());
    let mut setup = Thread::new(&store)?;
    let done_tag = Tag::new(&store, FuncType::new([ValType::I64], []))?;
    let libc_inst = Instance::new(&store, &libc_mod, &[Extern::Tag(done_tag)], &mut setup)?;
    let poll_fn = func(&store, libc_inst, EXPORT_SIGNAL_POLL)?;
    let imports = [Extern::Func(poll_fn), Extern::Tag(done_tag)];
    let app_inst = Instance::new(&store, &app_mod, &imports, &mut setup)?;
    let caught_g = global(&store, app_inst, "caught_val")?;
    let in_loop_g = global(&store, app_inst, "in_loop")?;

    let mut run = Sliced::new(&store, func(&store, app_inst, "run")?, &[])?;
    run.step_until_global_eq(in_loop_g, 1)?;
    run.request_poll();
    // At most the tick that was on its way yields once more; only the poll ends the loop.
    assert!(run.finish()? <= 1);
    assert_eq!(run.global(caught_g)?.i64(), Some(42));
    Ok(())
}

// Regression test: `__submilli_thread_start` must not invoke `__submilli_signal_poll` at its
// function-entry epoch check (before libc stores the thread pointer into TLS), whether a signal
// was already pending before the thread's first step or arrived while suspended at entry, while
// loop headers inside `__submilli_thread_start` still preempt and poll signals normally.
#[test]
fn thread_start_entry_omits_signal_poll_until_body_runs() -> TestResult {
    let mut m = WasmMod { target_flags: Some(0), ..WasmMod::default() };
    let ty_void = m.add_type(&[], &[]);
    let ty_i64_void = m.add_type(&[0x7e], &[]);
    // global 0 = tls_ready, global 1 = polled_before_tls, global 2 = polled_after_tls
    m.globals = vec![(0x7f, true, 0), (0x7f, true, 0), (0x7f, true, 0)];

    // Func 0: `__submilli_signal_poll` -> record whether `tls_ready` was initialized yet.
    let mut poll_ops = Vec::new();
    poll_ops.extend_from_slice(&[0x23, 0x00, 0x45, 0x04, 0x40]); // global.get 0; i32.eqz; if
    op_i32(&mut poll_ops, 1);
    poll_ops.extend_from_slice(&[0x24, 0x01, 0x05]); // global.set 1; else
    op_i32(&mut poll_ops, 1);
    poll_ops.extend_from_slice(&[0x24, 0x02, 0x0b]); // global.set 2; end

    // Func 1: `__submilli_thread_start(i64)` -> set `tls_ready = 1`, then spin until polled.
    let mut tstart_ops = Vec::new();
    op_i32(&mut tstart_ops, 1);
    tstart_ops.extend_from_slice(&[0x24, 0x00]); // global.set 0 (tls_ready = 1)
    tstart_ops.extend_from_slice(&[0x03, 0x40, 0x23, 0x02, 0x45, 0x0d, 0x00, 0x0b]);

    m.defined_funcs = vec![
        (ty_void, Vec::new(), poll_ops),
        (ty_i64_void, Vec::new(), tstart_ops),
        (ty_void, Vec::new(), Vec::new()), // Func 2: an entry like any other.
    ];
    m.exports = vec![
        (EXPORT_SIGNAL_POLL, 0x00, 0),
        ("__submilli_thread_start", 0x00, 1),
        ("other_entry", 0x00, 2),
        ("tls_ready", 0x03, 0),
        ("polled_before_tls", 0x03, 1),
        ("polled_after_tls", 0x03, 2),
    ];

    let host = Host::new(HostConfig::default()).map_err(|e| format!("{e:?}"))?;
    let module = compile(&host, &m.encode())?;
    let engine = module.engine().clone();
    let start = |store: &Store| -> Result<(Sliced, Instance), wasm_builders::TestError> {
        let inst = Instance::new(store, &module, &[], &mut Thread::new(store)?)?;
        let tstart = func(store, inst, "__submilli_thread_start")?;
        Ok((Sliced::new(store, tstart, &[wasmos_wasm_engine::Val::I64(0)])?, inst))
    };

    // Case 1: Signal poll already requested before `__submilli_thread_start` first executes.
    {
        let store = Store::new(&engine);
        let (mut run, inst) = start(&store)?;
        let tls_ready = global(&store, inst, "tls_ready")?;
        let before = global(&store, inst, "polled_before_tls")?;
        let after = global(&store, inst, "polled_after_tls")?;

        run.request_poll();
        // The poll that waited is run by the first safepoint of the loop, after the body
        // has set `tls_ready`, and that ends the loop.
        assert!(run.finish()? <= 1);
        assert_eq!(run.global(tls_ready)?.i32(), Some(1));
        assert_eq!(run.global(before)?.i32(), Some(0));
        assert_eq!(run.global(after)?.i32(), Some(1));
    }

    // Case 2: Preempted at `__submilli_thread_start` entry before the body runs, then a signal
    // arrives before resume (the exact `pthread_cancel` race).
    {
        let store = Store::new(&engine);
        let (mut run, inst) = start(&store)?;
        let tls_ready = global(&store, inst, "tls_ready")?;
        let before = global(&store, inst, "polled_before_tls")?;
        let after = global(&store, inst, "polled_after_tls")?;

        engine.increment_epoch();
        assert_eq!(run.step()?, Progress::Yielded);
        assert_eq!(run.global(tls_ready)?.i32(), Some(0));
        assert_eq!(run.global(before)?.i32(), Some(0));

        run.request_poll();
        assert!(run.finish()? <= 1);
        assert_eq!(run.global(tls_ready)?.i32(), Some(1));
        assert_eq!(run.global(before)?.i32(), Some(0));
        assert_eq!(run.global(after)?.i32(), Some(1));
    }

    // Case 3: the entry of any other function does run a poll that was asked for, which is
    // what the two cases above would show if `__submilli_thread_start` were not named.
    {
        let store = Store::new(&engine);
        let inst = Instance::new(&store, &module, &[], &mut Thread::new(&store)?)?;
        let before = global(&store, inst, "polled_before_tls")?;
        let mut run = Sliced::new(&store, func(&store, inst, "other_entry")?, &[])?;
        run.request_poll();
        assert_eq!(run.finish()?, 0);
        assert_eq!(run.global(before)?.i32(), Some(1));
    }

    Ok(())
}
