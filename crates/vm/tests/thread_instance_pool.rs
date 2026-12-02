//! M1-11 static thread instance pooling tests (`docs/arch.md` §3.7, §9.2;
//! `docs/arch-plan.md` M1-11).

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use support::{
    Arg, BaseImage, NetworkConfig, VmInputEvent, VmRunConfig, WasmOs, WasmProg, WinSize, linux,
    push_sleb, push_uleb,
};
use tokio::sync::mpsc;
use wasmos_vm::DEFAULT_PROCESS_STORE_LIMITS;

const THREAD_CLONE_FLAGS: u64 = linux::CLONE_VM
    | linux::CLONE_FS
    | linux::CLONE_FILES
    | linux::CLONE_SIGHAND
    | linux::CLONE_THREAD
    | linux::CLONE_CHILD_SETTID
    | linux::CLONE_CHILD_CLEARTID;

fn emit_i32(b: &mut Vec<u8>, v: i32) {
    b.push(0x41);
    push_sleb(b, i64::from(v));
}

fn emit_i64(b: &mut Vec<u8>, v: i64) {
    b.push(0x42);
    push_sleb(b, v);
}

fn emit_call(b: &mut Vec<u8>, idx: u32) {
    b.push(0x10);
    push_uleb(b, u64::from(idx));
}

fn emit_futex_wait_zero(p: &mut WasmProg, addr: i64, tmp_i32: u32) {
    p.raw(&[0x02, 0x40, 0x03, 0x40]);
    p.i64_const(addr);
    p.raw(&[0x28, 0x02, 0x00]);
    p.local_tee(tmp_i32);
    p.raw(&[0x45, 0x0d, 0x01]);
    p.sys(
        "SYS_futex",
        &[
            Arg::I64(addr),
            Arg::I32(0),
            Arg::LocalI32(tmp_i32),
            Arg::I64(0),
            Arg::I64(0),
            Arg::I32(0),
        ],
    );
    p.drop_top();
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);
}

async fn wait_for_checkpoint(
    wasm_os: &WasmOs,
    tid: i32,
    min_next_pid: i32,
) -> Arc<wasmos_vm::Os> {
    loop {
        if let Some(os) = wasm_os.active_os() {
            let ready = os.lock_kernel().is_ok_and(|k| {
                k.next_pid >= min_next_pid
                    && k.threads.len() == 1
                    && k.threads.get(&tid).is_some_and(|t| t.is_waiting_on(&k.tty_wq))
            });
            if ready {
                return os;
            }
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// M3-04: once its threads have exited, a process holds host pages for what its address space
/// maps (plus the null page) and nothing else: a thread's kernel-owned regions go back to the
/// host with the thread (`docs/arch.md` §6.2).
fn assert_exited_threads_left_no_pages(os: &wasmos_vm::Os) {
    let mapped = os
        .lock_kernel()
        .ok()
        .and_then(|k| k.processes.get(&1).map(|p| p.mm.committed_bytes()))
        .unwrap_or_else(|| panic!("process 1 is alive"));
    let host = os
        .process_address_space(1)
        .unwrap_or_else(|| panic!("process 1 has a reservation"));
    assert_eq!(host.committed_bytes, mapped.saturating_add(support::PAGE_SIZE));
}

fn make_tty_cfg(base: BaseImage, exe: &str) -> VmRunConfig {
    VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec![exe.to_string()],
        env: Vec::new(),
        workdir: "/".to_string(),
        interactive_tty: true,
        raw_host_tty: true,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    }
}

#[test]
fn static_thread_instance_pool_reuses_instances_across_1200_sequential_threads_and_waves() {
    const {
        assert!(
            DEFAULT_PROCESS_STORE_LIMITS.instances < 10_000
                && DEFAULT_PROCESS_STORE_LIMITS.tables < 10_000
                && DEFAULT_PROCESS_STORE_LIMITS.memories == 1
        );
    }

    const SEQ_ITERS: i64 = 1_200; // exceeds DEFAULT_PROCESS_STORE_LIMITS.instances (1,024)
    let mut p = WasmProg::new().with_mem_pages(10).with_kernel_block();
    let tty_buf = p.scratch(8);
    let boot = p.scratch(32 * 4);
    let ctids = p.scratch(8 * 4);
    let barrier = p.scratch(8);
    let results = p.scratch(8 * 6);
    let stacks = p.scratch(4096 * 4);

    let f_futex = p.import_sys("SYS_futex");
    let f_exit = p.import_sys("SYS_exit");
    let _ = p.import_sys("SYS_thread_clone");
    let _ = p.import_sys("SYS_read");

    let _ = p.add_exported_func("__wasm_init_tls", &[0x7e], &[], &[], vec![0x20, 0x00, 0x24, 0x02]);

    // Worker `__submilli_thread_start(boot_ptr)`:
    //   boot[0] = mode (0 = sequential check, 1 = wave check with barrier)
    //   boot[8] = expected __tls_base (0 or non-zero)
    //   boot[24] = slot index (0..3) for wave mode
    let mut th = Vec::new();
    th.extend_from_slice(&[0x20, 0x00, 0x29, 0x03, 0x00, 0x42, 0x01, 0x51, 0x04, 0x40]);
    th.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_i64(&mut th, barrier);
    th.extend_from_slice(&[0x28, 0x02, 0x00, 0x45, 0x04, 0x40]);
    emit_i64(&mut th, barrier);
    emit_i32(&mut th, 0);
    emit_i32(&mut th, 0);
    emit_i64(&mut th, 0);
    emit_i64(&mut th, 0);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_futex);
    th.extend_from_slice(&[0x1a, 0x0c, 0x01, 0x05, 0x0c, 0x02, 0x0b, 0x0b, 0x0b]);
    th.extend_from_slice(&[0x23, 0x02, 0x20, 0x00, 0x29, 0x03, 0x08, 0x52, 0x04, 0x40]);
    emit_i64(&mut th, results.saturating_add(8));
    emit_i64(&mut th, results.saturating_add(8));
    th.extend_from_slice(&[0x29, 0x03, 0x00, 0x42, 0x01, 0x7c, 0x37, 0x03, 0x00, 0x0b]);
    emit_i64(&mut th, results.saturating_add(16));
    th.extend_from_slice(&[0x20, 0x00, 0x29, 0x03, 0x18, 0x42, 0x08, 0x7e, 0x7c]);
    th.extend_from_slice(&[0x23, 0x00, 0x37, 0x03, 0x00]);
    th.push(0x05);
    th.extend_from_slice(&[0x23, 0x02, 0x20, 0x00, 0x29, 0x03, 0x08, 0x51, 0x04, 0x40]);
    th.extend_from_slice(&[0x23, 0x00, 0x42, 0x00, 0x52, 0x04, 0x40]);
    emit_i64(&mut th, results);
    emit_i64(&mut th, results);
    th.extend_from_slice(&[0x29, 0x03, 0x00, 0x42, 0x01, 0x7c, 0x37, 0x03, 0x00, 0x0b, 0x0b]);
    th.push(0x0b);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_exit);
    th.push(0x1a);
    let _ = p.add_exported_func("__submilli_thread_start", &[0x7e], &[], &[], th);

    let i_var = p.local_i64();
    let tls_var = p.local_i64();
    let ctid_tmp = p.local_i32();

    // Part A: 1,200 sequential threads, alternating non-zero and zero `wasm_tls`.
    p.i64_const(0);
    p.local_set(i_var);
    p.raw(&[0x02, 0x40, 0x03, 0x40]);
    p.local_get(i_var);
    p.i64_const(SEQ_ITERS);
    p.raw(&[0x59, 0x0d, 0x01]);
    p.local_get(i_var);
    p.i64_const(1);
    p.raw(&[0x83, 0x50, 0x04, 0x7e]);
    p.i64_const(0);
    p.raw(&[0x05]);
    p.i64_const(0x5_0000);
    p.local_get(i_var);
    p.i64_const(0x7f);
    p.raw(&[0x83, 0x42, 0x10, 0x7e, 0x7c, 0x0b]);
    p.local_set(tls_var);

    p.store_i64_at(boot, 0);
    p.i64_const(boot.saturating_add(8));
    p.local_get(tls_var);
    p.raw(&[0x37, 0x03, 0x00]);
    p.i64_const(boot.saturating_add(16));
    p.local_get(tls_var);
    p.raw(&[0x37, 0x03, 0x00]);
    p.store_i32_at(ctids, 1);
    p.sys(
        "SYS_thread_clone",
        &[
            Arg::U64(THREAD_CLONE_FLAGS),
            Arg::I64(stacks.saturating_add(4096) & !15),
            Arg::I64(0),
            Arg::I64(boot),
            Arg::I64(ctids),
        ],
    );
    p.drop_top();
    emit_futex_wait_zero(&mut p, ctids, ctid_tmp);
    p.local_get(i_var);
    p.i64_const(1);
    p.raw(&[0x7c]);
    p.local_set(i_var);
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);

    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(tty_buf), Arg::I64(2)]);
    p.drop_top();

    // Part B: two waves of 4 concurrent threads each.
    for wave in 0..2_i64 {
        p.store_i32_at(barrier, 0);
        for slot in 0..4_i64 {
            let b = boot.saturating_add(slot.saturating_mul(32));
            let c = ctids.saturating_add(slot.saturating_mul(8));
            let sp = stacks.saturating_add(slot.saturating_add(1).saturating_mul(4096)) & !15;
            let tls_addr = if (slot.saturating_add(wave)) % 2 == 0 {
                0x5_8000_i64.saturating_add(slot.saturating_mul(64))
            } else {
                0
            };
            p.store_i64_at(b, 1);
            p.store_i64_at(b.saturating_add(8), tls_addr);
            p.store_i64_at(b.saturating_add(16), tls_addr);
            p.store_i64_at(b.saturating_add(24), slot);
            p.store_i32_at(c, 1);
            p.sys(
                "SYS_thread_clone",
                &[
                    Arg::U64(THREAD_CLONE_FLAGS),
                    Arg::I64(sp),
                    Arg::I64(0),
                    Arg::I64(b),
                    Arg::I64(c),
                ],
            );
            p.drop_top();
        }
        p.store_i32_at(barrier, 1);
        p.sys(
            "SYS_futex",
            &[Arg::I64(barrier), Arg::I32(1), Arg::I32(4), Arg::I64(0), Arg::I64(0), Arg::I32(0)],
        );
        p.drop_top();
        for slot in 0..4_i64 {
            emit_futex_wait_zero(&mut p, ctids.saturating_add(slot.saturating_mul(8)), ctid_tmp);
        }
        p.sys("SYS_read", &[Arg::I32(0), Arg::I64(tty_buf), Arg::I64(2)]);
        p.drop_top();
    }

    // Verify results in-guest (avoids TTY ECHO/ONLCR mangling binary stdout):
    //   exit 11 if results[0] != SEQ_ITERS
    //   exit 12 if results[1] != 0 (wave TLS mismatch)
    //   exit 13 if any wave worker saw kernel_block == 0
    p.i64_const(results);
    p.raw(&[0x29, 0x03, 0x00]);
    p.i64_const(SEQ_ITERS);
    p.raw(&[0x52, 0x04, 0x40]);
    p.exit_group(11);
    p.raw(&[0x0b]);
    p.i64_const(results.saturating_add(8));
    p.raw(&[0x29, 0x03, 0x00, 0x42, 0x00, 0x52, 0x04, 0x40]);
    p.exit_group(12);
    p.raw(&[0x0b]);
    for slot in 2..6_i64 {
        p.i64_const(results.saturating_add(slot.saturating_mul(8)));
        p.raw(&[0x29, 0x03, 0x00, 0x50, 0x04, 0x40]);
        p.exit_group(13);
        p.raw(&[0x0b]);
    }
    let wasm = p.finish();

    let mut base = BaseImage::new();
    base.insert_file("/bin/pool_test", 0o755, wasm);
    let wasm_os = Arc::new(WasmOs::new(64 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}")));
    let (in_tx, in_rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio rt: {e}"));
    let obs_os = Arc::clone(&wasm_os);
    let out = rt.block_on(async {
        let obs = tokio::spawn(async move {
            let os = wait_for_checkpoint(&obs_os, 1, 1_202).await;
            assert_exited_threads_left_no_pages(&os);
            assert_eq!(
                os.process_instance_count(1),
                Some(2),
                "1,200 sequential static threads must reuse 1 pooled worker instance (total 2)"
            );
            let _ = in_tx.send(VmInputEvent::Input(b"1\n".to_vec()));

            let os = wait_for_checkpoint(&obs_os, 1, 1_206).await;
            assert_exited_threads_left_no_pages(&os);
            assert_eq!(
                os.process_instance_count(1),
                Some(5),
                "wave 1 (4 concurrent workers) must hold 1 main + 4 worker instances"
            );
            let _ = in_tx.send(VmInputEvent::Input(b"2\n".to_vec()));

            let os = wait_for_checkpoint(&obs_os, 1, 1_210).await;
            assert_exited_threads_left_no_pages(&os);
            assert_eq!(
                os.process_instance_count(1),
                Some(5),
                "wave 2 (4 concurrent workers) must reuse all 4 pooled instances"
            );
            let _ = in_tx.send(VmInputEvent::Input(b"3\n".to_vec()));
        });
        let res = wasm_os
            .run_vm(make_tty_cfg(base, "/bin/pool_test"), Some(in_rx), None)
            .await
            .unwrap_or_else(|e| panic!("run_vm failed: {e:?}"));
        obs.await.unwrap_or_else(|e| panic!("observer join: {e}"));
        res
    });

    assert_eq!(
        out.exit_code, 0,
        "all 1,200 sequential threads and both 4-thread waves must pass TLS & kernel-block checks"
    );
    assert_eq!(wasm_os.budget().used(), 0);
}

#[test]
fn exited_main_thread_instance_is_recycled_into_pool() {
    let mut p = WasmProg::new().with_mem_pages(8).with_kernel_block();
    let tty_buf = p.scratch(8);
    let main_ctid = p.scratch(8);
    let boot_a = p.scratch(32);
    let boot_b = p.scratch(32);
    let ctid_a = p.scratch(8);
    let ctid_b = p.scratch(8);
    let stack_a = p.scratch(4096);
    let stack_b = p.scratch(4096);
    let done_flag = p.scratch(8);

    let f_futex = p.import_sys("SYS_futex");
    let f_tclone = p.import_sys("SYS_thread_clone");
    let f_read = p.import_sys("SYS_read");
    let f_exit_group = p.import_sys("SYS_exit_group");
    let f_exit = p.import_sys("SYS_exit");
    let _ = p.import_sys("SYS_set_tid_address");

    let mut th = Vec::new();
    th.extend_from_slice(&[0x20, 0x00]);
    emit_i64(&mut th, boot_a);
    th.extend_from_slice(&[0x51, 0x04, 0x40]);
    let emit_wait_zero_fn = |b: &mut Vec<u8>, wait_addr: i64| {
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        emit_i64(b, wait_addr);
        b.extend_from_slice(&[0x28, 0x02, 0x00, 0x22, 0x01, 0x45, 0x0d, 0x01]);
        emit_i64(b, wait_addr);
        emit_i32(b, 0);
        b.extend_from_slice(&[0x20, 0x01]);
        emit_i64(b, 0);
        emit_i64(b, 0);
        emit_i32(b, 0);
        emit_call(b, f_futex);
        b.extend_from_slice(&[0x1a, 0x0c, 0x00, 0x0b, 0x0b]);
    };
    emit_wait_zero_fn(&mut th, main_ctid);
    emit_i64(&mut th, ctid_b);
    emit_i32(&mut th, 1);
    th.extend_from_slice(&[0x36, 0x02, 0x00]);
    emit_i64(&mut th, i64::from_ne_bytes(THREAD_CLONE_FLAGS.to_ne_bytes()));
    emit_i64(&mut th, stack_b.saturating_add(4096) & !15);
    emit_i64(&mut th, 0);
    emit_i64(&mut th, boot_b);
    emit_i64(&mut th, ctid_b);
    emit_call(&mut th, f_tclone);
    th.push(0x1a);
    emit_wait_zero_fn(&mut th, ctid_b);
    emit_i32(&mut th, 0);
    emit_i64(&mut th, tty_buf);
    emit_i64(&mut th, 2);
    emit_call(&mut th, f_read);
    th.push(0x1a);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_exit_group);
    th.extend_from_slice(&[0x1a, 0x05]);
    emit_i64(&mut th, done_flag);
    emit_i64(&mut th, 42);
    th.extend_from_slice(&[0x37, 0x03, 0x00]);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_exit);
    th.extend_from_slice(&[0x1a, 0x0b]);
    let _ = p.add_exported_func("__submilli_thread_start", &[0x7e], &[], &[(1, 0x7f)], th);

    p.store_i32_at(main_ctid, 1);
    p.sys("SYS_set_tid_address", &[Arg::I64(main_ctid)]);
    p.drop_top();
    p.store_i32_at(ctid_a, 1);
    p.sys(
        "SYS_thread_clone",
        &[
            Arg::U64(THREAD_CLONE_FLAGS),
            Arg::I64(stack_a.saturating_add(4096) & !15),
            Arg::I64(0),
            Arg::I64(boot_a),
            Arg::I64(ctid_a),
        ],
    );
    p.drop_top();
    p.sys("SYS_exit", &[Arg::I32(0)]);
    p.drop_top();
    let wasm = p.finish_raw();

    let mut base = BaseImage::new();
    base.insert_file("/bin/main_recycle", 0o755, wasm);
    let wasm_os = Arc::new(WasmOs::new(32 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}")));
    let (in_tx, in_rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio rt: {e}"));
    let obs_os = Arc::clone(&wasm_os);
    let out = rt.block_on(async {
        let obs = tokio::spawn(async move {
            let os = wait_for_checkpoint(&obs_os, 2, 4).await;
            assert_eq!(
                os.process_instance_count(1),
                Some(2),
                "worker B must reuse the exited main thread's pooled instance (total 2, not 3)"
            );
            let _ = in_tx.send(VmInputEvent::Input(b"x\n".to_vec()));
        });
        let res = wasm_os
            .run_vm(make_tty_cfg(base, "/bin/main_recycle"), Some(in_rx), None)
            .await
            .unwrap_or_else(|e| panic!("run_vm failed: {e:?}"));
        obs.await.unwrap_or_else(|e| panic!("observer join: {e}"));
        res
    });
    assert_eq!(out.exit_code, 0);
    assert_eq!(wasm_os.budget().used(), 0);
}
