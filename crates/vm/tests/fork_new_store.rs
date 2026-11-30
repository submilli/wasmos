//! M1-09 static `fork` Store & `Instance` tests (`docs/arch.md` §3.3, §3.7, §7.1;
//! `docs/arch-plan.md` M1-09):
//! - `fork` creates exactly **one** new `Store` (for the child) and **zero** `Instance`s in the
//!   parent (`Os::process_instance_count(parent_pid)` stays `Some(1)`).
//! - Active `.data` mutations (both non-zero mutations and runtime-zeroed pages) survive `fork` in
//!   both parent and child without active-segment clobbering.
//! - A single static parent survives 10,050 sequential `fork`+`wait4` cycles (exceeding Wasmtime's
//!   10,000-instance per-`Store` limit) with `process_instance_count(1) == Some(1)`.

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use support::{
    Arg, BaseImage, NetworkConfig, TargetHeader, VmInputEvent, VmRunConfig, WasmOs, WasmProg,
    WinSize, decode_i64s, kernel_block, push_uleb,
};
use tokio::sync::mpsc;
use wasmos_kernel::state::WaitReason;

const INIT_NONZERO: i64 = 0x1122_3344_5566_7788;
const MUTATED_NONZERO: i64 = -0x6655_4433_2211_0100;
const INIT_TO_ZERO: i64 = -0x2152_4110_3501_4542;

#[test]
fn static_fork_creates_one_new_store_zero_parent_instances_and_preserves_mutated_active_data() {
    let mut p = WasmProg::new()
        .with_mem_pages(8)
        .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
        .with_kernel_block();

    // Active `.data` #1 on page 2 (`0x2_0000..`): mutated to another non-zero value before fork.
    let slot_nonzero = p.data(&INIT_NONZERO.to_le_bytes());
    let pipe_report = p.scratch(8); // fds 3 (read), 4 (write): child -> parent report
    let pipe_gate = p.scratch(8); // fds 5 (read), 6 (write): parent -> child release gate
    let tty_buf = p.scratch(8);
    let child_out = p.scratch(16);
    let wstatus = p.scratch(8);

    // Place `slot_zeroed` alone on page 4 (`0x4_0000`): non-zero at compile time (`INIT_TO_ZERO`),
    // zeroed at runtime (`0`) before `fork()`, so `parent_mem`'s page 4 is all-zero while
    // `Instance::new_async` writes `INIT_TO_ZERO` into `child_mem`'s page 4.
    let pad = (0x4_0000_i64).saturating_sub(slot_nonzero).max(64);
    let _ = p.scratch(usize::try_from(pad).unwrap_or(0));
    let slot_zeroed = p.data(&INIT_TO_ZERO.to_le_bytes());

    let f_fork = p.import_sys("SYS_fork");
    let _ = p.import_sys("SYS_pipe2");
    let _ = p.import_sys("SYS_read");
    let _ = p.import_sys("SYS_close");
    let _ = p.import_sys("SYS_wait4");
    let fork_res = p.local_i64();

    // Rewind check: `if kernel_block.state == STATE_REWINDING (2)`
    p.raw(&[0x23, 0x00, 0x28, 0x02, 0x00]);
    p.i32_const(2);
    p.raw(&[0x46, 0x04, 0x40, 0x23, 0x00, 0x29, 0x03]);
    let mut off_buf = Vec::new();
    push_uleb(&mut off_buf, kernel_block::FORK_RESULT_OFFSET);
    p.raw(&off_buf);
    p.local_set(fork_res);
    p.raw(&[0x23, 0x00]);
    p.i32_const(0);
    p.raw(&[0x36, 0x02, 0x00, 0x05]);

    p.store_i64_at(slot_nonzero, MUTATED_NONZERO);
    p.store_i64_at(slot_zeroed, 0);
    p.sys("SYS_pipe2", &[Arg::I64(pipe_report), Arg::I32(0)]);
    p.drop_top();
    p.sys("SYS_pipe2", &[Arg::I64(pipe_gate), Arg::I32(0)]);
    p.drop_top();
    // Gate 1: wait on TTY fd 0 so observer inspects pre-fork Store & Instance counts.
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(tty_buf), Arg::I64(2)]);
    p.drop_top();

    let mut call_fork = vec![0x10];
    push_uleb(&mut call_fork, u64::from(f_fork));
    p.raw(&call_fork);
    p.drop_top();
    p.raw(&[0x23, 0x00, 0x28, 0x02, 0x00]);
    p.i32_const(1);
    p.raw(&[0x46, 0x04, 0x40, 0x0f, 0x0b, 0x0b]);

    // Child (`fork_res == 0`): close unused fds 3 & 6, write 16B report to fd 4, mutate child's
    // own `.data` pages, close fd 4, and block on `pipe_gate` read end fd 5 until parent closes fd 6.
    p.local_get(fork_res);
    p.raw(&[0x50, 0x04, 0x40]);
    p.sys("SYS_close", &[Arg::I32(3)]);
    p.drop_top();
    p.sys("SYS_close", &[Arg::I32(6)]);
    p.drop_top();
    p.sys("SYS_write", &[Arg::I32(4), Arg::I64(slot_nonzero), Arg::I64(8)]);
    p.drop_top();
    p.sys("SYS_write", &[Arg::I32(4), Arg::I64(slot_zeroed), Arg::I64(8)]);
    p.drop_top();
    p.store_i64_at(slot_nonzero, 0x7777);
    p.store_i64_at(slot_zeroed, 0x8888);
    p.sys("SYS_close", &[Arg::I32(4)]);
    p.drop_top();
    p.sys("SYS_read", &[Arg::I32(5), Arg::I64(tty_buf), Arg::I64(1)]);
    p.drop_top();
    p.exit_group(0);
    p.raw(&[0x05]);

    // Parent (`fork_res > 0`): close unused fds 4 & 5, read child's 16B report from fd 3.
    p.sys("SYS_close", &[Arg::I32(4)]);
    p.drop_top();
    p.sys("SYS_close", &[Arg::I32(5)]);
    p.drop_top();
    p.sys("SYS_read", &[Arg::I32(3), Arg::I64(child_out), Arg::I64(16)]);
    p.drop_top();
    // Gate 2: wait on TTY fd 0 while both parent and child Stores are alive!
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(tty_buf), Arg::I64(2)]);
    p.drop_top();
    // Close fd 6 (`pipe_gate` write end) so child sees EOF and becomes a zombie.
    p.sys("SYS_close", &[Arg::I32(6)]);
    p.drop_top();
    p.sys("SYS_close", &[Arg::I32(3)]);
    p.drop_top();
    // Gate 3: wait on TTY fd 0 while child is an un-reaped zombie!
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(tty_buf), Arg::I64(2)]);
    p.drop_top();
    p.sys("SYS_wait4", &[Arg::WrapLocalI64(fork_res), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    p.write_stdout(child_out, 16);
    p.write_stdout(slot_nonzero, 8);
    p.write_stdout(slot_zeroed, 8);
    p.exit_group(0);
    p.raw(&[0x0b]);

    let mut base = BaseImage::new();
    base.insert_file("/bin/static_fork", 0o755, p.finish_raw());
    let wasm_os = Arc::new(WasmOs::new(128 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}")));
    let (in_tx, in_rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/static_fork".to_string()],
        env: Vec::new(),
        workdir: "/".to_string(),
        interactive_tty: true,
        raw_host_tty: true,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
    let driver_os = Arc::clone(&wasm_os);
    let out = rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(20), async {
            let observer = tokio::spawn(async move {
                let (os, parent_store_id) = loop {
                    if let Some(os) = driver_os.active_os() {
                        let at_gate1 = os
                            .lock_kernel()
                            .unwrap_or_else(|e| panic!("{e}"))
                            .threads
                            .get(&1)
                            .is_some_and(|t| t.wait_reason == Some(WaitReason::TtyRead));
                        if at_gate1 {
                            assert_eq!(os.live_store_count(), 1);
                            assert_eq!(os.process_instance_count(1), Some(1));
                            assert_eq!(os.total_live_instances(), 1);
                            let s1 = os.process_store_id(1).unwrap_or_else(|| panic!("missing PID 1 Store"));
                            break (os, s1);
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                };

                let _ = in_tx.send(VmInputEvent::Input(b"1\n".to_vec()));
                let child_pid = loop {
                    let state = {
                        let k = os.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
                        let cpid = k.processes.keys().copied().find(|&pid| pid != 1);
                        let parent_tty = k
                            .threads
                            .get(&1)
                            .is_some_and(|t| t.wait_reason == Some(WaitReason::TtyRead));
                        let child_pipe = cpid.is_some_and(|cp| {
                            matches!(
                                k.threads.get(&cp).and_then(|t| t.wait_reason),
                                Some(WaitReason::PipeRead(_))
                            )
                        });
                        (cpid, parent_tty && child_pipe)
                    };
                    if let (Some(cpid), true) = state {
                        assert_eq!(os.live_store_count(), 2, "fork must create exactly one new Store");
                        assert_eq!(os.process_store_id(1), Some(parent_store_id));
                        assert_ne!(os.process_store_id(cpid), Some(parent_store_id));
                        assert_eq!(
                            os.process_instance_count(1),
                            Some(1),
                            "fork must create ZERO instances in the parent Store (M1-09)"
                        );
                        assert_eq!(os.process_instance_count(cpid), Some(1));
                        assert_eq!(os.total_live_instances(), 2);
                        break cpid;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                };

                let _ = in_tx.send(VmInputEvent::Input(b"2\n".to_vec()));
                loop {
                    let (zombie, parent_tty) = {
                        let k = os.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
                        (
                            k.zombies.contains_key(&child_pid),
                            k.threads
                                .get(&1)
                                .is_some_and(|t| t.wait_reason == Some(WaitReason::TtyRead)),
                        )
                    };
                    if zombie && parent_tty {
                        assert_eq!(os.live_store_count(), 1);
                        assert_eq!(os.process_store_id(child_pid), None);
                        assert_eq!(os.process_instance_count(child_pid), None);
                        assert_eq!(os.process_instance_count(1), Some(1));
                        assert_eq!(os.total_live_instances(), 1);
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }

                let _ = in_tx.send(VmInputEvent::Input(b"3\n".to_vec()));
                let _ = in_tx.send(VmInputEvent::Eof);
            });

            let res = wasm_os
                .run_vm(cfg, Some(in_rx), None)
                .await
                .unwrap_or_else(|e| panic!("run_vm: {e:?}"));
            observer.await.unwrap_or_else(|e| panic!("observer: {e}"));
            res
        })
        .await
        .unwrap_or_else(|_| panic!("static_fork test timed out"))
    });

    assert_eq!(out.exit_code, 0);
    let tail = out.stdout.get(out.stdout.len().saturating_sub(32)..).unwrap_or(&[]);
    assert_eq!(
        decode_i64s(tail),
        vec![MUTATED_NONZERO, 0, MUTATED_NONZERO, 0],
        "both parent and child must observe pre-fork mutated and runtime-zeroed `.data` without clobbering"
    );
    assert_eq!(wasm_os.budget().used(), 0);
}

#[test]
fn static_parent_survives_10050_sequential_forks_without_creating_parent_instances() {
    const TOTAL_FORKS: i64 = 10_050;

    let mut p = WasmProg::new()
        .with_mem_pages(3)
        .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
        .with_kernel_block();
    let iter_slot = p.scratch(8);
    let wstatus = p.scratch(8);
    let tty_buf = p.scratch(8);

    let f_fork = p.import_sys("SYS_fork");
    let _ = p.import_sys("SYS_wait4");
    let _ = p.import_sys("SYS_read");
    let fork_res = p.local_i64();
    let cur_iter = p.local_i64();

    // If `STATE_REWINDING (2)`: child exits immediately; parent reaps child via `wait4`.
    p.raw(&[0x23, 0x00, 0x28, 0x02, 0x00]);
    p.i32_const(2);
    p.raw(&[0x46, 0x04, 0x40, 0x23, 0x00, 0x29, 0x03]);
    let mut off_buf = Vec::new();
    push_uleb(&mut off_buf, kernel_block::FORK_RESULT_OFFSET);
    p.raw(&off_buf);
    p.local_set(fork_res);
    p.raw(&[0x23, 0x00]);
    p.i32_const(0);
    p.raw(&[0x36, 0x02, 0x00]);

    p.local_get(fork_res);
    p.raw(&[0x50, 0x04, 0x40]);
    p.exit_group(0);
    p.raw(&[0x0b]);

    p.sys(
        "SYS_wait4",
        &[Arg::WrapLocalI64(fork_res), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)],
    );
    p.drop_top();
    p.raw(&[0x0b]);

    // Check `if *(i64*)iter_slot < TOTAL_FORKS`: increment, `SYS_fork()`, unwind return!
    p.load_i64_at(iter_slot);
    p.local_tee(cur_iter);
    p.i64_const(TOTAL_FORKS);
    p.raw(&[0x53, 0x04, 0x40]);
    p.i64_const(iter_slot);
    p.local_get(cur_iter);
    p.i64_const(1);
    p.raw(&[0x7c, 0x37, 0x03, 0x00]);
    let mut call_fork = vec![0x10];
    push_uleb(&mut call_fork, u64::from(f_fork));
    p.raw(&call_fork);
    p.drop_top();
    p.raw(&[0x0f, 0x0b]);

    // All 10,050 forks completed in this single parent Store! Block on TTY for observer check.
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(tty_buf), Arg::I64(2)]);
    p.drop_top();
    p.write_stdout(iter_slot, 8);
    p.exit_group(0);

    let mut base = BaseImage::new();
    base.insert_file("/bin/fork_10k", 0o755, p.finish_raw());
    let wasm_os = Arc::new(WasmOs::new(64 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}")));
    let (in_tx, in_rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/fork_10k".to_string()],
        env: Vec::new(),
        workdir: "/".to_string(),
        interactive_tty: true,
        raw_host_tty: true,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
    let driver_os = Arc::clone(&wasm_os);
    let out = rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(60), async {
            let observer = tokio::spawn(async move {
                loop {
                    if let Some(os) = driver_os.active_os() {
                        let done_loop = os
                            .lock_kernel()
                            .unwrap_or_else(|e| panic!("{e}"))
                            .threads
                            .get(&1)
                            .is_some_and(|t| t.wait_reason == Some(WaitReason::TtyRead));
                        if done_loop {
                            assert_eq!(os.live_store_count(), 1);
                            assert_eq!(
                                os.process_instance_count(1),
                                Some(1),
                                "parent Store must still hold exactly 1 Wasm Instance after 10,050 forks"
                            );
                            assert_eq!(os.total_live_instances(), 1);
                            break;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                let _ = in_tx.send(VmInputEvent::Input(b"ok\n".to_vec()));
                let _ = in_tx.send(VmInputEvent::Eof);
            });

            let res = wasm_os
                .run_vm(cfg, Some(in_rx), None)
                .await
                .unwrap_or_else(|e| panic!("run_vm: {e:?}"));
            observer.await.unwrap_or_else(|e| panic!("observer: {e}"));
            res
        })
        .await
        .unwrap_or_else(|_| panic!("10,050 forks test timed out"))
    });

    assert_eq!(out.exit_code, 0);
    let tail = out.stdout.get(out.stdout.len().saturating_sub(8)..).unwrap_or(&[]);
    assert_eq!(decode_i64s(tail), vec![TOTAL_FORKS]);
    assert_eq!(wasm_os.budget().used(), 0);
}

#[test]
fn static_fork_preserves_exported_mutable_globals() {
    let wasm = include_bytes!("../../kernel/tests/fixtures/protocol/shifted_globals.wasm");
    let mut base = BaseImage::new();
    base.insert_file("/bin/shifted_globals", 0o755, wasm.as_slice());
    let wasm_os = WasmOs::new(64 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}"));
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/shifted_globals".to_string()],
        env: Vec::new(),
        workdir: "/".to_string(),
        interactive_tty: false,
        raw_host_tty: false,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("rt: {e}"));
    let out = rt
        .block_on(wasm_os.run_vm(cfg, None, None))
        .unwrap_or_else(|e| panic!("run_vm: {e:?}"));
    assert_eq!(out.exit_code, 0);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(stdout, "log= slots=103,106\nlog= slots=4345,106\n");
}
