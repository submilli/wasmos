//! M1-08 integration and architecture tests: per-process `ProcessVm`s owning one
//! `wasmtime::Store` each, immediate `Store` + budget reclamation on exit (including while an
//! un-reaped zombie), `execve` `Store` replacement, and background `ProcessVm` teardown.

#![allow(clippy::panic)]

mod support;

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use support::{
    Arg, BaseImage, NetworkConfig, TargetHeader, VmInputEvent, VmRunConfig, WasmOs, WasmProg,
    WinSize, kernel_block, linux, push_uleb,
};
use tokio::sync::mpsc;
use wasmos_kernel::state::WaitReason;

fn build_pipe_blocker_wasm(read_fd: i32, pages: u64) -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(pages);
    let buf = p.scratch(8);
    p.sys("SYS_read", &[Arg::I32(read_fd), Arg::I64(buf), Arg::I64(1)]);
    p.drop_top();
    p.finish()
}

#[test]
fn each_live_process_owns_distinct_store_and_exit_drops_it_immediately_while_zombie() {
    let spawn_blocker = build_pipe_blocker_wasm(3, 16);

    let mut p = WasmProg::new()
        .with_mem_pages(16)
        .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
        .with_kernel_block();
    let pipe_a = p.scratch(8);
    let pipe_b = p.scratch(8);
    let tty_buf = p.scratch(8);
    let wstatus = p.scratch(8);
    let child_exe = p.cstr("/bin/spawn_blocker");
    let child_argv = p.str_vec(&["/bin/spawn_blocker"]);
    let child_env = p.str_vec(&[]);

    let f_fork = p.import_sys("SYS_fork");
    let _ = p.import_sys("SYS_pipe2");
    let _ = p.import_sys("SYS_fcntl");
    let _ = p.import_sys("SYS_spawn");
    let _ = p.import_sys("SYS_read");
    let _ = p.import_sys("SYS_close");
    let _ = p.import_sys("SYS_wait4");
    let fork_res = p.local_i64();
    let spawned_pid = p.local_i64();

    // Check `submilli.__kernel_block.state == STATE_REWINDING (2)`.
    p.raw(&[0x23, 0x00, 0x28, 0x02, 0x00]);
    p.i32_const(2);
    p.raw(&[0x46, 0x04, 0x40]);
    p.raw(&[0x23, 0x00, 0x29, 0x03]);
    let mut off_buf = Vec::new();
    push_uleb(&mut off_buf, kernel_block::FORK_RESULT_OFFSET);
    p.raw(&off_buf);
    p.local_set(fork_res);
    p.raw(&[0x23, 0x00]);
    p.i32_const(0);
    p.raw(&[0x36, 0x02, 0x00]);
    p.raw(&[0x05]);
    p.sys("SYS_pipe2", &[Arg::I64(pipe_a), Arg::I32(0)]);
    p.drop_top();
    p.sys("SYS_pipe2", &[Arg::I64(pipe_b), Arg::I32(0)]);
    p.drop_top();
    p.sys("SYS_fcntl", &[Arg::I32(4), Arg::I32(linux::F_SETFD), Arg::I64(1)]);
    p.drop_top();
    p.sys("SYS_fcntl", &[Arg::I32(6), Arg::I32(linux::F_SETFD), Arg::I64(1)]);
    p.drop_top();
    p.sys(
        "SYS_spawn",
        &[Arg::I64(child_exe), Arg::I64(child_argv), Arg::I64(child_env), Arg::I64(0)],
    );
    p.local_set(spawned_pid);
    p.record_local_i64(spawned_pid);

    let mut call_fork = vec![0x10];
    push_uleb(&mut call_fork, u64::from(f_fork));
    p.raw(&call_fork);
    p.drop_top();
    p.raw(&[0x23, 0x00, 0x28, 0x02, 0x00]);
    p.i32_const(1);
    p.raw(&[0x46, 0x04, 0x40, 0x0f, 0x0b, 0x0b]);

    // Forked child (`fork_res == 0`): close fds 3, 4, 6; block reading fd 5; exit(0).
    p.local_get(fork_res);
    p.raw(&[0x50, 0x04, 0x40]);
    for fd in [3, 4, 6] {
        p.sys("SYS_close", &[Arg::I32(fd)]);
        p.drop_top();
    }
    p.sys("SYS_read", &[Arg::I32(5), Arg::I64(tty_buf), Arg::I64(1)]);
    p.drop_top();
    p.exit_group(0);
    p.raw(&[0x05]);
    p.record_local_i64(fork_res);
    p.sys("SYS_close", &[Arg::I32(3)]);
    p.drop_top();
    p.sys("SYS_close", &[Arg::I32(5)]);
    p.drop_top();
    // Stage 1: block on TTY fd 0 while all 3 processes are alive.
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(tty_buf), Arg::I64(2)]);
    p.drop_top();
    // Stage 2: close fd 4 so PID 2 exits; block on TTY before reaping!
    p.sys("SYS_close", &[Arg::I32(4)]);
    p.drop_top();
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(tty_buf), Arg::I64(2)]);
    p.drop_top();
    // Stage 3: close fd 6 so PID 3 exits; block on TTY before reaping!
    p.sys("SYS_close", &[Arg::I32(6)]);
    p.drop_top();
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(tty_buf), Arg::I64(2)]);
    p.drop_top();
    // Stage 4: reap both zombies and exit(0).
    p.sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    p.sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    p.exit_group(0);
    p.raw(&[0x0b]);
    let parent_wasm = p.finish_raw();

    let mut base = BaseImage::new();
    base.insert_file("/bin/parent", 0o755, parent_wasm);
    base.insert_file("/bin/spawn_blocker", 0o755, spawn_blocker);

    let wasm_os = Arc::new(WasmOs::new(128 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}")));
    let (in_tx, in_rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/parent".to_string()],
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
        let observer = tokio::spawn(async move {
            let (os, s1, s2, s3, budget_3) = loop {
                if let Some(os) = driver_os.active_os() {
                    let ready = {
                        let k = os.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
                        k.threads.get(&1).is_some_and(|t| t.wait_reason == Some(WaitReason::TtyRead))
                            && matches!(
                                k.threads.get(&2).and_then(|t| t.wait_reason),
                                Some(WaitReason::PipeRead(_))
                            )
                            && matches!(
                                k.threads.get(&3).and_then(|t| t.wait_reason),
                                Some(WaitReason::PipeRead(_))
                            )
                    };
                    if ready {
                        assert_eq!(os.live_store_count(), 3);
                        assert_eq!(os.process_vm_pids(), vec![1, 2, 3]);
                        let (Some(s1), Some(s2), Some(s3)) = (
                            os.process_store_id(1),
                            os.process_store_id(2),
                            os.process_store_id(3),
                        ) else {
                            panic!("expected distinct Store IDs for PIDs 1, 2, 3");
                        };
                        assert!(s1 != s2 && s2 != s3 && s1 != s3);
                        let b3 = os.budget().used();
                        break (os, s1, s2, s3, b3);
                    }
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            };
            let _ = s2;

            let _ = in_tx.send(VmInputEvent::Input(b"a\n".to_vec()));
            let budget_2 = loop {
                let (pid2_zombie, pid1_waiting) = {
                    let k = os.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
                    (
                        k.zombies.contains_key(&2),
                        k.threads.get(&1).is_some_and(|t| t.wait_reason == Some(WaitReason::TtyRead)),
                    )
                };
                if pid2_zombie && pid1_waiting {
                    assert_eq!(os.process_store_id(2), None);
                    assert_eq!(os.live_store_count(), 2);
                    assert_eq!(os.process_vm_pids(), vec![1, 3]);
                    assert_eq!(os.process_store_id(1), Some(s1));
                    assert_eq!(os.process_store_id(3), Some(s3));
                    let b2 = os.budget().used();
                    assert!(
                        b2 + (1 << 20) <= budget_3,
                        "PID 2 exit must reclaim its >=1 MiB Store memory immediately ({b2} vs {budget_3})"
                    );
                    break b2;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            };

            let _ = in_tx.send(VmInputEvent::Input(b"b\n".to_vec()));
            loop {
                let (pid3_zombie, pid1_waiting) = {
                    let k = os.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
                    (
                        k.zombies.contains_key(&3),
                        k.threads.get(&1).is_some_and(|t| t.wait_reason == Some(WaitReason::TtyRead)),
                    )
                };
                if pid3_zombie && pid1_waiting {
                    assert_eq!(os.process_store_id(3), None);
                    assert_eq!(os.live_store_count(), 1);
                    assert_eq!(os.process_vm_pids(), vec![1]);
                    let b1 = os.budget().used();
                    assert!(
                        b1 + (1 << 20) <= budget_2,
                        "forked PID 3 exit must reclaim its >=1 MiB Store memory immediately ({b1} vs {budget_2})"
                    );
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }

            let _ = in_tx.send(VmInputEvent::Input(b"c\n".to_vec()));
            let _ = in_tx.send(VmInputEvent::Eof);
        });

        let res = wasm_os
            .run_vm(cfg, Some(in_rx), None)
            .await
            .unwrap_or_else(|e| panic!("run_vm: {e:?}"));
        observer.await.unwrap_or_else(|e| panic!("observer: {e}"));
        res
    });

    assert_eq!(out.exit_code, 0);
    assert_eq!(wasm_os.budget().used(), 0);
}

#[test]
fn execve_builds_new_store_and_drops_old_store_reclaiming_grown_memory() {
    let mut after = WasmProg::new().with_mem_pages(2);
    let tbuf = after.scratch(8);
    let msg = after.cstr("EXEC_OK");
    after.sys("SYS_read", &[Arg::I32(0), Arg::I64(tbuf), Arg::I64(2)]);
    after.drop_top();
    after.write_stdout(msg, 7);
    let after_wasm = after.finish();

    let mut before = WasmProg::new().with_mem_pages(4);
    let rbuf = before.scratch(8);
    let exe = before.cstr("/bin/tiny_after");
    let argv = before.str_vec(&["/bin/tiny_after"]);
    let envp = before.str_vec(&[]);
    before.sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::I64(16 << 20),
            Arg::I32(linux::PROT_READ | linux::PROT_WRITE),
            Arg::I32(linux::MAP_PRIVATE | linux::MAP_ANONYMOUS),
            Arg::I32(-1),
            Arg::I64(0),
        ],
    );
    before.drop_top();
    before.sys("SYS_read", &[Arg::I32(0), Arg::I64(rbuf), Arg::I64(2)]);
    before.drop_top();
    before.sys("SYS_execve", &[Arg::I64(exe), Arg::I64(argv), Arg::I64(envp)]);
    before.drop_top();
    let before_wasm = before.finish();

    let mut base = BaseImage::new();
    base.insert_file("/bin/grow_before", 0o755, before_wasm);
    base.insert_file("/bin/tiny_after", 0o755, after_wasm);

    let wasm_os = Arc::new(WasmOs::new(128 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}")));
    let (in_tx, in_rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/grow_before".to_string()],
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
        let observer = tokio::spawn(async move {
            let (os, store_before, used_before) = loop {
                if let Some(os) = driver_os.active_os() {
                    let waiting = os
                        .lock_kernel()
                        .unwrap_or_else(|e| panic!("{e}"))
                        .threads
                        .get(&1)
                        .is_some_and(|t| t.wait_reason == Some(WaitReason::TtyRead));
                    if waiting {
                        assert_eq!(os.live_store_count(), 1);
                        let sid = os.process_store_id(1).unwrap_or_else(|| panic!("missing PID 1 Store"));
                        let used = os.budget().used();
                        assert!(used >= (16 << 20), "expected >=16 MiB before execve, got {used}");
                        break (os, sid, used);
                    }
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            };

            let _ = in_tx.send(VmInputEvent::Input(b"x\n".to_vec()));
            loop {
                let switched_and_waiting = {
                    let k = os.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
                    k.processes
                        .get(&1)
                        .is_some_and(|p| p.exe_path == "/bin/tiny_after")
                        && k.threads
                            .get(&1)
                            .is_some_and(|t| t.wait_reason == Some(WaitReason::TtyRead))
                };
                if switched_and_waiting {
                    assert_eq!(os.live_store_count(), 1);
                    let store_after = os.process_store_id(1).unwrap_or_else(|| panic!("missing post-exec Store"));
                    assert_ne!(store_before, store_after);
                    let used_after = os.budget().used();
                    assert!(
                        used_after + (14 << 20) < used_before,
                        "execve must reclaim old Store's 16 MiB mmap immediately ({used_after} vs {used_before})"
                    );
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            let _ = in_tx.send(VmInputEvent::Input(b"y\n".to_vec()));
            let _ = in_tx.send(VmInputEvent::Eof);
        });

        let res = wasm_os
            .run_vm(cfg, Some(in_rx), None)
            .await
            .unwrap_or_else(|e| panic!("run_vm: {e:?}"));
        observer.await.unwrap_or_else(|e| panic!("observer: {e}"));
        res
    });

    assert_eq!(out.exit_code, 0);
    assert_eq!(wasm_os.budget().used(), 0);
}

#[test]
fn pid1_exit_drops_background_process_vms_and_architecture_has_no_shared_store() {
    let mut spinner = WasmProg::new().with_mem_pages(4);
    spinner.raw(&[0x03, 0x40, 0x0c, 0x00, 0x0b]);
    let spinner_wasm = spinner.finish_raw();

    let mut pid1 = WasmProg::new().with_mem_pages(2);
    let sp_exe = pid1.cstr("/bin/spinner");
    let sp_argv = pid1.str_vec(&["/bin/spinner"]);
    let sp_env = pid1.str_vec(&[]);
    pid1.sys("SYS_spawn", &[Arg::I64(sp_exe), Arg::I64(sp_argv), Arg::I64(sp_env), Arg::I64(0)]);
    pid1.drop_top();
    pid1.sys("SYS_sched_yield", &[]);
    pid1.drop_top();
    pid1.exit_group(7);
    let pid1_wasm = pid1.finish_raw();

    let mut base = BaseImage::new();
    base.insert_file("/bin/spinner", 0o755, spinner_wasm);
    let out = support::run_wasm_with_env(
        &pid1_wasm,
        base,
        Vec::new(),
        NetworkConfig::default(),
        vec!["/bin/pid1".to_string()],
        Vec::new(),
    );
    assert_eq!(out.exit_code, 7);

    let vm_src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let pvm_rs = fs::read_to_string(vm_src.join("process_vm.rs")).unwrap_or_default();
    assert!(
        pvm_rs.contains("pub(crate) struct ProcessVm {")
            && pvm_rs.contains("pub(crate) store: Store<StoreData>,"),
        "ProcessVm must directly own `store: Store<StoreData>` (M1-08)"
    );
    let session_rs = fs::read_to_string(vm_src.join("session.rs")).unwrap_or_default();
    assert!(
        !session_rs.contains("Store<StoreData>"),
        "session.rs must not hold an OS-wide Store<StoreData>"
    );
    let mem_rs = fs::read_to_string(vm_src.join("memory.rs")).unwrap_or_default();
    for forbidden in ["free_memories", "recycle_memory_slot", "allocate_or_reuse_memory"] {
        assert!(
            !mem_rs.contains(forbidden) && !pvm_rs.contains(forbidden),
            "single-Store memory pool artifact `{forbidden}` must not exist in ProcessVm/memory"
        );
    }
}
