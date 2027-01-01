//! M2-03 concurrency, overcommit, poller hand-off, validation, and cancellation/fault tests
//! across `N` parallel `vcpu_loop`s (`docs/arch.md` §4.1–§4.3, §13.1; `docs/arch-plan.md` M2-03).

#![allow(clippy::panic)]

mod support;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use support::{
    Arg, BaseImage, Console, Errno, KernelError, LeakCheck, OsConfig, WasmProg,
    decode_i64s, linux, new_host, start_os, strs, test_runtime, wasm_config,
};
use wasmos_kernel::entropy::Entropy;
use wasmos_vm::{
    FAULTED_EXIT_CODE, Host, HostConfig, OsOutcome, VmRunState,
};

/// Succeeds on the first two `AT_RANDOM` draws (PID 1 + first child) and fails with `EIO` on the
/// third draw so `spawn_new_process` raises `KernelBug::Host` while a sibling vCPU is spinning.
struct FailingOnThirdCallEntropy {
    calls: AtomicUsize,
}

impl Entropy for FailingOnThirdCallEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), Errno> {
        let n = self.calls.fetch_add(1, Ordering::AcqRel);
        if n >= 2 {
            return Err(Errno::Eio);
        }
        dest.fill(0x5a);
        Ok(())
    }
}

#[test]
fn vcpu_overcommit_streams_pipe_and_hands_off_tty_and_timer_pollers_across_vcpus() {
    // 1. Producer writes 64 * 4096 = 256 KiB (> 4x the 64 KiB pipe ring buffer) to fd 4.
    let mut writer = WasmProg::new().with_mem_pages(4);
    let wchunk = writer.data(&vec![0xAB_u8; 4096]);
    let w_i = writer.local_i32();
    writer.raw(&[0x03, 0x40]);
    writer.sys("SYS_write", &[Arg::I32(4), Arg::I64(wchunk), Arg::I64(4096)]);
    writer.drop_top();
    writer.local_get(w_i);
    writer.i32_const(1);
    writer.raw(&[0x6a]);
    writer.local_tee(w_i);
    writer.i32_const(64);
    writer.raw(&[0x49, 0x0d, 0x00, 0x0b]);
    let writer_wasm = writer.finish();

    // 2. Reader drains fd 3 until EOF (`SYS_read == 0`) and writes total byte count to stdout.
    let mut reader = WasmProg::new().with_mem_pages(4);
    let rchunk = reader.scratch(4096);
    let out_slot = reader.scratch(8);
    let nread = reader.local_i64();
    let total = reader.local_i64();
    reader.raw(&[0x02, 0x40, 0x03, 0x40]);
    reader.sys("SYS_read", &[Arg::I32(3), Arg::I64(rchunk), Arg::I64(4096)]);
    reader.local_tee(nread);
    reader.i64_const(0);
    reader.raw(&[0x57, 0x0d, 0x01]); // br_if $done (nread <=_s 0, 0x57 = i64.le_s)
    reader.local_get(total);
    reader.local_get(nread);
    reader.raw(&[0x7c]); // i64.add
    reader.local_set(total);
    reader.raw(&[0x0c, 0x00, 0x0b, 0x0b]);
    reader.store_local_i64_at(out_slot, total);
    reader.write_stdout(out_slot, 8);
    let reader_wasm = reader.finish();

    // 3. Sleeper sleeps 15 ms via `SYS_nanosleep` while sibling vCPUs churn on pipe I/O.
    let mut sleeper = WasmProg::new().with_mem_pages(2);
    let mut ts_bytes = [0_u8; 16];
    ts_bytes[8..16].copy_from_slice(&15_000_000_i64.to_le_bytes());
    let ts_ptr = sleeper.data(&ts_bytes);
    sleeper.sys("SYS_nanosleep", &[Arg::I64(ts_ptr), Arg::I64(0)]);
    sleeper.drop_top();
    let sleeper_wasm = sleeper.finish();

    // 4. PID 1 creates pipe [3, 4], spawns reader, writer, and sleeper, blocks on TTY `read(0)`
    //    (exercising `input_rx` poller hand-off across vCPUs), then reaps all 3 children.
    let mut pid1 = WasmProg::new().with_mem_pages(4);
    let pipe_fds = pid1.scratch(8);
    let tty_buf = pid1.scratch(8);
    let wstatus = pid1.scratch(8);
    let r_exe = pid1.cstr("/bin/reader");
    let r_argv = pid1.str_vec(&["/bin/reader"]);
    let w_exe = pid1.cstr("/bin/writer");
    let w_argv = pid1.str_vec(&["/bin/writer"]);
    let s_exe = pid1.cstr("/bin/sleeper");
    let s_argv = pid1.str_vec(&["/bin/sleeper"]);
    let empty_env = pid1.str_vec(&[]);

    pid1.sys("SYS_pipe2", &[Arg::I64(pipe_fds), Arg::I32(0)]);
    pid1.drop_top();
    // Reader gets fd 3 only (close fd 4 on exec during spawn).
    pid1.sys("SYS_fcntl", &[Arg::I32(4), Arg::I32(linux::F_SETFD), Arg::I64(1)]);
    pid1.drop_top();
    pid1.sys("SYS_spawn", &[Arg::I64(r_exe), Arg::I64(r_argv), Arg::I64(empty_env), Arg::I64(0)]);
    pid1.drop_top();
    // Writer gets fd 4 only.
    pid1.sys("SYS_fcntl", &[Arg::I32(4), Arg::I32(linux::F_SETFD), Arg::I64(0)]);
    pid1.drop_top();
    pid1.sys("SYS_fcntl", &[Arg::I32(3), Arg::I32(linux::F_SETFD), Arg::I64(1)]);
    pid1.drop_top();
    pid1.sys("SYS_spawn", &[Arg::I64(w_exe), Arg::I64(w_argv), Arg::I64(empty_env), Arg::I64(0)]);
    pid1.drop_top();
    // Close both pipe ends in PID 1 so EOF reaches reader once writer exits.
    pid1.sys("SYS_close", &[Arg::I32(3)]);
    pid1.drop_top();
    pid1.sys("SYS_close", &[Arg::I32(4)]);
    pid1.drop_top();
    // Spawn sleeper.
    pid1.sys("SYS_spawn", &[Arg::I64(s_exe), Arg::I64(s_argv), Arg::I64(empty_env), Arg::I64(0)]);
    pid1.drop_top();
    // Block on TTY stdin while sibling vCPUs execute reader, writer, and sleeper.
    pid1.sys("SYS_read", &[Arg::I32(0), Arg::I64(tty_buf), Arg::I64(2)]);
    pid1.drop_top();
    for _ in 0..3 {
        pid1.sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
        pid1.drop_top();
    }
    let pid1_wasm = pid1.finish();

    // Overcommit: 6 vCPU loops multiplexed onto a 2-thread Host worker pool (`arch` §13.1).
    let host = Arc::new(
        Host::new(HostConfig { workers: 2, ..HostConfig::default() })
            .unwrap_or_else(|e| panic!("Host::new: {e}")),
    );
    let mut base = BaseImage::new();
    base.insert_file("/bin/pid1", 0o755, pid1_wasm);
    base.insert_file("/bin/reader", 0o755, reader_wasm);
    base.insert_file("/bin/writer", 0o755, writer_wasm);
    base.insert_file("/bin/sleeper", 0o755, sleeper_wasm);
    let (in_tx, in_rx) = wasmos_vm::console_input();
    let cfg = OsConfig {
        rootfs: base,
        argv: strs(&["/bin/pid1"]),
        memory_max: 64 << 20,
        vcpus: 6,
        console: Console { tty: true, raw: true, input: Some(in_rx), ..Console::default() },
        ..OsConfig::default()
    };
    let wasm_os = host.create_os(cfg).unwrap_or_else(|e| panic!("create_os: {e}"));
    assert_eq!(wasm_os.vcpu_count(), 6);

    let (out, leak) = test_runtime().block_on(async {
        let handle = wasm_os.start().await.unwrap_or_else(|e| panic!("start: {e}"));
        let leak = LeakCheck::of(&handle);
        let os = Arc::clone(handle.os());
        let sender = tokio::spawn(async move {
            loop {
                assert_eq!(os.vcpu_count(), 6);
                let children_done = {
                    let k = os.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
                    k.zombies.len() == 3
                };
                if children_done {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            let _ = in_tx.try_write(b"ok\n");
            in_tx.close();
        });
        let res = handle.wait().await.unless_faulted().unwrap_or_else(|e| panic!("wait: {e}"));
        sender.await.unwrap_or_else(|e| panic!("sender: {e}"));
        (res, leak)
    });

    assert_eq!(out.exit_code, 0);
    assert_eq!(decode_i64s(&out.stdout), vec![256 * 1024]);
    leak.assert_released();
}

#[test]
fn zero_workers_or_vcpus_fail_and_abort_or_kernel_bug_tears_down_all_vcpus_synchronously() {
    let bad_host = Host::new(HostConfig { workers: 0, ..HostConfig::default() });
    assert!(matches!(
        bad_host,
        Err(KernelError::InvalidConfig(_))
    ));

    let rt = test_runtime();

    let trivial = WasmProg::new().with_mem_pages(2).finish();
    let zero_vcpu_cfg =
        OsConfig { memory_max: 32 << 20, vcpus: 0, ..wasm_config(&trivial, &["/bin/t"], &[], b"") };
    let zero_res = new_host().create_os(zero_vcpu_cfg);
    assert!(matches!(
        zero_res,
        Err(KernelError::InvalidConfig(_))
    ));

    // Mid-flight cancellation on a 4-vCPU OS with 2 spinning VMs (`Running`), 1 `Parked` VM,
    // and 4 active `vcpu_loop` worker tasks must drop all Stores and `Arc<Os>` synchronously.
    let mut spinner = WasmProg::new().with_mem_pages(4);
    spinner.raw(&[0x03, 0x40, 0x0c, 0x00, 0x0b]);
    let spinner_wasm = spinner.finish_raw();

    let mut parent = WasmProg::new().with_mem_pages(4);
    let tty_buf = parent.scratch(8);
    let sp_exe = parent.cstr("/bin/spinner");
    let sp_argv = parent.str_vec(&["/bin/spinner"]);
    let empty_env = parent.str_vec(&[]);
    parent.sys("SYS_spawn", &[Arg::I64(sp_exe), Arg::I64(sp_argv), Arg::I64(empty_env), Arg::I64(0)]);
    parent.drop_top();
    parent.sys("SYS_spawn", &[Arg::I64(sp_exe), Arg::I64(sp_argv), Arg::I64(empty_env), Arg::I64(0)]);
    parent.drop_top();
    parent.sys("SYS_read", &[Arg::I32(0), Arg::I64(tty_buf), Arg::I64(2)]);
    parent.drop_top();
    let parent_wasm = parent.finish();

    let host = Arc::new(
        Host::new(HostConfig { workers: 4, ..HostConfig::default() })
            .unwrap_or_else(|e| panic!("{e}")),
    );
    let (_in_tx, in_rx) = wasmos_vm::console_input();
    let mut base = BaseImage::new();
    base.insert_file("/bin/parent", 0o755, parent_wasm);
    base.insert_file("/bin/spinner", 0o755, spinner_wasm.clone());
    let cfg = OsConfig {
        rootfs: base,
        argv: strs(&["/bin/parent"]),
        memory_max: 64 << 20,
        vcpus: 4,
        console: Console { tty: true, raw: true, input: Some(in_rx), ..Console::default() },
        ..OsConfig::default()
    };

    let leak = rt.block_on(async {
        let handle = start_os(&host, cfg).await;
        let leak = LeakCheck::of(&handle);
        loop {
            if handle.active_vcpu_count() == 4
                && handle.vm_run_state(1) == Some(VmRunState::Parked)
                && handle.running_vm_pids().len() == 2
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        // Dropping the handle mid-run cancels the OS.
        drop(handle);
        leak
    });
    assert!(
        leak.os.upgrade().is_none(),
        "OsShutdownGuard + TrackedVcpuFuture must drop all worker-held Stores and Arc<Os> before the handle's drop returns"
    );
    leak.assert_released();

    // A `KernelBug` on 1 vCPU in a 4-vCPU OS shuts down the sibling vCPUs cleanly without hanging.
    let mut bug_trigger = WasmProg::new().with_mem_pages(4);
    let sp_exe2 = bug_trigger.cstr("/bin/spinner");
    let sp_argv2 = bug_trigger.str_vec(&["/bin/spinner"]);
    let empty_env2 = bug_trigger.str_vec(&[]);
    bug_trigger.sys(
        "SYS_spawn",
        &[Arg::I64(sp_exe2), Arg::I64(sp_argv2), Arg::I64(empty_env2), Arg::I64(0)],
    );
    bug_trigger.drop_top();
    bug_trigger.sys("SYS_sched_yield", &[]);
    bug_trigger.drop_top();
    // Second `SYS_spawn` triggers the 3rd `AT_RANDOM` draw -> `KernelBug::Host`!
    bug_trigger.sys(
        "SYS_spawn",
        &[Arg::I64(sp_exe2), Arg::I64(sp_argv2), Arg::I64(empty_env2), Arg::I64(0)],
    );
    bug_trigger.drop_top();
    let bug_wasm = bug_trigger.finish();

    let mut bug_base = BaseImage::new();
    bug_base.insert_file("/bin/bug", 0o755, bug_wasm);
    bug_base.insert_file("/bin/spinner", 0o755, spinner_wasm);
    let bug_cfg = OsConfig {
        rootfs: bug_base,
        argv: strs(&["/bin/bug"]),
        memory_max: 64 << 20,
        vcpus: 4,
        entropy: Arc::new(FailingOnThirdCallEntropy { calls: AtomicUsize::new(0) }),
        ..OsConfig::default()
    };
    let (bug_res, bug_leak) = rt.block_on(async {
        let handle = start_os(&host, bug_cfg).await;
        let leak = LeakCheck::of(&handle);
        (handle.wait().await, leak)
    });
    let OsOutcome::Faulted(reason) = &bug_res.outcome else {
        panic!("a kernel bug must end the OS as Faulted, got {}", bug_res.outcome);
    };
    assert!(reason.starts_with("host failure"), "{reason}");
    assert_eq!(bug_res.exit_code, FAULTED_EXIT_CODE);
    bug_leak.assert_released();
}

#[test]
fn mid_flight_drop_tears_down_spinning_vcpus_even_with_slow_epoch_ticker() {
    // Regression test for SUB-2747: dropping `OsHandle` while vCPUs are spinning or arming a
    // fresh slice must tear down synchronously even when the Host's epoch ticker will not fire
    // again on its own (e.g. after the aborted supervisor drops its `EpochRunGuard`).
    let mut spinner = WasmProg::new().with_mem_pages(4);
    spinner.raw(&[0x03, 0x40, 0x0c, 0x00, 0x0b]);
    let spinner_wasm = spinner.finish_raw();

    let host = Arc::new(
        Host::new(HostConfig {
            workers: 4,
            epoch_tick_interval: Duration::from_secs(60),
            ..HostConfig::default()
        })
        .unwrap_or_else(|e| panic!("Host::new: {e}")),
    );
    let rt = test_runtime();

    for _ in 0..8 {
        let cfg = OsConfig {
            memory_max: 32 << 20,
            vcpus: 4,
            ..wasm_config(&spinner_wasm, &["/bin/spinner"], &[], b"")
        };
        let leak = rt.block_on(async {
            let handle = start_os(&host, cfg).await;
            let leak = LeakCheck::of(&handle);
            while handle.running_vm_pids().is_empty() {
                tokio::task::yield_now().await;
            }
            drop(handle);
            leak
        });
        assert!(
            leak.os.upgrade().is_none(),
            "OsHandle::drop must tear down spinning vCPUs synchronously without waiting for the epoch ticker"
        );
        leak.assert_released();
    }
}
