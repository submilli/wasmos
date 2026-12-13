//! End-to-end VM regression tests for Round 5:
//! - R5-H4: PID 1 exit while orphan child's `MAP_SHARED` exit teardown is in flight yields
//!   asynchronously (`finish_os_teardown`) without stalling a `current_thread` Tokio executor,
//!   and waits for host writeback + `Store` drop (`budget.used() == 0`) before `OsHandle::wait`
//!   returns.
//! - R5-M2: `SIGSTOP` + `SIGCONT` delivered while `execve` old-VM `MAP_SHARED` writeback is in
//!   flight cannot prematurely wake `new_proc_vm` before the flushed bytes reach the host file.
//!
//! The host is a `HostProbe`, whose files cannot be mapped: a `MAP_SHARED` mapping of one is a
//! copy whose dirty pages are written back to the file (`HostOp::WriteAt`), and the tests hold
//! that write.

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use wasmos_kernel::vfs::{Gate, HostProbe};

use support::{
    Arg, BaseImage, Console, Mount, OsConfig, WasmProg, linux, new_host, precompile, run_os, strs,
};

/// A host directory holding `name` (4096 bytes of `.`), and a gate that holds every write of
/// that file's content.
fn gated_host(name: &'static str) -> (Arc<HostProbe>, Arc<Gate>) {
    let probe = HostProbe::new();
    probe.fs().write(name, &[b'.'; 4096]).unwrap_or_else(|e| panic!("host file {name}: {e:?}"));
    let gate = probe.hold(move |op, path| op.is_write() && path == name);
    (probe, gate)
}

/// The first 8 bytes of the host file `name`.
fn host_head(probe: &HostProbe, name: &str) -> Option<Vec<u8>> {
    probe.fs().read(name).and_then(|b| b.get(..8).map(<[u8]>::to_vec))
}

#[test]
fn pid1_exit_awaits_orphan_map_shared_teardown_without_stalling_current_thread_executor() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("rt: {e}"));

    rt.block_on(async {
        let (probe, gate) = gated_host("orphan.bin");

        // `/bin/orphan`: mmaps `/mnt/orphan.bin`, writes `ORPHANOK`, creates `/ready`, prints
        // `READY` to stdout, exits. From `/ready` on the mapping is dirty, so the orphan's end,
        // by exit or by kill, writes it back.
        let mut w = WasmProg::new();
        let p_sh = w.cstr("/mnt/orphan.bin");
        let p_marker = w.cstr("/ready");
        let ready = w.cstr("READY");
        let fd_l = w.local_i64();
        let ptr_l = w.local_i64();
        w.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(p_sh), Arg::I32(linux::O_RDWR), Arg::I32(0)]);
        w.local_set(fd_l);
        w.sys(
            "SYS_mmap",
            &[
                Arg::I64(0),
                Arg::I64(4096),
                Arg::I32(linux::PROT_READ | linux::PROT_WRITE),
                Arg::I32(linux::MAP_SHARED),
                Arg::WrapLocalI64(fd_l),
                Arg::I64(0),
            ],
        );
        w.local_set(ptr_l);
        w.local_get(ptr_l);
        w.i64_const(i64::from_le_bytes(*b"ORPHANOK"));
        w.raw(&[0x37, 0x03, 0x00]); // i64.store
        w.sys(
            "SYS_openat",
            &[Arg::I32(linux::AT_FDCWD), Arg::I64(p_marker), Arg::I32(linux::O_CREAT | linux::O_WRONLY), Arg::I32(0o644)],
        );
        w.drop_top();
        w.write_stdout(ready, 5);
        let orphan_wasm = w.finish();

        // `/bin/pid1`: spawns `/bin/orphan`, waits for `/ready`, sleeps 10ms so orphan enters
        // gated exit teardown, then exits WITHOUT `wait4`! A fixed sleep alone was not enough:
        // on a slow host PID 1 could end the OS before the orphan had dirtied its mapping, so
        // nothing was written back and the gate was never entered.
        let mut p1 = WasmProg::new();
        let o_exe = p1.cstr("/bin/orphan");
        let o_argv = p1.str_vec(&["/bin/orphan"]);
        let envp = p1.str_vec(&["PATH=/bin"]);
        let marker = p1.cstr("/ready");
        let poll_ts = p1.scratch(16);
        let ts = p1.scratch(16);
        p1.sys("SYS_spawn", &[Arg::I64(o_exe), Arg::I64(o_argv), Arg::I64(envp), Arg::I64(0)]);
        p1.drop_top();
        p1.i64_const(poll_ts.saturating_add(8));
        p1.i64_const(1_000_000);
        p1.raw(&[0x37, 0x03, 0x00]);
        p1.raw(&[0x02, 0x40, 0x03, 0x40]); // block, loop
        p1.sys("SYS_faccessat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(marker), Arg::I32(0), Arg::I32(0)]);
        p1.raw(&[0x50, 0x0d, 0x01]); // i64.eqz, br_if 1: `/ready` exists
        p1.sys("SYS_nanosleep", &[Arg::I64(poll_ts), Arg::I64(0)]);
        p1.drop_top();
        p1.raw(&[0x0c, 0x00, 0x0b, 0x0b]); // br 0, end, end
        p1.i64_const(ts);
        p1.i64_const(0);
        p1.raw(&[0x37, 0x03, 0x00]);
        p1.i64_const(ts.saturating_add(8));
        p1.i64_const(10_000_000);
        p1.raw(&[0x37, 0x03, 0x00]);
        p1.sys("SYS_nanosleep", &[Arg::I64(ts), Arg::I64(0)]);
        p1.drop_top();
        let pid1_wasm = p1.finish();

        let host = new_host();
        precompile(&host, &[&orphan_wasm, &pid1_wasm]);
        let mut rootfs = BaseImage::new();
        rootfs.insert_file("/bin/orphan", 0o755, orphan_wasm);
        rootfs.insert_file("/bin/pid1", 0o755, pid1_wasm);

        let cfg = OsConfig {
            rootfs,
            mounts: vec![Mount::dir("/mnt", probe.root(), false)],
            argv: strs(&["/bin/pid1"]),
            env: strs(&["PATH=/bin"]),
            memory_max: 64 << 20,
            vcpus: 1,
            ..OsConfig::default()
        };

        // Spawn an unblocker ON THE SAME `current_thread` executor! If the run blocked the
        // executor thread synchronously via `Condvar::wait_timeout`, this task could NEVER run!
        let gate_unblocker = Arc::clone(&gate);
        // It gives up after a while, so a writeback that never comes fails the test, not hangs it.
        let unblocker = tokio::spawn(async move {
            let deadline = Instant::now() + Duration::from_secs(30);
            while !gate_unblocker.entered() && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            let entered = gate_unblocker.entered();
            tokio::time::sleep(Duration::from_millis(20)).await;
            gate_unblocker.release();
            entered
        });

        let start = Instant::now();
        // `run_os` asserts that the OS is gone and nothing is left charged to its budget.
        let out = run_os(&host, cfg).await.unwrap_or_else(|e| panic!("run: {e}"));
        let elapsed = start.elapsed();
        let entered = unblocker.await.unwrap_or_else(|e| panic!("unblocker: {e}"));

        assert!(entered, "the orphan's MAP_SHARED writeback never reached the host");
        assert_eq!(out.exit_code, 0);
        assert!(
            elapsed < Duration::from_secs(2),
            "current_thread executor stalled synchronously ({elapsed:?})!"
        );
        assert_eq!(
            host_head(&probe, "orphan.bin"),
            Some(b"ORPHANOK".to_vec()),
            "orphan MAP_SHARED writeback must finish before OsHandle::wait returns"
        );
    });
}

#[tokio::test]
async fn sigcont_cannot_wake_execve_replacement_before_old_vm_map_shared_flush_completes() {
    let (probe, gate) = gated_host("exec_sh.bin");

    // `/bin/after`: reads first 8 bytes of `/mnt/exec_sh.bin` and writes them to stdout!
    let mut r = WasmProg::new();
    let p_r = r.cstr("/mnt/exec_sh.bin");
    let rbuf = r.scratch(16);
    let rfd = r.local_i64();
    r.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(p_r), Arg::I32(linux::O_RDONLY), Arg::I32(0)]);
    r.local_set(rfd);
    r.sys("SYS_read", &[Arg::WrapLocalI64(rfd), Arg::I64(rbuf), Arg::I64(8)]);
    r.drop_top();
    r.write_stdout(rbuf, 8);
    let after_wasm = r.finish();

    // `/bin/before`: mmaps `/mnt/exec_sh.bin` `MAP_SHARED`, stores `EXECFLSH`, calls `execve("/bin/after")`.
    let mut b = WasmProg::new();
    let p_b = b.cstr("/mnt/exec_sh.bin");
    let a_exe = b.cstr("/bin/after");
    let a_argv = b.str_vec(&["/bin/after"]);
    let envp_b = b.str_vec(&["PATH=/bin"]);
    let bfd = b.local_i64();
    let bptr = b.local_i64();
    b.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(p_b), Arg::I32(linux::O_RDWR), Arg::I32(0)]);
    b.local_set(bfd);
    b.sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::I64(4096),
            Arg::I32(linux::PROT_READ | linux::PROT_WRITE),
            Arg::I32(linux::MAP_SHARED),
            Arg::WrapLocalI64(bfd),
            Arg::I64(0),
        ],
    );
    b.local_set(bptr);
    b.local_get(bptr);
    b.i64_const(i64::from_le_bytes(*b"EXECFLSH"));
    b.raw(&[0x37, 0x03, 0x00]);
    b.sys("SYS_execve", &[Arg::I64(a_exe), Arg::I64(a_argv), Arg::I64(envp_b)]);
    b.drop_top();
    let before_wasm = b.finish();

    // `/bin/driver`: spawns `/bin/before`, reads 1 byte from stdin (host signals once `gate.entered`),
    // sends `SIGSTOP` + `SIGCONT` to child WHILE `gate` is still held, writes `"SENT"` to stdout,
    // then `wait4`s for child!
    let mut d = WasmProg::new();
    let b_exe = d.cstr("/bin/before");
    let b_argv = d.str_vec(&["/bin/before"]);
    let envp_d = d.str_vec(&["PATH=/bin"]);
    let sbuf = d.scratch(8);
    let sent_msg = d.cstr("SENT");
    let cpid = d.local_i64();
    d.sys("SYS_spawn", &[Arg::I64(b_exe), Arg::I64(b_argv), Arg::I64(envp_d), Arg::I64(0)]);
    d.local_set(cpid);
    d.sys("SYS_read", &[Arg::I32(0), Arg::I64(sbuf), Arg::I64(1)]);
    d.drop_top();
    d.sys("SYS_kill", &[Arg::WrapLocalI64(cpid), Arg::I32(19)]); // SIGSTOP
    d.drop_top();
    d.sys("SYS_kill", &[Arg::WrapLocalI64(cpid), Arg::I32(18)]); // SIGCONT
    d.drop_top();
    d.write_stdout(sent_msg, 4);
    d.sys("SYS_wait4", &[Arg::WrapLocalI64(cpid), Arg::I64(0), Arg::I32(0), Arg::I64(0)]);
    d.drop_top();
    let driver_wasm = d.finish();

    let host = new_host();
    precompile(&host, &[&after_wasm, &before_wasm, &driver_wasm]);
    let mut rootfs = BaseImage::new();
    rootfs.insert_file("/bin/after", 0o755, after_wasm);
    rootfs.insert_file("/bin/before", 0o755, before_wasm);
    rootfs.insert_file("/bin/driver", 0o755, driver_wasm);

    let (in_tx, in_rx) = wasmos_vm::console_input();
    let (out_tx, mut out_rx) = wasmos_vm::console_output();
    let cfg = OsConfig {
        rootfs,
        mounts: vec![Mount::dir("/mnt", probe.root(), false)],
        argv: strs(&["/bin/driver"]),
        env: strs(&["PATH=/bin"]),
        memory_max: 64 << 20,
        vcpus: 1,
        console: Console { input: Some(in_rx), stdout: Some(out_tx), ..Console::default() },
        ..OsConfig::default()
    };

    let run_fut = tokio::spawn(async move { run_os(&host, cfg).await });
    while !gate.entered() {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    // Tell driver to deliver `SIGSTOP` + `SIGCONT` to the `execve`-ing child while `gate` is CLOSED!
    let _ = in_tx.try_write(b"G");
    let first = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
        .await
        .unwrap_or_else(|_| panic!("driver did not send SIGCONT"))
        .unwrap_or_default();
    assert_eq!(first, b"SENT");

    // Give vCPU time: `/bin/after` MUST NOT run yet (`........` would be printed if woken early!).
    tokio::time::sleep(Duration::from_millis(25)).await;
    gate.release();
    drop(in_tx);

    let second = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
        .await
        .unwrap_or_else(|_| panic!("/bin/after did not run after gate release"))
        .unwrap_or_default();
    assert_eq!(second, b"EXECFLSH");

    let run_out = run_fut
        .await
        .unwrap_or_else(|e| panic!("join: {e}"))
        .unwrap_or_else(|e| panic!("run: {e}"));
    assert_eq!(run_out.exit_code, 0);
}
