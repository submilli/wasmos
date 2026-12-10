//! End-to-end VM regression tests for Round 6:
//! - Multi-chunk bind `MAP_SHARED` `munmap` interrupted by `SIGKILL` flushes ALL remaining dirty
//!   chunks and awaits any in-flight chunk before waking `wait4` in the parent process.
//! - `SIGKILL` delivered to a process whose `execve` old-VM `MAP_SHARED` teardown is still in
//!   flight waits for the old-VM flush to reach the host file before waking `wait4` in the parent.
//!
//! The host is a `HostProbe`, whose files cannot be mapped: a `MAP_SHARED` mapping of one is a
//! copy whose dirty pages are written back to the file in chunks (`HostOp::WriteAt`), and the
//! tests hold the write at offset 0.

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use wasmos_kernel::vfs::{Gate, HostOp, HostProbe};

use support::{
    Arg, BaseImage, Console, Mount, OsConfig, WasmProg, linux, new_host, precompile, start_os, strs,
};

/// A host directory holding `name` (`len` bytes of `.`), and a gate that holds every write to
/// that file at offset 0.
fn gated_host(name: &'static str, len: usize) -> (Arc<HostProbe>, Arc<Gate>) {
    let probe = HostProbe::new();
    probe.fs().write(name, &vec![b'.'; len]).unwrap_or_else(|e| panic!("host file {name}: {e:?}"));
    let gate =
        probe.hold(move |op, path| matches!(op, HostOp::WriteAt { offset: 0, .. }) && path == name);
    (probe, gate)
}

#[tokio::test]
async fn sigkill_during_multichunk_munmap_persists_all_dirty_chunks_before_wait4_returns() {
    let total_len: i64 = 2 << 20;
    let (probe, gate) = gated_host("big.bin", usize::try_from(total_len).unwrap_or(0));

    // `/bin/child`: mmaps `/mnt/big.bin` (2 MiB) `MAP_SHARED`, writes `CHUNK1!!` at 0 and
    // `CHUNK2!!` at 1 MiB, then calls `munmap(ptr, 2 MiB)`.
    let mut c = WasmProg::new();
    let p_c = c.cstr("/mnt/big.bin");
    let cfd = c.local_i64();
    let cptr = c.local_i64();
    c.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(p_c), Arg::I32(linux::O_RDWR), Arg::I32(0)]);
    c.local_set(cfd);
    c.sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::I64(total_len),
            Arg::I32(linux::PROT_READ | linux::PROT_WRITE),
            Arg::I32(linux::MAP_SHARED),
            Arg::WrapLocalI64(cfd),
            Arg::I64(0),
        ],
    );
    c.local_set(cptr);
    c.local_get(cptr);
    c.i64_const(i64::from_le_bytes(*b"CHUNK1!!"));
    c.raw(&[0x37, 0x03, 0x00]); // i64.store align=8 offset=0
    c.local_get(cptr);
    c.i64_const(1 << 20);
    c.raw(&[0x7c]); // i64.add
    c.i64_const(i64::from_le_bytes(*b"CHUNK2!!"));
    c.raw(&[0x37, 0x03, 0x00]); // i64.store align=8 offset=0
    c.sys("SYS_munmap", &[Arg::LocalI64(cptr), Arg::I64(total_len)]);
    c.drop_top();
    let child_wasm = c.finish();

    // `/bin/driver`: spawns `/bin/child`, waits for 1 byte on stdin (host triggers once chunk 1
    // enters its host write), sends `SIGKILL`, waits in `wait4`, then reads offset 0 and offset 1 MiB
    // of `/mnt/big.bin` and prints all 16 bytes to stdout!
    let mut d = WasmProg::new();
    let c_exe = d.cstr("/bin/child");
    let c_argv = d.str_vec(&["/bin/child"]);
    let envp = d.str_vec(&["PATH=/bin"]);
    let p_d = d.cstr("/mnt/big.bin");
    let killed_msg = d.cstr("KILLED");
    let sbuf = d.scratch(8);
    let rbuf = d.scratch(32);
    let cpid = d.local_i64();
    let dfd = d.local_i64();
    d.sys("SYS_spawn", &[Arg::I64(c_exe), Arg::I64(c_argv), Arg::I64(envp), Arg::I64(0)]);
    d.local_set(cpid);
    d.sys("SYS_read", &[Arg::I32(0), Arg::I64(sbuf), Arg::I64(2)]);
    d.drop_top();
    d.sys("SYS_kill", &[Arg::WrapLocalI64(cpid), Arg::I32(9)]); // SIGKILL
    d.drop_top();
    d.write_stdout(killed_msg, 6);
    d.sys("SYS_wait4", &[Arg::WrapLocalI64(cpid), Arg::I64(0), Arg::I32(0), Arg::I64(0)]);
    d.drop_top();
    d.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(p_d), Arg::I32(linux::O_RDONLY), Arg::I32(0)]);
    d.local_set(dfd);
    d.sys("SYS_pread64", &[Arg::WrapLocalI64(dfd), Arg::I64(rbuf), Arg::I64(8), Arg::I64(0)]);
    d.drop_top();
    d.sys(
        "SYS_pread64",
        &[Arg::WrapLocalI64(dfd), Arg::I64(rbuf.saturating_add(8)), Arg::I64(8), Arg::I64(1 << 20)],
    );
    d.drop_top();
    d.write_stdout(rbuf, 16);
    let driver_wasm = d.finish();

    let host = new_host();
    precompile(&host, &[&child_wasm, &driver_wasm]);
    let mut rootfs = BaseImage::new();
    rootfs.insert_file("/bin/child", 0o755, child_wasm);
    rootfs.insert_file("/bin/driver", 0o755, driver_wasm);

    let (in_tx, in_rx) = mpsc::unbounded_channel();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let cfg = OsConfig {
        rootfs,
        mounts: vec![Mount::dir("/mnt", probe.root(), false)],
        argv: strs(&["/bin/driver"]),
        env: strs(&["PATH=/bin"]),
        memory_max: 64 << 20,
        vcpus: 2,
        console: Console {
            tty: true,
            raw: true,
            input: Some(in_rx),
            output: Some(out_tx),
            ..Console::default()
        },
        ..OsConfig::default()
    };

    let run_fut = tokio::spawn(async move {
        let handle = start_os(&host, cfg).await;
        let budget = Arc::clone(handle.budget());
        let out = handle.wait().await.unless_faulted();
        (out, budget.used())
    });
    while !gate.entered() {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let _ = in_tx.send(wasmos_vm::VmInputEvent::Input(b"K\n".to_vec()));
    let mut seen = Vec::new();
    while !seen.windows(6).any(|w| w == b"KILLED") {
        let chunk = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
            .await
            .unwrap_or_else(|_| panic!("driver did not send KILLED (seen={seen:?})"))
            .unwrap_or_default();
        seen.extend_from_slice(&chunk);
    }
    // Wait briefly while chunk 1 is still gated: `driver` MUST NOT finish `wait4` yet!
    let early = tokio::time::timeout(Duration::from_millis(30), out_rx.recv()).await;
    gate.release();
    assert!(
        early.is_err(),
        "parent wait4 returned while child's in-flight munmap chunk was still blocked: {early:?}"
    );
    drop(in_tx);

    let got = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
        .await
        .unwrap_or_else(|_| panic!("driver timed out waiting for output"))
        .unwrap_or_default();
    assert_eq!(got, b"CHUNK1!!CHUNK2!!");

    let (run_res, used_after) = run_fut.await.unwrap_or_else(|e| panic!("join: {e}"));
    let run_out = run_res.unwrap_or_else(|e| panic!("wait: {e}"));
    assert_eq!(run_out.exit_code, 0);
    assert_eq!(used_after, 0);
}

#[tokio::test]
async fn sigkill_during_execve_old_vm_flush_waits_for_writeback_before_wait4_returns() {
    let (probe, gate) = gated_host("exec_kill.bin", 4096);

    let after_wasm = WasmProg::new().finish();

    let mut b = WasmProg::new();
    let p_b = b.cstr("/mnt/exec_kill.bin");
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
    b.i64_const(i64::from_le_bytes(*b"EXECKILL"));
    b.raw(&[0x37, 0x03, 0x00]);
    b.sys("SYS_execve", &[Arg::I64(a_exe), Arg::I64(a_argv), Arg::I64(envp_b)]);
    b.drop_top();
    let before_wasm = b.finish();

    let mut d = WasmProg::new();
    let b_exe = d.cstr("/bin/before");
    let b_argv = d.str_vec(&["/bin/before"]);
    let envp_d = d.str_vec(&["PATH=/bin"]);
    let p_d = d.cstr("/mnt/exec_kill.bin");
    let killed_msg = d.cstr("KILLED");
    let sbuf = d.scratch(8);
    let rbuf = d.scratch(16);
    let cpid = d.local_i64();
    let dfd = d.local_i64();
    d.sys("SYS_spawn", &[Arg::I64(b_exe), Arg::I64(b_argv), Arg::I64(envp_d), Arg::I64(0)]);
    d.local_set(cpid);
    d.sys("SYS_read", &[Arg::I32(0), Arg::I64(sbuf), Arg::I64(2)]);
    d.drop_top();
    d.sys("SYS_kill", &[Arg::WrapLocalI64(cpid), Arg::I32(9)]); // SIGKILL during execve flush
    d.drop_top();
    d.write_stdout(killed_msg, 6);
    d.sys("SYS_wait4", &[Arg::WrapLocalI64(cpid), Arg::I64(0), Arg::I32(0), Arg::I64(0)]);
    d.drop_top();
    d.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(p_d), Arg::I32(linux::O_RDONLY), Arg::I32(0)]);
    d.local_set(dfd);
    d.sys("SYS_read", &[Arg::WrapLocalI64(dfd), Arg::I64(rbuf), Arg::I64(8)]);
    d.drop_top();
    d.write_stdout(rbuf, 8);
    let driver_wasm = d.finish();

    let host = new_host();
    precompile(&host, &[&after_wasm, &before_wasm, &driver_wasm]);
    let mut rootfs = BaseImage::new();
    rootfs.insert_file("/bin/after", 0o755, after_wasm);
    rootfs.insert_file("/bin/before", 0o755, before_wasm);
    rootfs.insert_file("/bin/driver", 0o755, driver_wasm);

    let (in_tx, in_rx) = mpsc::unbounded_channel();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let cfg = OsConfig {
        rootfs,
        mounts: vec![Mount::dir("/mnt", probe.root(), false)],
        argv: strs(&["/bin/driver"]),
        env: strs(&["PATH=/bin"]),
        memory_max: 64 << 20,
        vcpus: 2,
        console: Console {
            tty: true,
            raw: true,
            input: Some(in_rx),
            output: Some(out_tx),
            ..Console::default()
        },
        ..OsConfig::default()
    };

    let run_fut = tokio::spawn(async move {
        let handle = start_os(&host, cfg).await;
        let budget = Arc::clone(handle.budget());
        let out = handle.wait().await.unless_faulted();
        (out, budget.used())
    });
    while !gate.entered() {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let _ = in_tx.send(wasmos_vm::VmInputEvent::Input(b"K\n".to_vec()));
    let mut seen = Vec::new();
    while !seen.windows(6).any(|w| w == b"KILLED") {
        let chunk = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
            .await
            .unwrap_or_else(|_| panic!("driver did not send KILLED (seen={seen:?})"))
            .unwrap_or_default();
        seen.extend_from_slice(&chunk);
    }
    let early = tokio::time::timeout(Duration::from_millis(30), out_rx.recv()).await;
    gate.release();
    assert!(
        early.is_err(),
        "parent wait4 returned while execve old-VM MAP_SHARED writeback was still blocked: {early:?}"
    );
    drop(in_tx);

    let got = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
        .await
        .unwrap_or_else(|_| panic!("driver timed out"))
        .unwrap_or_default();
    assert_eq!(got, b"EXECKILL");
    assert_eq!(
        probe.fs().read("exec_kill.bin").and_then(|b| b.get(..8).map(<[u8]>::to_vec)),
        Some(b"EXECKILL".to_vec())
    );

    let (run_res, used_after) = run_fut.await.unwrap_or_else(|e| panic!("join: {e}"));
    let run_out = run_res.unwrap_or_else(|e| panic!("wait: {e}"));
    assert_eq!(run_out.exit_code, 0);
    assert_eq!(used_after, 0);
}
