//! End-to-end VM regression tests for Round 7 `IdleDeadlock` teardown handoff races:
//! - Finding 1: 2-vCPU child exit with bind-backed `MAP_SHARED` flush while PID 1 waits in `wait4`
//!   must never trigger premature `IdleDeadlock` between `remove_running_for_teardown` and
//!   `inc_inflight_teardowns`.
//! - Finding 2: 1-vCPU PID 1 `execve` with bind-backed `MAP_SHARED` flush must wake `new_proc_vm`
//!   under `os.lock_kernel()` before decrementing `inflight_teardowns` so repeated runs never
//!   abort early with `IdleDeadlock`.
//!
//! The host is a `HostProbe`, whose files cannot be mapped: a `MAP_SHARED` mapping of one is a
//! copy whose dirty pages teardown writes back to the file, off the vCPU.

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;

use wasmos_kernel::vfs::HostProbe;

use support::{Arg, BaseImage, Mount, OsConfig, WasmProg, linux, new_host, run_os, strs};

/// A host directory holding `name`, 4096 bytes of `.`.
fn host_with(name: &str) -> Arc<HostProbe> {
    let probe = HostProbe::new();
    probe.fs().write(name, &[b'.'; 4096]).unwrap_or_else(|e| panic!("host file {name}: {e:?}"));
    probe
}

/// A 32 MiB OS with `vcpus` running `bins[0]` (each `(path, bytes)` installed executable), with
/// the root of `probe` bound read-write at `/mnt`.
fn bind_cfg(bins: &[(&str, &[u8])], vcpus: usize, probe: &Arc<HostProbe>) -> OsConfig {
    let mut rootfs = BaseImage::new();
    for (path, bytes) in bins {
        rootfs.insert_file(path, 0o755, Arc::<[u8]>::from(*bytes));
    }
    OsConfig {
        rootfs,
        mounts: vec![Mount::dir("/mnt", probe.root(), false)],
        argv: bins.first().map(|(path, _)| strs(&[path])).unwrap_or_default(),
        env: strs(&["PATH=/bin"]),
        memory_max: 32 << 20,
        vcpus,
        ..OsConfig::default()
    }
}

#[tokio::test]
async fn single_vcpu_pid1_execve_bind_flush_never_hits_premature_idle_deadlock() {
    // `/bin/after` reads 8 bytes from `/mnt/e.bin`, writes them to stdout, and exits 42.
    let mut a = WasmProg::new();
    let p_a = a.cstr("/mnt/e.bin");
    let rbuf = a.scratch(16);
    let rfd = a.local_i64();
    a.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(p_a), Arg::I32(linux::O_RDONLY), Arg::I32(0)]);
    a.local_set(rfd);
    a.sys("SYS_read", &[Arg::WrapLocalI64(rfd), Arg::I64(rbuf), Arg::I64(8)]);
    a.drop_top();
    a.write_stdout(rbuf, 8);
    a.sys("SYS_exit_group", &[Arg::I32(42)]);
    a.drop_top();
    let after_wasm = a.finish();

    // `/bin/before` mmaps `/mnt/e.bin` `MAP_SHARED`, writes `EXECSAFE`, calls `execve("/bin/after")`.
    let mut b = WasmProg::new();
    let p_b = b.cstr("/mnt/e.bin");
    let a_exe = b.cstr("/bin/after");
    let a_argv = b.str_vec(&["/bin/after"]);
    let envp = b.str_vec(&["PATH=/bin"]);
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
    b.i64_const(i64::from_le_bytes(*b"EXECSAFE"));
    b.raw(&[0x37, 0x03, 0x00]);
    b.sys("SYS_execve", &[Arg::I64(a_exe), Arg::I64(a_argv), Arg::I64(envp)]);
    b.drop_top();
    let before_wasm = b.finish();

    let host = new_host();
    for iter in 0..16 {
        let probe = host_with("e.bin");
        let cfg =
            bind_cfg(&[("/bin/before", &before_wasm[..]), ("/bin/after", &after_wasm[..])], 1, &probe);
        // `run_os` asserts that the OS is gone and nothing is left charged to its budget.
        let out = run_os(&host, cfg).await.unwrap_or_else(|e| panic!("iter {iter}: {e}"));
        assert_eq!(out.exit_code, 42, "iter {iter}: premature IdleDeadlock skipped /bin/after");
        assert_eq!(out.stdout, b"EXECSAFE", "iter {iter}: /bin/after read stale data");
    }
}

#[tokio::test]
async fn multi_vcpu_child_exit_bind_flush_with_waiting_parent_never_hits_idle_deadlock() {
    let mut c = WasmProg::new();
    let p_c = c.cstr("/mnt/x.bin");
    let cfd = c.local_i64();
    let cptr = c.local_i64();
    c.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(p_c), Arg::I32(linux::O_RDWR), Arg::I32(0)]);
    c.local_set(cfd);
    c.sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::I64(4096),
            Arg::I32(linux::PROT_READ | linux::PROT_WRITE),
            Arg::I32(linux::MAP_SHARED),
            Arg::WrapLocalI64(cfd),
            Arg::I64(0),
        ],
    );
    c.local_set(cptr);
    c.local_get(cptr);
    c.i64_const(i64::from_le_bytes(*b"EXITSAFE"));
    c.raw(&[0x37, 0x03, 0x00]);
    c.sys("SYS_exit_group", &[Arg::I32(0)]);
    c.drop_top();
    let child_wasm = c.finish();

    let mut p = WasmProg::new();
    let c_exe = p.cstr("/bin/child");
    let c_argv = p.str_vec(&["/bin/child"]);
    let envp = p.str_vec(&["PATH=/bin"]);
    let p_f = p.cstr("/mnt/x.bin");
    let rbuf = p.scratch(16);
    let cpid = p.local_i64();
    let pfd = p.local_i64();
    p.sys("SYS_spawn", &[Arg::I64(c_exe), Arg::I64(c_argv), Arg::I64(envp), Arg::I64(0)]);
    p.local_set(cpid);
    p.sys("SYS_wait4", &[Arg::WrapLocalI64(cpid), Arg::I64(0), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    p.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(p_f), Arg::I32(linux::O_RDONLY), Arg::I32(0)]);
    p.local_set(pfd);
    p.sys("SYS_read", &[Arg::WrapLocalI64(pfd), Arg::I64(rbuf), Arg::I64(8)]);
    p.drop_top();
    p.write_stdout(rbuf, 8);
    p.sys("SYS_exit_group", &[Arg::I32(7)]);
    p.drop_top();
    let parent_wasm = p.finish();

    let host = new_host();
    for iter in 0..16 {
        let probe = host_with("x.bin");
        let cfg =
            bind_cfg(&[("/bin/parent", &parent_wasm[..]), ("/bin/child", &child_wasm[..])], 2, &probe);
        // `run_os` asserts that the OS is gone and nothing is left charged to its budget.
        let out = run_os(&host, cfg).await.unwrap_or_else(|e| panic!("iter {iter}: {e}"));
        assert_eq!(out.exit_code, 7, "iter {iter}: premature IdleDeadlock killed waiting PID 1");
        assert_eq!(out.stdout, b"EXITSAFE");
    }
}
