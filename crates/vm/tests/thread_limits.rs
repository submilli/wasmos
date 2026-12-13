//! End-to-end VM tests for M5-07 thread limits:
//! - Threads counted in per-OS `pids.max` (`/sys/fs/cgroup/pids.{max,current,events}`), ending a
//!   thread bomb cleanly in `-EAGAIN` and recovering once threads exit.
//! - `RLIMIT_NPROC` enforced on `fork`, `SYS_thread_clone`, and `SYS_spawn`, and inherited by
//!   children across `fork`.
//! - Host-configurable fiber stack size (`HostConfig::fiber_stack_size`), charged to
//!   `MemoryBudget` per live fiber and released immediately on thread/process exit.

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use support::{
    Arg, BaseImage, Console, Errno, LeakCheck, OsConfig, TargetHeader, WasmProg,
    decode_i64s, kernel_block, linux, new_host, push_sleb, push_uleb, start_os, strs,
    test_runtime, wasm_config,
};
use wasmos_vm::{
    DEFAULT_FIBER_STACK_SIZE, Host, HostConfig, KernelError, MIN_FIBER_STACK_SIZE,
    OOM_KILLED_EXIT_CODE, OomPolicy, Os, OsOutcome, RunOutput,
};

const THREAD_FLAGS: u64 = linux::CLONE_VM
    | linux::CLONE_FS
    | linux::CLONE_FILES
    | linux::CLONE_SIGHAND
    | linux::CLONE_THREAD
    | linux::CLONE_CHILD_SETTID
    | linux::CLONE_CHILD_CLEARTID;

fn i32_u32(v: u32) -> i32 {
    i32::from_ne_bytes(v.to_ne_bytes())
}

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

/// An OS on `host` configured by `config` whose command is `wasm` at `name`.
fn create_os(host: &Arc<Host>, wasm: &[u8], name: &str, config: OsConfig) -> Os {
    host.create_os(config_for(wasm, name, config))
        .unwrap_or_else(|e| panic!("create_os({name}): {e:?}"))
}

/// `config` with `wasm` installed at `name` as its command.
fn config_for(wasm: &[u8], name: &str, config: OsConfig) -> OsConfig {
    let installed = wasm_config(wasm, &[name], &[], b"");
    OsConfig { rootfs: installed.rootfs, argv: installed.argv, ..config }
}

/// Runs `os` to its end and checks that it released everything ([`assert_clean`]).
fn run_on_os(os: Os) -> RunOutput {
    let host = Arc::clone(os.host());
    test_runtime().block_on(async {
        let handle = os.start().await.unwrap_or_else(|e| panic!("start: {e:?}"));
        let leak = LeakCheck::of(&handle);
        let out = handle.wait().await.unless_faulted().unwrap_or_else(|e| panic!("wait: {e:?}"));
        assert_clean(&host, &leak);
        out
    })
}

fn assert_clean(host: &Host, leak: &LeakCheck) {
    assert_eq!(leak.budget.used(), 0, "memory budget must return to 0");
    assert_eq!(leak.budget.vma_count(), 0, "VMA count must return to 0");
    assert_eq!(host.live_address_spaces(), 0, "hostmem reservations leaked");
}

fn emit_gate_worker(p: &mut WasmProg, gate: i64) {
    let f_futex = p.import_sys("SYS_futex");
    let f_exit = p.import_sys("SYS_exit");
    let mut w = Vec::new();
    w.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // block { loop {
    emit_i64(&mut w, gate);
    w.extend_from_slice(&[0x28, 0x02, 0x00, 0x45, 0x45, 0x0d, 0x01]); // if *gate != 0 { break }
    emit_i64(&mut w, gate);
    emit_i32(&mut w, i32_u32(linux::FUTEX_WAIT));
    emit_i32(&mut w, 0);
    emit_i64(&mut w, 0);
    emit_i64(&mut w, 0);
    emit_i32(&mut w, 0);
    emit_call(&mut w, f_futex);
    w.push(0x1a);
    w.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]); // br 0 } }
    emit_i32(&mut w, 0);
    emit_call(&mut w, f_exit);
    w.push(0x1a);
    let _ = p.add_exported_func("__submilli_thread_start", &[0x7e], &[], &[], w);
}

fn emit_join_ctid(p: &mut WasmProg, ctid: Arg, cur: u32) {
    p.raw(&[0x02, 0x40, 0x03, 0x40]); // block { loop {
    match ctid {
        Arg::I64(addr) => p.i64_const(addr),
        Arg::LocalI64(l) => p.local_get(l),
        _ => panic!("expected i64 ctid arg"),
    }
    p.raw(&[0x28, 0x02, 0x00]);
    p.local_tee(cur);
    p.raw(&[0x45, 0x0d, 0x01]); // if *ctid == 0 { break }
    p.sys(
        "SYS_futex",
        &[ctid, Arg::I32(i32_u32(linux::FUTEX_WAIT)), Arg::LocalI32(cur), Arg::I64(0), Arg::I64(0), Arg::I32(0)],
    );
    p.drop_top();
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);
}

/// Spawns workers (waiting on `gate`) up to `max_attempts` or first failure, records
/// `(succeeded, first_err)`, wakes/joins all workers, optionally spawns a recovery thread and
/// dumps `/sys/fs/cgroup/pids.{max,current,events}` to stderr.
fn build_thread_bomb_wasm(max_attempts: i64, dump_cgroup: bool, do_recovery: bool) -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(16);
    let gate = p.scratch(8);
    let boots = p.scratch(32 * 32);
    let ctids = p.scratch(32 * 8);
    let stacks_base = p.scratch(32 * 4096);
    let io_buf = p.scratch(512);
    let p_max = p.cstr("/sys/fs/cgroup/pids.max");
    let p_cur = p.cstr("/sys/fs/cgroup/pids.current");
    let p_evt = p.cstr("/sys/fs/cgroup/pids.events");
    emit_gate_worker(&mut p, gate);

    let (count, fail_err, ret, sp, boot, ctid) =
        (p.local_i64(), p.local_i64(), p.local_i64(), p.local_i64(), p.local_i64(), p.local_i64());
    p.i64_const(0);
    p.local_set(count);
    p.i64_const(0);
    p.local_set(fail_err);

    p.raw(&[0x02, 0x40, 0x03, 0x40]); // block { loop {
    p.local_get(count);
    p.i64_const(max_attempts);
    p.raw(&[0x59, 0x0d, 0x01]); // if count >= max_attempts { break }

    p.i64_const(stacks_base);
    p.local_get(count);
    p.i64_const(1);
    p.raw(&[0x7c]);
    p.i64_const(4096);
    p.raw(&[0x7e, 0x7c]);
    p.local_set(sp);

    p.i64_const(boots);
    p.local_get(count);
    p.i64_const(32);
    p.raw(&[0x7e, 0x7c]);
    p.local_set(boot);

    p.i64_const(ctids);
    p.local_get(count);
    p.i64_const(8);
    p.raw(&[0x7e, 0x7c]);
    p.local_set(ctid);

    p.sys(
        "SYS_thread_clone",
        &[Arg::U64(THREAD_FLAGS), Arg::LocalI64(sp), Arg::I64(0), Arg::LocalI64(boot), Arg::LocalI64(ctid)],
    );
    p.local_set(ret);
    p.local_get(ret);
    p.i64_const(0);
    p.raw(&[0x53, 0x04, 0x40]); // if ret < 0 { fail_err = ret; break; }
    p.local_get(ret);
    p.local_set(fail_err);
    p.raw(&[0x0c, 0x02, 0x0b]);
    p.local_get(count);
    p.i64_const(1);
    p.raw(&[0x7c]);
    p.local_set(count);
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);

    p.record_local_i64(count);
    p.record_local_i64(fail_err);

    // Record the failed slot's ctid word (must remain 0 after rollback on ENOMEM/EAGAIN).
    let failed_ctid_val = p.local_i64();
    p.i64_const(ctids);
    p.local_get(count);
    p.i64_const(8);
    p.raw(&[0x7e, 0x7c, 0x28, 0x02, 0x00, 0xac]); // i64.extend_i32_s(i32.load(ctids + count*8))
    p.local_set(failed_ctid_val);
    p.record_local_i64(failed_ctid_val);

    // Wake and join all spawned workers.
    p.store_i32_at(gate, 1);
    p.sys(
        "SYS_futex",
        &[Arg::I64(gate), Arg::I32(i32_u32(linux::FUTEX_WAKE)), Arg::I32(1024), Arg::I64(0), Arg::I64(0), Arg::I32(0)],
    );
    p.drop_top();

    let (idx, cur) = (p.local_i64(), p.local_i32());
    p.i64_const(0);
    p.local_set(idx);
    p.raw(&[0x02, 0x40, 0x03, 0x40]);
    p.local_get(idx);
    p.local_get(count);
    p.raw(&[0x59, 0x0d, 0x01]); // if idx >= count { break }
    p.i64_const(ctids);
    p.local_get(idx);
    p.i64_const(8);
    p.raw(&[0x7e, 0x7c]);
    p.local_set(ctid);
    emit_join_ctid(&mut p, Arg::LocalI64(ctid), cur);
    p.local_get(idx);
    p.i64_const(1);
    p.raw(&[0x7c]);
    p.local_set(idx);
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);

    if do_recovery {
        let rec = p.local_i64();
        p.sys(
            "SYS_thread_clone",
            &[Arg::U64(THREAD_FLAGS), Arg::I64(stacks_base.saturating_add(4096)), Arg::I64(0), Arg::I64(boots), Arg::I64(ctids)],
        );
        p.local_set(rec);
        p.record_local_i64(rec);
        emit_join_ctid(&mut p, Arg::I64(ctids), cur);
    }

    if dump_cgroup {
        for path in [p_max, p_cur, p_evt] {
            let fd = p.local_i32();
            p.sys(
                "SYS_openat",
                &[Arg::I32(linux::AT_FDCWD), Arg::I64(path), Arg::I32(linux::O_RDONLY), Arg::I32(0)],
            );
            p.raw(&[0xa7]);
            p.local_set(fd);
            let n = p.local_i64();
            p.sys("SYS_read", &[Arg::LocalI32(fd), Arg::I64(io_buf), Arg::I64(256)]);
            p.local_set(n);
            p.sys("SYS_write", &[Arg::I32(2), Arg::I64(io_buf), Arg::LocalI64(n)]);
            p.drop_top();
            p.sys("SYS_close", &[Arg::LocalI32(fd)]);
            p.drop_top();
        }
    }
    p.finish()
}

#[test]
fn thread_bomb_hits_pids_max_with_eagain_and_recovers_after_exits() {
    let host = Arc::new(
        Host::new(HostConfig {
            fiber_stack_size: 512 << 10,
            ..HostConfig::default()
        }).unwrap_or_else(|e| panic!("Host: {e:?}")),
    );
    let wasm = build_thread_bomb_wasm(24, true, true);
    let config = OsConfig { memory_max: 64 << 20, pids_max: 8, vcpus: 2, ..OsConfig::default() };
    let os = create_os(&host, &wasm, "/bin/thread_bomb", config);
    assert_eq!(os.pids_max(), 8);
    assert_eq!(os.fiber_stack_size(), 512 << 10);

    let out = run_on_os(os);
    assert_eq!(out.outcome, OsOutcome::Exited(0));
    let vals = decode_i64s(&out.stdout);
    assert_eq!(vals.first().copied(), Some(7), "1 main + 7 workers == pids.max (8)");
    assert_eq!(vals.get(1).copied(), Some(Errno::Eagain.to_syscall_ret()));
    assert_eq!(vals.get(2).copied(), Some(0), "failed slot ctid must stay 0");
    assert!(vals.get(3).copied().is_some_and(|tid| tid > 1), "recovery failed: {vals:?}");
    let cgroup_out = String::from_utf8(out.stderr).unwrap_or_default();
    assert_eq!(cgroup_out, "8\n1\nmax 1\n", "pids.max/current/events mismatch: {cgroup_out:?}");
}

#[test]
fn rlimit_nproc_enforced_on_fork_thread_clone_and_spawn_and_inherited() {
    let mut p = WasmProg::new()
        .with_mem_pages(6)
        .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
        .with_kernel_block();
    let f_fork = p.import_sys("SYS_fork");
    let f_exit = p.import_sys("SYS_exit");
    let mut exit_body = Vec::new();
    emit_i32(&mut exit_body, 0);
    emit_call(&mut exit_body, f_exit);
    exit_body.push(0x1a);
    let _ = p.add_exported_func("__submilli_thread_start", &[0x7e], &[], &[], exit_body);

    let (lim_buf, old_buf, boot, stack_buf) = (p.scratch(16), p.scratch(16), p.scratch(32), p.scratch(4096));
    let (wstatus, pipe_fds, c_out) = (p.scratch(8), p.scratch(8), p.scratch(16));
    let spawn_path = p.cstr("/bin/missing_child");
    let (argv_ptr, envp_ptr, fork_res) = (p.scratch(16), p.scratch(8), p.local_i64());
    let mut call_f = vec![0x10];
    push_uleb(&mut call_f, u64::from(f_fork));
    let tc_args = [
        Arg::U64(THREAD_FLAGS),
        Arg::I64(stack_buf.saturating_add(4096)),
        Arg::I64(0),
        Arg::I64(boot),
        Arg::I64(0),
    ];

    // Rewind dispatch at entry: read fork_result and run child or parent continuation.
    p.raw(&[0x23, 0x00, 0x28, 0x02, 0x00]);
    p.i32_const(i32::try_from(kernel_block::STATE_REWINDING).unwrap_or(2));
    p.raw(&[0x46, 0x04, 0x40, 0x23, 0x00, 0x29, 0x03]);
    let mut off = Vec::new();
    push_uleb(&mut off, kernel_block::FORK_RESULT_OFFSET);
    p.raw(&off);
    p.local_set(fork_res);
    p.raw(&[0x23, 0x00]);
    p.i32_const(0);
    p.raw(&[0x36, 0x02, 0x00]);

    // Child (fork_res == 0): both fork and thread_clone fail -EAGAIN at inherited RLIMIT_NPROC=2.
    p.local_get(fork_res);
    p.raw(&[0x50, 0x04, 0x40]);
    let (cf, ct, p_wr) = (p.local_i64(), p.local_i64(), p.local_i32());
    p.raw(&call_f);
    p.local_set(cf);
    p.sys("SYS_thread_clone", &tc_args);
    p.local_set(ct);
    p.i64_const(c_out);
    p.local_get(cf);
    p.raw(&[0x37, 0x03, 0x00]);
    p.i64_const(c_out.saturating_add(8));
    p.local_get(ct);
    p.raw(&[0x37, 0x03, 0x00]);
    p.i64_const(pipe_fds.saturating_add(4));
    p.raw(&[0x28, 0x02, 0x00]);
    p.local_set(p_wr);
    p.sys("SYS_write", &[Arg::LocalI32(p_wr), Arg::I64(c_out), Arg::I64(16)]);
    p.drop_top();
    p.exit_group(0);
    p.raw(&[0x0b]);

    // Parent rewind: reap child, forward its 2 results to stdout, then verify thread_clone succeeds.
    p.sys("SYS_wait4", &[Arg::WrapLocalI64(fork_res), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    let p_rd = p.local_i32();
    p.i64_const(pipe_fds);
    p.raw(&[0x28, 0x02, 0x00]);
    p.local_set(p_rd);
    p.sys("SYS_read", &[Arg::LocalI32(p_rd), Arg::I64(c_out), Arg::I64(16)]);
    p.drop_top();
    p.write_stdout(c_out, 16);
    let _ = p.record_sys("SYS_thread_clone", &tc_args);
    p.exit_group(0);
    p.raw(&[0x0b]);

    // Initial run: RLIMIT_NPROC = {0, 4} -> fork, thread_clone, and spawn all fail -EAGAIN.
    p.store_i64_at(argv_ptr, spawn_path);
    p.store_i64_at(argv_ptr.saturating_add(8), 0);
    p.store_i64_at(envp_ptr, 0);
    p.sys("SYS_pipe2", &[Arg::I64(pipe_fds), Arg::I32(0)]);
    p.drop_top();
    p.store_i64_at(lim_buf, 0);
    p.store_i64_at(lim_buf.saturating_add(8), 4);
    p.sys(
        "SYS_prlimit64",
        &[Arg::I32(0), Arg::I32(linux::RLIMIT_NPROC), Arg::I64(lim_buf), Arg::I64(old_buf)],
    );
    p.drop_top();
    let r_fork0 = p.local_i64();
    p.raw(&call_f);
    p.local_set(r_fork0);
    p.record_local_i64(r_fork0);
    let _ = p.record_sys("SYS_thread_clone", &tc_args);
    let _ = p.record_sys(
        "SYS_spawn",
        &[Arg::I64(spawn_path), Arg::I64(argv_ptr), Arg::I64(envp_ptr), Arg::I64(0)],
    );

    // Raise RLIMIT_NPROC = {2, 4} and fork once (child inherits {2, 4}).
    p.store_i64_at(lim_buf, 2);
    p.store_i64_at(lim_buf.saturating_add(8), 4);
    p.sys("SYS_prlimit64", &[Arg::I32(0), Arg::I32(linux::RLIMIT_NPROC), Arg::I64(lim_buf), Arg::I64(0)]);
    p.drop_top();
    p.raw(&call_f);
    p.drop_top();
    p.raw(&[0x0f]);

    let config = OsConfig { memory_max: 64 << 20, pids_max: 32, ..OsConfig::default() };
    let out = run_on_os(create_os(&new_host(), &p.finish_raw(), "/bin/nproc_test", config));
    assert_eq!(out.outcome, OsOutcome::Exited(0));
    let vals = decode_i64s(&out.stdout);
    let eagain = Errno::Eagain.to_syscall_ret();
    assert_eq!(vals.get(..5), Some(&[eagain, eagain, eagain, eagain, eagain][..]), "{vals:?}");
    assert!(vals.get(5).copied().is_some_and(|tid| tid > 1), "{vals:?}");
}

#[test]
fn host_fiber_stack_setting_is_validated_charged_and_released() {
    assert!(Host::new(HostConfig { fiber_stack_size: 0, ..HostConfig::default() }).is_err());
    assert!(Host::new(HostConfig {
        fiber_stack_size: MIN_FIBER_STACK_SIZE.saturating_sub(1),
        ..HostConfig::default()
    }).is_err());
    assert!(Host::new(HostConfig {
        fiber_stack_size: MIN_FIBER_STACK_SIZE.saturating_add(4096),
        ..HostConfig::default()
    }).is_err());
    let tiny = WasmProg::new().with_mem_pages(2).finish();
    let zero_pids = OsConfig { memory_max: 16 << 20, pids_max: 0, ..OsConfig::default() };
    assert!(matches!(
        new_host().create_os(config_for(&tiny, "/bin/t", zero_pids)),
        Err(KernelError::InvalidConfig(_))
    ));

    // 1. Live budget inspection: default Host uses DEFAULT_FIBER_STACK_SIZE; explicit 2 MiB Host
    //    charges >= 8 MiB for 4 live fibers and releases every byte once they exit.
    let default_host = Host::new(HostConfig::default()).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(default_host.fiber_stack_size(), DEFAULT_FIBER_STACK_SIZE);
    // The Wasm stack outlasts any C stack a runtime sizes its depth checks by (arch.md §9.5):
    // sixteen times Linux's 8 MiB `RLIMIT_STACK`.
    assert!(default_host.max_wasm_stack() >= 16 * (8 << 20));
    let fiber_sz = 2 << 20;
    let host = Arc::new(Host::new(HostConfig {
        fiber_stack_size: fiber_sz,
        ..HostConfig::default()
    }).unwrap_or_else(|e| panic!("{e:?}")));
    assert_eq!(host.fiber_stack_size(), fiber_sz);
    let mut p = WasmProg::new().with_mem_pages(8);
    let (gate, boots, stacks, tty_buf) = (p.scratch(8), p.scratch(4 * 32), p.scratch(4 * 4096), p.scratch(8));
    emit_gate_worker(&mut p, gate);
    for i in 0..3_i64 {
        let sp = stacks.saturating_add(i.saturating_add(1).saturating_mul(4096));
        let b = boots.saturating_add(i.saturating_mul(32));
        p.sys("SYS_thread_clone", &[Arg::U64(THREAD_FLAGS), Arg::I64(sp), Arg::I64(0), Arg::I64(b), Arg::I64(0)]);
        p.drop_top();
    }
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(tty_buf), Arg::I64(2)]);
    p.drop_top();
    p.store_i32_at(gate, 1);
    p.sys(
        "SYS_futex",
        &[Arg::I64(gate), Arg::I32(i32_u32(linux::FUTEX_WAKE)), Arg::I32(16), Arg::I64(0), Arg::I64(0), Arg::I32(0)],
    );
    p.drop_top();
    let mut base = BaseImage::new();
    base.insert_file("/bin/fiber_obs", 0o755, p.finish());
    let (in_tx, in_rx) = wasmos_vm::console_input();
    let cfg = OsConfig {
        rootfs: base,
        argv: strs(&["/bin/fiber_obs"]),
        memory_max: 64 << 20,
        console: Console { tty: true, raw: true, input: Some(in_rx), ..Console::default() },
        ..OsConfig::default()
    };
    let (observed_peak, leak) = test_runtime().block_on(async {
        let handle = start_os(&host, cfg).await;
        let leak = LeakCheck::of(&handle);
        let os = Arc::clone(handle.os());
        let obs = tokio::spawn(async move {
            loop {
                if os.lock_kernel().ok().map_or(0, |k| k.threads.len()) == 4 {
                    let used = os.budget().used();
                    let _ = in_tx.try_write(b"x\n");
                    in_tx.close();
                    return used;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });
        let out = handle.wait().await.unless_faulted().unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(out.outcome, OsOutcome::Exited(0));
        (obs.await.unwrap_or_else(|e| panic!("obs: {e}")), leak)
    });
    let expected_min = u64::try_from(fiber_sz).unwrap_or(0).saturating_mul(4);
    assert!(observed_peak >= expected_min, "4 live fibers: {observed_peak} < {expected_min}");
    assert_clean(&host, &leak);

    // 2. OomPolicy::Fail: fiber stack charge bounds thread bomb with -ENOMEM, rolls back ctid, and recovers.
    let fail = OsConfig { memory_max: 9 << 20, oom_policy: OomPolicy::Fail, ..OsConfig::default() };
    let fail_os = create_os(&host, &build_thread_bomb_wasm(16, false, true), "/bin/fiber_fail", fail);
    let out_fail = run_on_os(fail_os);
    assert_eq!(out_fail.outcome, OsOutcome::Exited(0));
    let fvals = decode_i64s(&out_fail.stdout);
    assert!(fvals.first().copied().is_some_and(|n| (1..=3).contains(&n)), "count: {fvals:?}");
    assert_eq!(fvals.get(1).copied(), Some(Errno::Enomem.to_syscall_ret()));
    assert_eq!(fvals.get(2).copied(), Some(0), "failed ctid must be rolled back to 0");
    assert!(fvals.get(3).copied().is_some_and(|tid| tid > 1), "recovery failed: {fvals:?}");

    // 3. Default OomPolicy::KillOs: exceeding memory.max on fiber stack charge triggers OomKilled.
    let kill = OsConfig { memory_max: 9 << 20, ..OsConfig::default() };
    let kill_os = create_os(&host, &build_thread_bomb_wasm(16, false, false), "/bin/fiber_kill", kill);
    let out_kill = run_on_os(kill_os);
    assert_eq!(out_kill.exit_code, OOM_KILLED_EXIT_CODE);
    match &out_kill.outcome {
        OsOutcome::OomKilled(diag) => {
            assert_eq!(diag.operation, "thread_clone");
            assert_eq!(diag.requested_bytes, u64::try_from(fiber_sz).unwrap_or(0));
        }
        other => panic!("expected OomKilled from thread_clone fiber charge, got {other:?}"),
    }
}
