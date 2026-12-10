//! M2-06 integration tests & CI guards: single per-`Host` epoch ticker, configurable per-`Os`
//! time slices, tight-loop preemption within one slice, multi-OS sharing, public `HostYieldHook`,
//! and architecture guards (`docs/arch.md` §4.2, §4.5, §13.1; `docs/arch-plan.md` M2-06).

#![allow(clippy::panic)]

mod support;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use support::{Arg, BaseImage, Errno, OsConfig, WasmProg, decode_i64s, run_os, wasm_config};
use wasmos_vm::{
    DEFAULT_EPOCH_TICK_INTERVAL, DEFAULT_MODULE_CACHE_BYTES, DEFAULT_SLICE_TICKS,
    DEFAULT_TASK_SIZE, GuestFault, Host, HostYieldHook, KernelError, MAX_SLICE_TICKS,
    duration_to_slice_ticks,
};

/// Zero-syscall, call-free infinite tight loop: `(loop (br 0))`.
fn build_infinite_tight_loop_mod() -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(1);
    p.raw(&[0x03, 0x40, 0x0c, 0x00, 0x0b]); // loop { br 0 }
    p.finish()
}

/// Parent spawns `/bin/spinner` (an infinite tight loop), yields `rounds` times while recording
/// `CLOCK_MONOTONIC` timestamps around each yield (each yield gives the spinner one full slice on
/// a 1-vCPU OS), then `SIGKILL`s and `wait4`s the spinner and writes all timestamps + wait status
/// to stdout as little-endian `i64`s.
fn build_preemption_probe_mod(rounds: usize) -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    let ts_buf = p.scratch(16);
    let out_slots = rounds.saturating_add(2);
    let out_bytes = out_slots.saturating_mul(8);
    let out_buf = p.scratch(out_bytes);
    let wstatus = p.scratch(8);
    let child_exe = p.cstr("/bin/spinner");
    let child_argv = p.str_vec(&["/bin/spinner"]);
    let empty_env = p.str_vec(&[]);
    let cpid = p.local_i64();
    let ws_val = p.local_i64();

    let _ = p.import_sys("SYS_spawn");
    let _ = p.import_sys("SYS_sched_yield");
    let _ = p.import_sys("SYS_clock_gettime");
    let _ = p.import_sys("SYS_kill");
    let _ = p.import_sys("SYS_wait4");

    // cpid = SYS_spawn("/bin/spinner", argv, env, 0)
    p.sys(
        "SYS_spawn",
        &[
            Arg::I64(child_exe),
            Arg::I64(child_argv),
            Arg::I64(empty_env),
            Arg::I64(0),
        ],
    );
    p.local_set(cpid);

    // Helper: read CLOCK_MONOTONIC (clockid = 1) into `out_buf + slot * 8` in nanoseconds.
    let record_mono_ns = |prog: &mut WasmProg, slot: usize| {
        prog.sys("SYS_clock_gettime", &[Arg::I32(1), Arg::I64(ts_buf)]);
        prog.raw(&[0x1a]); // drop
        // ns = sec * 1_000_000_000 + nsec
        let sec = prog.local_i64();
        let nsec = prog.local_i64();
        prog.i64_const(ts_buf);
        prog.raw(&[0x29, 0x03, 0x00]); // i64.load align=3 offset=0
        prog.local_set(sec);
        prog.i64_const(ts_buf.saturating_add(8));
        prog.raw(&[0x29, 0x03, 0x00]); // i64.load align=3 offset=0
        prog.local_set(nsec);

        let slot_off = i64::try_from(slot.saturating_mul(8)).unwrap_or(0);
        let dst = out_buf.saturating_add(slot_off);
        prog.i64_const(dst);
        prog.local_get(sec);
        prog.i64_const(1_000_000_000);
        prog.raw(&[0x7e]); // i64.mul
        prog.local_get(nsec);
        prog.raw(&[0x7c]); // i64.add
        prog.raw(&[0x37, 0x03, 0x00]); // i64.store align=3 offset=0
    };

    record_mono_ns(&mut p, 0);
    for idx in 1..=rounds {
        p.sys("SYS_sched_yield", &[]);
        p.raw(&[0x1a]); // drop
        record_mono_ns(&mut p, idx);
    }

    // Kill infinite-loop spinner with SIGKILL (9) and reap it.
    p.sys("SYS_kill", &[Arg::WrapLocalI64(cpid), Arg::I32(9)]);
    p.raw(&[0x1a]); // drop
    p.sys(
        "SYS_wait4",
        &[
            Arg::WrapLocalI64(cpid),
            Arg::I64(wstatus),
            Arg::I32(0),
            Arg::I64(0),
        ],
    );
    p.raw(&[0x1a]); // drop

    p.i64_const(wstatus);
    p.raw(&[0x28, 0x02, 0x00, 0xac]); // i32.load; i64.extend_i32_s
    p.local_set(ws_val);
    let ws_off = i64::try_from(rounds.saturating_add(1).saturating_mul(8)).unwrap_or(0);
    p.store_local_i64_at(out_buf.saturating_add(ws_off), ws_val);

    let out_len = i64::try_from(out_bytes).unwrap_or(0);
    p.write_stdout(out_buf, out_len);
    p.finish()
}

/// A 64 MiB OS that runs `/bin/<main>` (`main_wasm`) with `/bin/spinner` (`spinner`) beside it.
/// The spinner is compiled here, into `host`'s cache, so that no run spends slices compiling it:
/// these tests measure slices.
fn spinner_config(
    host: &Host,
    main: &str,
    main_wasm: &[u8],
    spinner: &[u8],
    vcpus: usize,
    slice_ticks: u64,
) -> OsConfig {
    host.compile(spinner).unwrap_or_else(|e| panic!("compile spinner: {e:?}"));
    let exe = format!("/bin/{main}");
    let mut rootfs = BaseImage::new();
    rootfs.insert_file("/bin/spinner", 0o755, spinner.to_vec());
    rootfs.insert_file(&exe, 0o755, main_wasm.to_vec());
    OsConfig {
        rootfs,
        argv: vec![exe],
        memory_max: 64 << 20,
        vcpus,
        slice_ticks,
        ..OsConfig::default()
    }
}

fn make_host(tick_interval: Duration, workers: usize) -> Arc<Host> {
    Arc::new(
        Host::with_epoch_tick_interval(
            None,
            DEFAULT_MODULE_CACHE_BYTES,
            DEFAULT_TASK_SIZE,
            workers,
            tick_interval,
        )
        .unwrap_or_else(|e| panic!("Host::with_epoch_tick_interval failed: {e:?}")),
    )
}

#[tokio::test]
async fn tight_loop_cannot_hold_vcpu_beyond_one_slice() {
    let tick = Duration::from_millis(4);
    let slice_ticks = 2_u64; // 8ms nominal slice
    let host = make_host(tick, 2);

    let spinner = build_infinite_tight_loop_mod();
    let probe = build_preemption_probe_mod(5);
    let os = host
        .create_os(spinner_config(&host, "probe", &probe, &spinner, 1, slice_ticks))
        .unwrap_or_else(|e| panic!("create_os: {e:?}"));
    assert_eq!(os.slice_ticks(), slice_ticks);
    assert_eq!(os.slice_duration(), Duration::from_millis(8));

    let t0 = Instant::now();
    let out = os
        .run()
        .await
        .unwrap_or_else(|e| panic!("run probe failed: {e:?}"));
    let wall = t0.elapsed();

    assert_eq!(out.exit_code, 0, "probe exited non-zero: {:?}", out.crashes);
    let vals = decode_i64s(&out.stdout);
    assert_eq!(vals.len(), 7, "expected 6 timestamps + wait status");
    let wait_status = vals.last().copied().unwrap_or(-1);
    assert_eq!(wait_status, 9, "spinner must be terminated by SIGKILL (9)");

    // All 5 rounds (5 slices of 8ms = 40ms nominal) must finish promptly without starvation,
    // and no single round may hold the vCPU far past one slice.
    assert!(
        wall < Duration::from_secs(2),
        "tight loop starved 1-vCPU OS for {wall:?}"
    );
    let ts_start = vals.first().copied().unwrap_or(0);
    let ts_end = vals.get(5).copied().unwrap_or(0);
    let total_ns = ts_end.saturating_sub(ts_start);
    assert!(
        total_ns >= 15_000_000,
        "expected spinner to hold ~5 slices (~40ms nominal), measured {}ms",
        total_ns / 1_000_000
    );
    for idx in 1..=5_usize {
        let gap_ns = vals
            .get(idx)
            .copied()
            .unwrap_or(0)
            .saturating_sub(vals.get(idx.saturating_sub(1)).copied().unwrap_or(0));
        assert!(
            gap_ns < 500_000_000,
            "round {idx} gap {}ms exceeded bounded slice preemption",
            gap_ns / 1_000_000
        );
    }
}

#[tokio::test]
async fn pid1_exit_interrupts_long_slice_spinner_on_sibling_vcpu_immediately() {
    // Configure a 2-second slice (1000 ticks * 2ms) on a 2-vCPU OS: PID 1 spawns an infinite-loop
    // child that immediately occupies vCPU #2, yields briefly, then exits. `bump_epoch_for_shutdown`
    // must advance past the full slice so teardown finishes immediately rather than waiting 2s.
    let host = make_host(Duration::from_millis(2), 4);
    let mut p = WasmProg::new().with_mem_pages(2);
    let child_exe = p.cstr("/bin/spinner");
    let child_argv = p.str_vec(&["/bin/spinner"]);
    let empty_env = p.str_vec(&[]);
    let ts = p.data(&[0_u8; 16]);
    let _ = p.import_sys("SYS_spawn");
    let _ = p.import_sys("SYS_nanosleep");
    p.sys(
        "SYS_spawn",
        &[
            Arg::I64(child_exe),
            Arg::I64(child_argv),
            Arg::I64(empty_env),
            Arg::I64(0),
        ],
    );
    p.raw(&[0x1a]);
    // Sleep 20ms so the child is actively spinning inside its 2-second slice on vCPU #2.
    p.i64_const(ts.saturating_add(8));
    p.i64_const(20_000_000);
    p.raw(&[0x37, 0x03, 0x00]);
    p.sys("SYS_nanosleep", &[Arg::I64(ts), Arg::I64(0)]);
    p.raw(&[0x1a]);
    let parent = p.finish();

    let spinner = build_infinite_tight_loop_mod();
    let cfg = spinner_config(&host, "parent", &parent, &spinner, 2, 1_000);
    let t0 = Instant::now();
    let out = run_os(&host, cfg)
        .await
        .unwrap_or_else(|e| panic!("run parent failed: {e:?}"));
    let wall = t0.elapsed();
    assert_eq!(out.exit_code, 0);
    assert!(
        wall < Duration::from_millis(750),
        "PID 1 exit waited {wall:?} instead of breaking sibling vCPU out of 2s slice immediately"
    );
}

#[tokio::test]
async fn configurable_slice_ticks_scales_tight_loop_slice_length() {
    let tick = Duration::from_millis(5);
    let host = make_host(tick, 2);
    let spinner = build_infinite_tight_loop_mod();
    let probe = build_preemption_probe_mod(4);

    // Run 1: 1-tick slices (5ms nominal each -> ~20ms total for 4 rounds).
    let short_cfg = spinner_config(&host, "probe", &probe, &spinner, 1, 1);
    let ep_short_0 = host.current_epoch();
    let short_out = run_os(&host, short_cfg)
        .await
        .unwrap_or_else(|e| panic!("short run failed: {e:?}"));
    let ep_short_delta = host.current_epoch().saturating_sub(ep_short_0);
    assert_eq!(short_out.exit_code, 0);
    let short_vals = decode_i64s(&short_out.stdout);
    assert_eq!(short_vals.last().copied(), Some(9));
    let short_ns = short_vals
        .get(4)
        .copied()
        .unwrap_or(0)
        .saturating_sub(short_vals.first().copied().unwrap_or(0));

    // Run 2: 6-tick slices (30ms nominal each -> ~120ms total for 4 rounds).
    let long_cfg = spinner_config(&host, "probe", &probe, &spinner, 1, 6);
    let ep_long_0 = host.current_epoch();
    let long_out = run_os(&host, long_cfg)
        .await
        .unwrap_or_else(|e| panic!("long run failed: {e:?}"));
    let ep_long_delta = host.current_epoch().saturating_sub(ep_long_0);
    assert_eq!(long_out.exit_code, 0);
    let long_vals = decode_i64s(&long_out.stdout);
    assert_eq!(long_vals.last().copied(), Some(9));
    let long_ns = long_vals
        .get(4)
        .copied()
        .unwrap_or(0)
        .saturating_sub(long_vals.first().copied().unwrap_or(0));

    // 4 rounds at 6 ticks/slice must burn at least 4*5 = 20 epoch ticks (vs ~4 for 1-tick slices),
    // and wall duration must scale noticeably.
    assert!(
        ep_long_delta >= 20,
        "expected >= 20 epoch ticks for 4x 6-tick slices, got {ep_long_delta}"
    );
    assert!(
        ep_long_delta > ep_short_delta.saturating_mul(2),
        "6-tick slices ({ep_long_delta} ticks) must exceed 2x 1-tick slices ({ep_short_delta} ticks)"
    );
    assert!(
        long_ns > short_ns.saturating_mul(2),
        "6-tick slices ({}ms) must take >2x 1-tick slices ({}ms)",
        long_ns / 1_000_000,
        short_ns / 1_000_000
    );
}

#[tokio::test]
async fn two_oses_share_one_host_ticker_with_independent_slices_and_yield_hook() {
    let tick = Duration::from_millis(5);
    let host = make_host(tick, 4);
    assert_eq!(host.active_epoch_runs(), 0);
    assert_eq!(host.epoch_ticker_ticks(), 0);

    let spinner = build_infinite_tight_loop_mod();
    let probe = build_preemption_probe_mod(3);

    let slice_of = |d: Duration| duration_to_slice_ticks(d, host.epoch_tick_interval());
    let os_a = host
        .create_os(spinner_config(&host, "probe", &probe, &spinner, 1, slice_of(Duration::from_millis(5))))
        .unwrap_or_else(|e| panic!("create_os a: {e:?}"));
    let os_b = host
        .create_os(spinner_config(&host, "probe", &probe, &spinner, 1, slice_of(Duration::from_millis(25))))
        .unwrap_or_else(|e| panic!("create_os b: {e:?}"));
    assert_eq!(os_a.slice_ticks(), 1);
    assert_eq!(os_b.slice_ticks(), 5);
    assert_eq!(os_a.slice_duration(), Duration::from_millis(5));
    assert_eq!(os_b.slice_duration(), Duration::from_millis(25));

    let mut host_hook = HostYieldHook::new(Arc::clone(&host), 2);
    let t0 = Instant::now();
    let (res_a, res_b, hook_yielded) = tokio::join!(
        os_a.run(),
        os_b.run(),
        async {
            let mut yielded = false;
            let deadline = Instant::now() + Duration::from_secs(2);
            while !yielded && Instant::now() < deadline {
                yielded = host_hook.maybe_yield_async().await;
                if !yielded {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            }
            yielded
        }
    );
    let elapsed = t0.elapsed();

    let out_a = res_a.unwrap_or_else(|e| panic!("os_a failed: {e:?}"));
    let out_b = res_b.unwrap_or_else(|e| panic!("os_b failed: {e:?}"));
    assert_eq!(out_a.exit_code, 0);
    assert_eq!(out_b.exit_code, 0);
    assert!(hook_yielded, "HostYieldHook must observe shared Host ticker");

    // Ticker count must reflect a single 5ms ticker, not doubled across 2 concurrent OSes.
    let ticks = host.epoch_ticker_ticks();
    let max_expected_single_ticker =
        u64::try_from(elapsed.as_millis() / 5).unwrap_or(u64::MAX).saturating_add(6);
    assert!(
        ticks >= 5 && ticks <= max_expected_single_ticker,
        "expected single 5ms Host ticker count in 5..={max_expected_single_ticker} over {elapsed:?}, got {ticks}"
    );

    // Once both OSes exit, the shared Host ticker parks with zero ticks.
    assert_eq!(host.active_epoch_runs(), 0);
    tokio::time::sleep(Duration::from_millis(10)).await;
    let settled = host.epoch_ticker_ticks();
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert_eq!(host.epoch_ticker_ticks(), settled);
}

#[tokio::test]
async fn invalid_tick_interval_and_slice_lengths_fail_with_einval() {
    assert_eq!(DEFAULT_EPOCH_TICK_INTERVAL, Duration::from_millis(2));
    assert_eq!(DEFAULT_SLICE_TICKS, 1);

    match Host::with_epoch_tick_interval(
        None,
        DEFAULT_MODULE_CACHE_BYTES,
        DEFAULT_TASK_SIZE,
        2,
        Duration::ZERO,
    ) {
        Err(KernelError::Guest(GuestFault::InvalidBinary { errno, .. })) => {
            assert_eq!(errno, Errno::Einval);
        }
        Ok(_) => panic!("zero tick interval must fail with EINVAL"),
        Err(other) => panic!("unexpected error for zero tick interval: {other:?}"),
    }

    let host = make_host(Duration::from_millis(2), 2);
    let probe = build_infinite_tight_loop_mod();

    for bad_slice in [
        0,
        MAX_SLICE_TICKS.saturating_add(1),
        duration_to_slice_ticks(Duration::ZERO, host.epoch_tick_interval()),
    ] {
        let cfg = OsConfig {
            memory_max: 16 << 20,
            slice_ticks: bad_slice,
            ..wasm_config(&probe, &["/bin/app"], &[], b"")
        };
        match host.create_os(cfg) {
            Err(KernelError::Guest(GuestFault::InvalidBinary { errno, .. })) => {
                assert_eq!(errno, Errno::Einval);
            }
            Ok(_) => panic!("expected EINVAL for invalid slice length {bad_slice}"),
            Err(other) => panic!("expected EINVAL for invalid slice length, got {other:?}"),
        }
    }
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| panic!("locate workspace root"))
        .to_path_buf()
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()));
    for entry in entries {
        let entry = entry.unwrap_or_else(|e| panic!("dir entry: {e}"));
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn ci_guard_single_host_epoch_ticker_and_configurable_slices() {
    let root = workspace_root();
    let mut vm_files = Vec::new();
    collect_rs_files(&root.join("crates/vm/src"), &mut vm_files);
    vm_files.sort();

    let mut ticker_spawns = 0_usize;
    for file in vm_files {
        let rel = file
            .strip_prefix(&root)
            .unwrap_or(&file)
            .to_string_lossy()
            .replace('\\', "/");
        if rel == "crates/vm/src/epoch_tests.rs" {
            continue;
        }
        let raw = fs::read_to_string(&file).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        for (idx, line) in raw.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if code.contains("\"wasmos-epoch\"") {
                assert_eq!(
                    rel, "crates/vm/src/epoch.rs",
                    "{rel}:{} spawns an epoch ticker outside crates/vm/src/epoch.rs (M2-06)",
                    idx.saturating_add(1)
                );
                ticker_spawns = ticker_spawns.saturating_add(1);
            }
            if rel != "crates/vm/src/epoch.rs" {
                assert!(
                    !code.contains(".increment_epoch("),
                    "{rel}:{} calls raw `.increment_epoch(` outside crates/vm/src/epoch.rs (M2-06)",
                    idx.saturating_add(1)
                );
            }
            for hardcoded in [
                "set_epoch_deadline(1)",
                "epoch_deadline_release_task_fiber(1)",
            ] {
                assert!(
                    !code.contains(hardcoded),
                    "{rel}:{} hardcodes `{hardcoded}` instead of using configurable `os.slice_ticks()` (M2-06)",
                    idx.saturating_add(1)
                );
            }
        }
    }
    assert_eq!(
        ticker_spawns, 1,
        "expected exactly 1 Host epoch ticker spawn site in crates/vm/src/epoch.rs"
    );
}
