//! M1-12 leak gate (`docs/arch.md` §3.1, §3.3, §3.7, §7.1, §7.3; `docs/arch-plan.md` M1-12):
//!
//! Runs 100,000 sequential `fork` + `execve` + `wait4` cycles inside a single `Os` (200,000
//! `wasmtime::Store` and `hostmem::Reservation` lifecycles, plus 100,000 committed anonymous
//! `mmap` allocations torn down on child exit) and verifies that:
//! - Host process RSS (`wasmos_hostmem::host_rss_bytes`) stays flat after warm-up.
//! - Live `Store` count, Wasm `Instance` count, `hostmem` reservations/committed bytes,
//!   `MemoryBudget` bytes/VMA counts, and kernel tables stay strictly constant across every
//!   checkpoint after warm-up and return to zero when PID 1 exits.
//!
//! A fast 200-cycle smoke test runs in every `cargo test`; the full 100,000-cycle gate is run in
//! `--release` by CI:
//!
//! ```sh
//! cargo test --release -p wasmos-vm --test leak_gate -- --ignored --nocapture
//! ```

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use support::{
    Arg, BaseImage, DYN_BASE, DynMod, NetworkConfig, PAGE_SIZE, TargetHeader, VmInputEvent,
    VmRunConfig, WasmOs, WasmProg, WinSize, kernel_block, linux, push_uleb,
};
use tokio::sync::mpsc;
use wasmos_hostmem::host_rss_bytes;

const STATIC_CHILD_EXIT: i32 = 42;
const DYN_CHILD_EXIT: i32 = 43;
const RW: i32 = linux::PROT_READ | linux::PROT_WRITE;
const ANON: i32 = linux::MAP_PRIVATE | linux::MAP_ANONYMOUS;

/// Maximum allowed host RSS growth above the post-warm-up baseline across 90,000 post-warm-up
/// fork-and-exec cycles (8 MiB ≈ 93 bytes/cycle worst-case bound, tolerating host allocator
/// slab/page jitter while catching any real per-process leak).
const MAX_RSS_DRIFT_BYTES: u64 = 8 << 20;

/// Builds `/bin/leak_child`: maps one 64 KiB RW anonymous page, faults it in with a write, and
/// exits with [`STATIC_CHILD_EXIT`] without unmapping so exit teardown reclaims it.
fn build_static_child_wasm() -> Vec<u8> {
    let mut c = WasmProg::new().with_mem_pages(2);
    let mapped = c.local_i64();
    c.sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::U64(PAGE_SIZE),
            Arg::I32(RW),
            Arg::I32(ANON),
            Arg::I32(-1),
            Arg::I64(0),
        ],
    );
    c.local_tee(mapped);
    c.u64_const(DYN_BASE);
    c.raw(&[0x54, 0x04, 0x40]); // if mapped < DYN_BASE (unsigned)
    c.exit_group(95);
    c.raw(&[0x0b]);

    // Write a non-zero word into the mapped page to commit a physical host page.
    c.local_get(mapped);
    c.i64_const(0x5A5A_1234_5678_9ABC);
    c.raw(&[0x37, 0x03, 0x00]); // i64.store align=8 offset=0
    c.exit_group(STATIC_CHILD_EXIT);
    c.finish_raw()
}

/// Builds a 2-module `dylink.0` child (`/bin/leak_child_dyn` + `/lib/libleak.so`) so the leak
/// gate exercises dynamic linking, multi-instance Stores, and `DynamicProcessVm` teardown.
fn build_dyn_child_wasms() -> (Vec<u8>, Vec<u8>) {
    let mut lib = DynMod::default();
    let ty_ret_i32 = lib.add_ty(&[], &[0x7f]);
    lib.add_fn(
        ty_ret_i32,
        &[],
        "leak_child_status",
        vec![0x41, u8::try_from(DYN_CHILD_EXIT).unwrap_or(43)],
    );

    let mut pie = DynMod {
        needed: vec!["libleak.so"],
        ..DynMod::default()
    };
    let f_exit = pie.import_sys("SYS_exit_group");
    let ty_status = pie.add_ty(&[], &[0x7f]);
    let f_status = pie.import_fn("env", "leak_child_status", ty_status);
    let ty_start = pie.add_ty(&[], &[]);
    let mut body = Vec::new();
    body.push(0x10);
    push_uleb(&mut body, u64::from(f_status));
    body.push(0x10);
    push_uleb(&mut body, u64::from(f_exit));
    body.push(0x1a); // drop
    pie.add_fn(ty_start, &[], "_start", body);
    (pie.encode(), lib.encode())
}

/// Builds `/bin/leak_driver`: runs `total_cycles` sequential `fork` -> `execve` (alternating
/// static `/bin/leak_child` and dynamic `/bin/leak_child_dyn`) -> `wait4` cycles, pausing at each
/// multiple of `sample_interval` for the host observer to sample quiescent RSS and invariants.
fn build_driver_wasm(total_cycles: i64, sample_interval: i64) -> Vec<u8> {
    let mut p = WasmProg::new()
        .with_mem_pages(4)
        .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
        .with_kernel_block();

    let iter_slot = p.scratch(8);
    let wstatus = p.scratch(8);
    let ack_buf = p.scratch(8);
    let dot_buf = p.data(b".");
    let static_exe = p.cstr("/bin/leak_child");
    let static_argv = p.str_vec(&["/bin/leak_child"]);
    let dyn_exe = p.cstr("/bin/leak_child_dyn");
    let dyn_argv = p.str_vec(&["/bin/leak_child_dyn"]);
    let child_envp = p.str_vec(&["LEAK_GATE=1"]);

    let f_fork = p.import_sys("SYS_fork");
    let _ = p.import_sys("SYS_execve");
    let _ = p.import_sys("SYS_wait4");
    let _ = p.import_sys("SYS_read");
    let fork_res = p.local_i64();
    let waited = p.local_i64();
    let next_iter = p.local_i64();

    // If `kernel_block.state == STATE_REWINDING (2)`:
    p.raw(&[0x23, 0x00, 0x28, 0x02, 0x00]); // global.get 0; i32.load offset=0
    p.i32_const(2);
    p.raw(&[0x46, 0x04, 0x40]); // i32.eq; if
    p.raw(&[0x23, 0x00, 0x29, 0x03]); // global.get 0; i64.load align=8
    let mut off_buf = Vec::new();
    push_uleb(&mut off_buf, kernel_block::FORK_RESULT_OFFSET);
    p.raw(&off_buf);
    p.local_set(fork_res);
    // Reset `kernel_block.state = STATE_RUNNING (0)`.
    p.raw(&[0x23, 0x00]);
    p.i32_const(0);
    p.raw(&[0x36, 0x02, 0x00]);

    // Child (`fork_res == 0`): even iter -> static child, odd iter -> dylink.0 child.
    p.local_get(fork_res);
    p.raw(&[0x50, 0x04, 0x40]); // i64.eqz; if
    p.load_i64_at(iter_slot);
    p.i64_const(1);
    p.raw(&[0x83, 0x50, 0x04, 0x40]); // (iter & 1) == 0; if
    p.sys(
        "SYS_execve",
        &[Arg::I64(static_exe), Arg::I64(static_argv), Arg::I64(child_envp)],
    );
    p.drop_top();
    p.raw(&[0x05]); // else
    p.sys(
        "SYS_execve",
        &[Arg::I64(dyn_exe), Arg::I64(dyn_argv), Arg::I64(child_envp)],
    );
    p.drop_top();
    p.raw(&[0x0b]); // end if (even/odd)
    p.exit_group(99);
    p.raw(&[0x0b]); // end if (child)

    // Parent (`fork_res > 0`): wait4(fork_res, &wstatus, 0, 0)
    p.sys(
        "SYS_wait4",
        &[Arg::WrapLocalI64(fork_res), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)],
    );
    p.local_set(waited);
    p.local_get(waited);
    p.local_get(fork_res);
    p.raw(&[0x52, 0x04, 0x40]); // if waited != fork_res
    p.exit_group(98);
    p.raw(&[0x0b]);

    // Verify `*(i32*)wstatus == ((42 + (iter & 1)) << 8)` (proves static/dyn execve ran).
    p.i64_const(wstatus);
    p.raw(&[0x28, 0x02, 0x00]); // i32.load
    p.i32_const(STATIC_CHILD_EXIT);
    p.load_i64_at(iter_slot);
    p.i64_const(1);
    p.raw(&[0x83, 0xa7, 0x6a]); // (i32)(iter & 1) + STATIC_CHILD_EXIT
    p.i32_const(8);
    p.raw(&[0x74, 0x47, 0x04, 0x40]); // << 8; i32.ne; if
    p.exit_group(97);
    p.raw(&[0x0b]);

    // Increment `*(i64*)iter_slot` and store in `next_iter`.
    p.i64_const(iter_slot);
    p.load_i64_at(iter_slot);
    p.i64_const(1);
    p.raw(&[0x7c]); // i64.add
    p.local_tee(next_iter);
    p.raw(&[0x37, 0x03, 0x00]); // i64.store

    // If `next_iter % sample_interval == 0`: emit `.` and wait for 2-byte ack on tty fd 0.
    p.local_get(next_iter);
    p.i64_const(sample_interval);
    p.raw(&[0x81, 0x50, 0x04, 0x40]); // i64.rem_s; i64.eqz; if
    p.write_stdout(dot_buf, 1);
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(ack_buf), Arg::I64(2)]);
    p.drop_top();
    p.raw(&[0x0b]); // end if (checkpoint)
    p.raw(&[0x0b]); // end if (rewinding)

    // If `*(i64*)iter_slot < total_cycles`: fork and unwind.
    p.load_i64_at(iter_slot);
    p.i64_const(total_cycles);
    p.raw(&[0x53, 0x04, 0x40]); // i64.lt_s; if
    let mut call_fork = vec![0x10];
    push_uleb(&mut call_fork, u64::from(f_fork));
    p.raw(&call_fork);
    p.drop_top();
    p.raw(&[0x23, 0x00, 0x28, 0x02, 0x00]);
    p.i32_const(1); // STATE_UNWINDING
    p.raw(&[0x46, 0x04, 0x40, 0x0f, 0x0b]); // if unwinding -> return
    p.exit_group(96); // fork failed
    p.raw(&[0x0b]); // end if (iter < total_cycles)

    p.exit_group(0);
    p.finish_raw()
}

#[derive(Clone, Copy, Debug)]
struct CheckpointSample {
    cycles: i64,
    elapsed_secs: f64,
    rss_bytes: Option<u64>,
    budget_used: u64,
    vma_count: u64,
    committed_bytes: u64,
    open_files: usize,
}

fn run_leak_gate(
    total_cycles: i64,
    sample_interval: i64,
    warmup_cycles: i64,
    timeout: Duration,
) -> Vec<CheckpointSample> {
    assert!(total_cycles > 0 && sample_interval > 0);
    assert_eq!(total_cycles.checked_rem(sample_interval), Some(0));
    assert!(warmup_cycles >= sample_interval && warmup_cycles < total_cycles);

    let expected_checkpoints = total_cycles
        .checked_div(sample_interval)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or_else(|| panic!("invalid checkpoint count"));

    let (dyn_pie, dyn_lib) = build_dyn_child_wasms();
    let mut base = BaseImage::new();
    base.insert_file("/bin/leak_driver", 0o755, build_driver_wasm(total_cycles, sample_interval));
    base.insert_file("/bin/leak_child", 0o755, build_static_child_wasm());
    base.insert_file("/bin/leak_child_dyn", 0o755, dyn_pie);
    base.insert_file("/lib/libleak.so", 0o755, dyn_lib);

    let wasm_os =
        Arc::new(WasmOs::new(64 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}")));
    let (in_tx, in_rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/leak_driver".to_string()],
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
    let started = Instant::now();

    let (out, samples) = rt.block_on(async {
        tokio::time::timeout(timeout, async {
            let observer = tokio::spawn(async move {
                let mut collected = Vec::with_capacity(expected_checkpoints);
                let mut seen_dots: usize = 0;

                while seen_dots < expected_checkpoints {
                    let Some(chunk) = out_rx.recv().await else {
                        panic!("stdout stream closed after {seen_dots}/{expected_checkpoints} checkpoints");
                    };
                    let new_dots = chunk.iter().filter(|&&b| b == b'.').count();
                    if new_dots == 0 {
                        continue;
                    }
                    seen_dots = seen_dots.saturating_add(new_dots);
                    assert!(
                        seen_dots <= expected_checkpoints,
                        "unexpected extra checkpoints ({seen_dots} > {expected_checkpoints})"
                    );

                    // Wait until PID 1 is parked on `tty_wq`, ensuring child teardown completed.
                    let os = loop {
                        if let Some(os) = driver_os.active_os() {
                            let parked = {
                                let k = os.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
                                k.threads.get(&1).is_some_and(|t| t.is_waiting_on(&k.tty_wq))
                            };
                            if parked {
                                break os;
                            }
                        }
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    };

                    assert_eq!(os.live_store_count(), 1, "leaked Store at checkpoint {seen_dots}");
                    assert_eq!(
                        os.process_instance_count(1),
                        Some(1),
                        "parent Store accumulated instances at checkpoint {seen_dots}"
                    );
                    assert_eq!(
                        os.total_live_instances(),
                        1,
                        "leaked Wasm instances at checkpoint {seen_dots}"
                    );
                    assert_eq!(
                        driver_os.host().live_address_spaces(),
                        1,
                        "leaked hostmem reservations at checkpoint {seen_dots}"
                    );

                    let cycles = i64::try_from(seen_dots)
                        .unwrap_or(0)
                        .saturating_mul(sample_interval);
                    let (open_files, next_pid, next_mem_id) = {
                        let k = os.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
                        assert_eq!(k.processes.len(), 1, "leaked ProcessEntry");
                        assert_eq!(k.threads.len(), 1, "leaked ThreadEntry");
                        assert!(k.zombies.is_empty(), "unreaped ZombieChild");
                        assert!(k.pipes.is_empty(), "leaked PipeChannel");
                        assert!(k.sig2.alt_stacks.is_empty(), "leaked sigaltstack entry");
                        (k.open_files.len(), k.next_pid, k.next_mem_id)
                    };
                    let expected_next_pid = i32::try_from(cycles.saturating_add(2))
                        .unwrap_or_else(|_| panic!("cycles overflow i32"));
                    assert_eq!(
                        next_pid, expected_next_pid,
                        "expected {cycles} forks to advance next_pid to {expected_next_pid}, got {next_pid}"
                    );
                    let min_expected_mem_id = u64::try_from(cycles)
                        .unwrap_or(0)
                        .saturating_mul(2)
                        .saturating_add(2);
                    assert!(
                        next_mem_id >= min_expected_mem_id,
                        "expected {cycles} fork+exec cycles to advance next_mem_id >= {min_expected_mem_id}, got {next_mem_id}"
                    );

                    let sample = CheckpointSample {
                        cycles,
                        elapsed_secs: started.elapsed().as_secs_f64(),
                        rss_bytes: host_rss_bytes(),
                        budget_used: os.budget().used(),
                        vma_count: os.budget().vma_count(),
                        committed_bytes: driver_os.host().committed_address_space_bytes(),
                        open_files,
                    };
                    eprintln!(
                        "leak_gate: cycles={:>6} pid={:>6} mem_id={:>6} elapsed={:>6.3}s rss={:>7.2} MiB budget={:>5} KiB vmas={} committed={:>5} KiB ofds={}",
                        sample.cycles,
                        next_pid,
                        next_mem_id,
                        sample.elapsed_secs,
                        sample.rss_bytes.unwrap_or(0) as f64 / (1024.0 * 1024.0),
                        sample.budget_used >> 10,
                        sample.vma_count,
                        sample.committed_bytes >> 10,
                        sample.open_files,
                    );
                    collected.push(sample);

                    let _ = in_tx.send(VmInputEvent::Input(b"k\n".to_vec()));
                }
                let _ = in_tx.send(VmInputEvent::Eof);
                collected
            });

            let res = wasm_os
                .run_vm(cfg, Some(in_rx), Some(out_tx))
                .await
                .unwrap_or_else(|e| panic!("run_vm: {e:?}"));
            let collected = observer.await.unwrap_or_else(|e| panic!("observer: {e}"));
            (res, collected)
        })
        .await
        .unwrap_or_else(|_| panic!("leak gate timed out after {timeout:?}"))
    });

    assert_eq!(
        out.exit_code, 0,
        "driver exited with status {} (crashes: {:?})",
        out.exit_code, out.crashes
    );
    assert_eq!(wasm_os.budget().used(), 0, "budget must return to 0 after OS exit");
    assert_eq!(wasm_os.budget().vma_count(), 0, "vma_count must return to 0 after OS exit");
    assert_eq!(
        wasm_os.host().live_address_spaces(),
        0,
        "all hostmem reservations must be unmapped after OS exit"
    );
    assert_eq!(
        wasm_os.host().committed_address_space_bytes(),
        0,
        "committed hostmem bytes must return to 0 after OS exit"
    );

    // Check strict constancy of internal accounting and host RSS flatness after warm-up.
    let post_warmup: Vec<&CheckpointSample> =
        samples.iter().filter(|s| s.cycles >= warmup_cycles).collect();
    let baseline = post_warmup
        .first()
        .copied()
        .unwrap_or_else(|| panic!("missing post-warmup baseline sample"));

    for s in &post_warmup {
        assert_eq!(
            s.budget_used, baseline.budget_used,
            "budget drifted from {} to {} at cycle {}",
            baseline.budget_used, s.budget_used, s.cycles
        );
        assert_eq!(
            s.vma_count, baseline.vma_count,
            "vma_count drifted from {} to {} at cycle {}",
            baseline.vma_count, s.vma_count, s.cycles
        );
        assert_eq!(
            s.committed_bytes, baseline.committed_bytes,
            "committed_bytes drifted from {} to {} at cycle {}",
            baseline.committed_bytes, s.committed_bytes, s.cycles
        );
        assert_eq!(
            s.open_files, baseline.open_files,
            "open_files drifted from {} to {} at cycle {}",
            baseline.open_files, s.open_files, s.cycles
        );
    }

    if cfg!(any(target_os = "linux", target_os = "macos")) {
        let base_rss = baseline
            .rss_bytes
            .unwrap_or_else(|| panic!("host_rss_bytes() returned None on Linux/macOS"));
        let mut peak_rss = base_rss;
        for s in &post_warmup {
            let rss = s
                .rss_bytes
                .unwrap_or_else(|| panic!("host_rss_bytes() returned None at cycle {}", s.cycles));
            peak_rss = peak_rss.max(rss);
        }
        let final_rss = post_warmup
            .last()
            .and_then(|s| s.rss_bytes)
            .unwrap_or(base_rss);
        let peak_growth = peak_rss.saturating_sub(base_rss);
        let net_growth = final_rss.saturating_sub(base_rss);
        eprintln!(
            "leak_gate summary: warmup_rss={:.2} MiB final_rss={:.2} MiB peak_rss={:.2} MiB net_delta={:+.2} MiB peak_growth={:.2} MiB (limit {:.2} MiB)",
            base_rss as f64 / (1024.0 * 1024.0),
            final_rss as f64 / (1024.0 * 1024.0),
            peak_rss as f64 / (1024.0 * 1024.0),
            (final_rss as f64 - base_rss as f64) / (1024.0 * 1024.0),
            peak_growth as f64 / (1024.0 * 1024.0),
            MAX_RSS_DRIFT_BYTES as f64 / (1024.0 * 1024.0),
        );
        assert!(
            peak_growth <= MAX_RSS_DRIFT_BYTES && net_growth <= MAX_RSS_DRIFT_BYTES,
            "host RSS grew after warm-up: baseline={base_rss} B, final={final_rss} B, peak={peak_rss} B (peak_growth={peak_growth} B > limit {MAX_RSS_DRIFT_BYTES} B)"
        );
    }

    samples
}

#[test]
fn fork_exec_leak_gate_smoke() {
    let samples = run_leak_gate(200, 50, 50, Duration::from_secs(60));
    assert_eq!(samples.len(), 4);
}

#[test]
#[ignore = "100,000 fork+exec leak gate: run in a release build (see CI leak-gate job)"]
fn fork_exec_100k_cycles_host_memory_stays_flat() {
    let samples = run_leak_gate(100_000, 10_000, 10_000, Duration::from_secs(600));
    assert_eq!(samples.len(), 10);
}
