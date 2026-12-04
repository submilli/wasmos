//! Multi-vCPU parallel pipeline stress tests (`docs/arch.md` §4.1–§4.3; `docs/arch-plan.md` M2-10).
//!
//! Exercises concurrent multi-stage pipe pipelines across several vCPUs (both matched workers and
//! overcommitted vCPUs), forcing repeated 64 KiB pipe ring-buffer full/empty transitions, partial
//! unaligned reads and writes, reader/writer wait-queue wakeups, EOF propagation, and BusyBox
//! fork-instrumented shell pipelines with zero byte loss or resource leaks.

#![allow(clippy::panic)]

mod support;

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use support::{Arg, BaseImage, WasmOs, WasmProg, decode_i64s, linux};
use wasmos_vm::{DEFAULT_MODULE_CACHE_BYTES, Host, OsOutcome};

const TASK_SIZE_1GIB: u64 = 1_u64 << 30;
const BLOCK_LEN: usize = 4096;
const BLOCK_COUNT: i32 = 96; // 96 * 4096 = 393,216 bytes (> 6x 64 KiB pipe ring buffer)
const XFORM_CHUNK: i64 = 3331;
const SINK_CHUNK: i64 = 2777;
const XOR_KEY: u8 = 0x5A;
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

fn fixture_bin(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures")
        .join(rel)
}

fn deterministic_block(seed: u8) -> Vec<u8> {
    (0..BLOCK_LEN)
        .map(|idx| {
            let mix = idx.wrapping_mul(131).wrapping_add(17) & 0xff;
            seed ^ u8::try_from(mix).unwrap_or(0)
        })
        .collect()
}

fn expected_fnv1a_after_xform(seed: u8, blocks: i32) -> (i64, i64) {
    let blk = deterministic_block(seed);
    let rounds = usize::try_from(blocks).unwrap_or(0);
    let mut hash = FNV_OFFSET;
    for _ in 0..rounds {
        for &b in &blk {
            let xformed = b ^ XOR_KEY;
            hash = (hash ^ u64::from(xformed)).wrapping_mul(FNV_PRIME);
        }
    }
    let total = i64::try_from(rounds.saturating_mul(BLOCK_LEN)).unwrap_or(0);
    (total, i64::from_ne_bytes(hash.to_ne_bytes()))
}

/// Emits a partial-write loop writing `buf_addr[0..total_len]` to `fd 1` (exits `err_code` on `<= 0`).
fn emit_write_all_fd1(p: &mut WasmProg, buf_addr: i64, total_len: Arg, err_code: i32) {
    let off = p.local_i64();
    let ptr = p.local_i64();
    let rem = p.local_i64();
    let len_loc = p.local_i64();
    let nw = p.local_i64();
    match total_len {
        Arg::I64(v) => p.i64_const(v),
        Arg::LocalI64(l) => p.local_get(l),
        _ => p.i64_const(0),
    }
    p.local_set(len_loc);
    p.i64_const(0);
    p.local_set(off);
    p.raw(&[0x02, 0x40, 0x03, 0x40]);
    p.local_get(off);
    p.local_get(len_loc);
    p.raw(&[0x59, 0x0d, 0x01]);
    p.i64_const(buf_addr);
    p.local_get(off);
    p.raw(&[0x7c]);
    p.local_set(ptr);
    p.local_get(len_loc);
    p.local_get(off);
    p.raw(&[0x7d]);
    p.local_set(rem);
    p.sys("SYS_write", &[Arg::I32(1), Arg::LocalI64(ptr), Arg::LocalI64(rem)]);
    p.local_tee(nw);
    p.i64_const(0);
    p.raw(&[0x57, 0x04, 0x40]);
    p.exit_group(err_code);
    p.raw(&[0x0b]);
    p.local_get(off);
    p.local_get(nw);
    p.raw(&[0x7c]);
    p.local_set(off);
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);
}

/// Writes `blocks` copies of `deterministic_block(seed)` to `fd 1` with a partial-write loop.
fn build_producer_wasm(seed: u8, blocks: i32) -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    let buf = p.data(&deterministic_block(seed));
    let blk_i = p.local_i32();
    let len_i64 = i64::try_from(BLOCK_LEN).unwrap_or(4096);
    p.raw(&[0x03, 0x40]);
    emit_write_all_fd1(&mut p, buf, Arg::I64(len_i64), 91);
    p.local_get(blk_i);
    p.i32_const(1);
    p.raw(&[0x6a]);
    p.local_tee(blk_i);
    p.i32_const(blocks);
    p.raw(&[0x49, 0x0d, 0x00, 0x0b]);
    p.finish()
}

/// Reads unaligned `XFORM_CHUNK` slices from `fd 0`, XORs every byte with `XOR_KEY`, and forwards
/// all bytes to `fd 1` with a partial-write loop until EOF (`SYS_read == 0`).
fn build_xform_wasm() -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    let _ = p.import_sys("SYS_read");
    let buf = p.scratch(BLOCK_LEN);
    let nread = p.local_i64();
    let idx = p.local_i64();
    let addr = p.local_i64();

    p.raw(&[0x02, 0x40, 0x03, 0x40]);
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(buf), Arg::I64(XFORM_CHUNK)]);
    p.local_tee(nread);
    p.raw(&[0x50, 0x0d, 0x01]);
    p.local_get(nread);
    p.i64_const(0);
    p.raw(&[0x53, 0x04, 0x40]);
    p.exit_group(92);
    p.raw(&[0x0b]);

    p.i64_const(0);
    p.local_set(idx);
    p.raw(&[0x02, 0x40, 0x03, 0x40]);
    p.local_get(idx);
    p.local_get(nread);
    p.raw(&[0x59, 0x0d, 0x01]);
    p.i64_const(buf);
    p.local_get(idx);
    p.raw(&[0x7c]);
    p.local_tee(addr);
    p.local_get(addr);
    p.raw(&[0x2d, 0x00, 0x00]);
    p.i32_const(i32::from(XOR_KEY));
    p.raw(&[0x73, 0x3a, 0x00, 0x00]);
    p.local_get(idx);
    p.i64_const(1);
    p.raw(&[0x7c]);
    p.local_set(idx);
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);

    emit_write_all_fd1(&mut p, buf, Arg::LocalI64(nread), 93);
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);
    p.finish()
}

/// Drains `fd 0` in unaligned `SINK_CHUNK` reads, computes byte count + 64-bit FNV-1a, and writes
/// a single 24-byte `[tag, total_bytes, fnv1a]` record to `fd 1`.
fn build_sink_wasm(tag: i64) -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    let _ = p.import_sys("SYS_read");
    let buf = p.scratch(BLOCK_LEN);
    let rec = p.scratch(24);
    let nread = p.local_i64();
    let total = p.local_i64();
    let hash = p.local_i64();
    let idx = p.local_i64();

    p.u64_const(FNV_OFFSET);
    p.local_set(hash);

    p.raw(&[0x02, 0x40, 0x03, 0x40]); // block $eof { loop $rloop {
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(buf), Arg::I64(SINK_CHUNK)]);
    p.local_tee(nread);
    p.raw(&[0x50, 0x0d, 0x01]);

    p.local_get(nread);
    p.i64_const(0);
    p.raw(&[0x53, 0x04, 0x40]);
    p.exit_group(94);
    p.raw(&[0x0b]);

    p.local_get(total);
    p.local_get(nread);
    p.raw(&[0x7c]);
    p.local_set(total);

    p.i64_const(0);
    p.local_set(idx);
    p.raw(&[0x02, 0x40, 0x03, 0x40]); // block $hdone { loop $hloop {
    p.local_get(idx);
    p.local_get(nread);
    p.raw(&[0x59, 0x0d, 0x01]);

    p.local_get(hash);
    p.i64_const(buf);
    p.local_get(idx);
    p.raw(&[0x7c, 0x2d, 0x00, 0x00, 0xad, 0x85]); // i32.load8_u; extend_i32_u; i64.xor
    p.u64_const(FNV_PRIME);
    p.raw(&[0x7e]); // i64.mul
    p.local_set(hash);

    p.local_get(idx);
    p.i64_const(1);
    p.raw(&[0x7c]);
    p.local_set(idx);
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);

    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);

    p.store_i64_at(rec, tag);
    p.store_local_i64_at(rec.saturating_add(8), total);
    p.store_local_i64_at(rec.saturating_add(16), hash);
    p.write_stdout(rec, 24);
    p.finish()
}

fn emit_open_cloexec_pipe(p: &mut WasmProg, slot: i64, r_loc: u32, w_loc: u32) {
    p.sys("SYS_pipe2", &[Arg::I64(slot), Arg::I32(linux::O_CLOEXEC)]);
    p.drop_top();
    p.i64_const(slot);
    p.raw(&[0x28, 0x02, 0x00]);
    p.local_set(r_loc);
    p.i64_const(slot.saturating_add(4));
    p.raw(&[0x28, 0x02, 0x00]);
    p.local_set(w_loc);
}

fn emit_spawn_stage(p: &mut WasmProg, fd0: Arg, fd1: Arg, exe: i64, argv: i64, envp: i64) {
    p.sys("SYS_dup3", &[fd0, Arg::I32(0), Arg::I32(0)]);
    p.drop_top();
    p.sys("SYS_dup3", &[fd1, Arg::I32(1), Arg::I32(0)]);
    p.drop_top();
    p.sys("SYS_spawn", &[Arg::I64(exe), Arg::I64(argv), Arg::I64(envp), Arg::I64(0)]);
    p.drop_top();
}

/// Spawns `pipelines` concurrent 3-stage `prod_k | xform | sink_k` pipelines using `O_CLOEXEC`
/// pipes + `dup3` and reaps all `3 * pipelines` children with `SYS_wait4`.
fn build_pipeline_supervisor_wasm(pipelines: usize) -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    for sys_name in ["SYS_pipe2", "SYS_dup3", "SYS_close", "SYS_spawn", "SYS_wait4"] {
        let _ = p.import_sys(sys_name);
    }
    let (pipe_a, pipe_b, wstatus) = (p.scratch(8), p.scratch(8), p.scratch(8));
    let empty_env = p.str_vec(&[]);
    let (xform_exe, xform_argv) = (p.cstr("/bin/xform"), p.str_vec(&["/bin/xform"]));
    let (ra, wa, rb, wb) = (p.local_i32(), p.local_i32(), p.local_i32(), p.local_i32());
    let waited = p.local_i64();

    p.sys("SYS_dup3", &[Arg::I32(1), Arg::I32(10), Arg::I32(linux::O_CLOEXEC)]);
    p.drop_top();
    p.sys("SYS_dup3", &[Arg::I32(0), Arg::I32(11), Arg::I32(linux::O_CLOEXEC)]);
    p.drop_top();

    for idx in 0..pipelines {
        let (prod_path, sink_path) = (format!("/bin/prod_{idx}"), format!("/bin/sink_{idx}"));
        let (prod_exe, prod_argv) = (p.cstr(&prod_path), p.str_vec(&[&prod_path]));
        let (sink_exe, sink_argv) = (p.cstr(&sink_path), p.str_vec(&[&sink_path]));
        emit_open_cloexec_pipe(&mut p, pipe_a, ra, wa);
        emit_open_cloexec_pipe(&mut p, pipe_b, rb, wb);
        emit_spawn_stage(&mut p, Arg::I32(11), Arg::LocalI32(wa), prod_exe, prod_argv, empty_env);
        emit_spawn_stage(
            &mut p,
            Arg::LocalI32(ra),
            Arg::LocalI32(wb),
            xform_exe,
            xform_argv,
            empty_env,
        );
        emit_spawn_stage(&mut p, Arg::LocalI32(rb), Arg::I32(10), sink_exe, sink_argv, empty_env);
        for fd_loc in [ra, wa, rb, wb] {
            p.sys("SYS_close", &[Arg::LocalI32(fd_loc)]);
            p.drop_top();
        }
        p.sys("SYS_dup3", &[Arg::I32(11), Arg::I32(0), Arg::I32(0)]);
        p.drop_top();
    }

    let total_children = pipelines.saturating_mul(3);
    for _ in 0..total_children {
        p.sys(
            "SYS_wait4",
            &[Arg::I32(-1), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)],
        );
        p.local_tee(waited);
        p.i64_const(0);
        p.raw(&[0x57, 0x04, 0x40]); // if waited <=_s 0
        p.exit_group(95);
        p.raw(&[0x0b]);

        p.i64_const(wstatus);
        p.raw(&[0x28, 0x02, 0x00, 0x41, 0x00, 0x47, 0x04, 0x40]); // if *(i32*)wstatus != 0
        p.exit_group(96);
        p.raw(&[0x0b]);
    }
    p.finish()
}

fn run_pipeline_matrix(vcpus: usize, workers: usize) {
    const PIPELINES: usize = 4;
    let seeds: [u8; PIPELINES] = [0x13, 0x7B, 0xA5, 0xE2];

    let host = Arc::new(
        Host::with_epoch_tick_interval(
            None,
            DEFAULT_MODULE_CACHE_BYTES,
            TASK_SIZE_1GIB,
            workers,
            Duration::from_millis(1),
        )
        .unwrap_or_else(|e| panic!("Host::with_epoch_tick_interval: {e}")),
    );
    let wasm_os = Arc::new(
        WasmOs::with_host(Arc::clone(&host), 128 << 20)
            .with_vcpus(vcpus)
            .with_slice_ticks(1),
    );

    let mut base = BaseImage::new();
    base.insert_file("/bin/sup", 0o755, build_pipeline_supervisor_wasm(PIPELINES));
    base.insert_file("/bin/xform", 0o755, build_xform_wasm());
    for (idx, &seed) in seeds.iter().enumerate() {
        let tag = i64::try_from(idx).unwrap_or(0);
        base.insert_file(
            &format!("/bin/prod_{idx}"),
            0o755,
            build_producer_wasm(seed, BLOCK_COUNT),
        );
        base.insert_file(&format!("/bin/sink_{idx}"), 0o755, build_sink_wasm(tag));
    }

    let cfg = support::VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/sup".to_string()],
        env: Vec::new(),
        workdir: "/".to_string(),
        interactive_tty: false,
        raw_host_tty: false,
        initial_winsize: support::WinSize::default(),
        initial_stdin: Vec::new(),
        network: support::NetworkConfig::default(),
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
    let obs_os = Arc::clone(&wasm_os);
    let (out, max_switches, peak_rq) = rt.block_on(async {
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
        let sampler = tokio::spawn(async move {
            let mut switches = 0_u64;
            let mut rq = 0_usize;
            loop {
                if let Some(os) = obs_os.active_os() {
                    let m = os.scheduler_metrics();
                    switches = switches.max(m.process_switches);
                    rq = rq.max(m.run_queue_max_len);
                }
                tokio::select! {
                    _ = &mut stop_rx => break,
                    () = tokio::time::sleep(Duration::from_millis(1)) => {}
                }
            }
            (switches, rq)
        });
        let res = wasm_os
            .run_vm(cfg, None, None)
            .await
            .unwrap_or_else(|e| panic!("run_vm ({vcpus} vCPUs / {workers} workers): {e:?}"));
        let _ = stop_tx.send(());
        let (sw, rq) = sampler.await.unwrap_or((0, 0));
        (res, sw, rq)
    });

    assert_eq!(out.outcome, OsOutcome::Exited(0));
    assert_eq!(out.exit_code, 0, "stderr={}", String::from_utf8_lossy(&out.stderr));
    assert!(out.crashes.is_empty(), "unexpected crashes: {:?}", out.crashes);
    assert!(
        max_switches > 0 || peak_rq > 0,
        "expected multi-vCPU pipeline hand-offs ({vcpus} vCPUs / {workers} workers)"
    );

    let vals = decode_i64s(&out.stdout);
    assert_eq!(vals.len(), PIPELINES.saturating_mul(3));
    let mut records: Vec<(i64, i64, i64)> = vals
        .as_chunks::<3>()
        .0
        .iter()
        .map(|&[tag, total, hash]| (tag, total, hash))
        .collect();
    records.sort_by_key(|r| r.0);

    for (idx, &seed) in seeds.iter().enumerate() {
        let tag = i64::try_from(idx).unwrap_or(0);
        let (exp_len, exp_hash) = expected_fnv1a_after_xform(seed, BLOCK_COUNT);
        assert_eq!(
            records.get(idx).copied(),
            Some((tag, exp_len, exp_hash)),
            "pipeline {idx} mismatch on {vcpus} vCPUs / {workers} workers"
        );
    }

    assert!(wasm_os.active_os().is_none());
    assert_eq!(wasm_os.budget().used(), 0);
    assert_eq!(host.live_address_spaces(), 0);
}

#[test]
fn four_parallel_three_stage_pipelines_stream_ring_buffers_without_loss_across_vcpus() {
    // 1. Matched: 4 vCPUs across 4 worker threads.
    run_pipeline_matrix(4, 4);
    // 2. Overcommitted: 6 vCPUs multiplexed across 2 worker threads (`docs/arch.md` §13.1).
    run_pipeline_matrix(6, 2);
}

#[test]
fn busybox_parallel_four_stage_shell_pipelines_on_four_vcpus() {
    let busybox = fs::read(fixture_bin("dyncall/busybox-v2.wasm"))
        .unwrap_or_else(|e| panic!("read busybox-v2.wasm: {e}"));
    let host = Arc::new(
        Host::with_epoch_tick_interval(
            None,
            DEFAULT_MODULE_CACHE_BYTES,
            TASK_SIZE_1GIB,
            4,
            Duration::from_millis(1),
        )
        .unwrap_or_else(|e| panic!("Host: {e}")),
    );
    let mut os = WasmOs::with_host(Arc::clone(&host), 128 << 20)
        .with_vcpus(4)
        .with_slice_ticks(1);

    os.register_multicall_binary(
        "/bin/busybox",
        &[
            "/bin/sh",
            "/bin/seq",
            "/bin/tr",
            "/bin/sort",
            "/bin/head",
            "/bin/wc",
            "/bin/cat",
        ],
        &busybox,
    )
    .unwrap_or_else(|e| panic!("register busybox: {e:?}"));

    let script = "\
        (seq 1 400 | tr '0-9' 'a-j' | sort -r | head -n 50 | wc -l > /tmp/p1) & \
        (seq 1 500 | sort -nr | head -n 120 | wc -l > /tmp/p2) & \
        (seq 10 609 | tr '1' '9' | sort | head -n 75 | wc -l > /tmp/p3) & \
        (seq 1 300 | sort -r | head -n 300 | wc -c > /tmp/p4) & \
        wait; \
        cat /tmp/p1 /tmp/p2 /tmp/p3 /tmp/p4";

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
    let out = rt
        .block_on(os.run_registered(
            "/bin/sh",
            &["/bin/sh", "-c", script],
            &["PATH=/bin"],
            b"",
        ))
        .unwrap_or_else(|e| panic!("busybox parallel pipelines: {e:?}"));

    assert_eq!(out.outcome, OsOutcome::Exited(0));
    assert_eq!(out.exit_code, 0, "stderr={}", String::from_utf8_lossy(&out.stderr));
    let lines: Vec<&str> = std::str::from_utf8(&out.stdout)
        .unwrap_or("")
        .lines()
        .map(str::trim)
        .collect();
    // `seq 1 300` byte count: 9*2 ("1\n".."9\n") + 90*3 ("10\n".."99\n") + 201*4 ("100\n".."300\n") = 18 + 270 + 804 = 1092.
    assert_eq!(lines, vec!["50", "120", "75", "1092"]);
    assert_eq!(os.budget().used(), 0);
    assert_eq!(host.live_address_spaces(), 0);
}

