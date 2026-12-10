//! The console as bounded streams (`docs/arch.md` §5.5; `docs/arch-plan.md` M7-06): a guest
//! writing faster than the embedder reads waits instead of growing memory, standard output and
//! error are separate streams, and standard input without a terminal comes from the embedder's
//! writer, with back-pressure too.

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use support::{Arg, Console, LeakCheck, WasmProg, new_host, start_os, test_runtime, wasm_config};
use wasmos_vm::{CONSOLE_STREAM_CAPACITY, OsOutcome, console_input, console_output};

const BLOCK: usize = 16 * 1024;
const BLOCKS: i64 = 1024;

fn pattern(i: usize) -> u8 {
    u8::try_from(i % 251).unwrap_or(0)
}

/// Writes a 16 KiB block to standard output 1024 times (16 MiB), then `done` to standard error.
fn flood() -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    let block: Vec<u8> = (0..BLOCK).map(pattern).collect();
    let buf = p.data(&block);
    let done = p.data(b"done");
    let i = p.local_i64();
    p.raw(&[0x03, 0x40]); // loop
    p.sys("SYS_write", &[Arg::I32(1), Arg::I64(buf), Arg::I64(i64::try_from(BLOCK).unwrap_or(0))]);
    p.drop_top();
    p.local_get(i);
    p.i64_const(1);
    p.raw(&[0x7c]); // i64.add
    p.local_tee(i);
    p.i64_const(BLOCKS);
    p.raw(&[0x54, 0x0d, 0x00, 0x0b]); // i64.lt_u, br_if 0, end
    p.sys("SYS_write", &[Arg::I32(2), Arg::I64(done), Arg::I64(4)]);
    p.drop_top();
    p.finish()
}

/// Copies standard input to standard output until end of file, 4 KiB at a time.
fn cat() -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    let buf = p.scratch(4096);
    let n = p.local_i64();
    p.raw(&[0x02, 0x40, 0x03, 0x40]); // block, loop
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(buf), Arg::I64(4096)]);
    p.local_tee(n);
    p.i64_const(1);
    p.raw(&[0x53, 0x0d, 0x01]); // i64.lt_s, br_if 1
    p.sys("SYS_write", &[Arg::I32(1), Arg::I64(buf), Arg::LocalI64(n)]);
    p.drop_top();
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]); // br 0, end, end
    p.finish()
}

#[test]
fn a_fast_writer_against_a_slow_reader_uses_bounded_memory() {
    let (stdout, mut out) = console_output();
    let (stderr, err) = console_output();
    let config = wasmos_vm::OsConfig {
        console: Console { stdout: Some(stdout), stderr: Some(stderr), ..Console::default() },
        memory_max: 64 << 20,
        ..wasm_config(&flood(), &["/bin/flood"], &[], b"")
    };
    let host = new_host();
    let (run, received, high_water, peak, base, err) = test_runtime().block_on(async {
        let handle = start_os(&host, config).await;
        let leak = LeakCheck::of(&handle);
        let budget = Arc::clone(handle.budget());
        let base = budget.used();
        let reader = tokio::spawn(async move {
            let mut received = Vec::new();
            let mut peak = 0_u64;
            while let Some(chunk) = out.recv().await {
                received.extend_from_slice(&chunk);
                peak = peak.max(budget.used());
                // A slow reader: the guest fills the stream long before this one empties it.
                tokio::time::sleep(Duration::from_micros(200)).await;
            }
            (received, out.high_water(), peak)
        });
        let err = tokio::spawn(err.read_to_end());
        let run = handle.wait().await;
        let (received, high_water, peak) = reader.await.unwrap_or_else(|e| panic!("reader: {e}"));
        let err = err.await.unwrap_or_else(|e| panic!("stderr: {e}"));
        leak.assert_released();
        (run, received, high_water, peak, base, err)
    });
    assert_eq!(run.outcome, OsOutcome::Exited(0), "crashes: {:#?}", run.crashes);
    let total = BLOCK * usize::try_from(BLOCKS).unwrap_or(0);
    assert_eq!(received.len(), total);
    assert!(received.iter().enumerate().all(|(i, &b)| b == pattern(i % BLOCK)), "bytes in order");
    assert_eq!(err, b"done", "standard error is a stream of its own");
    assert!(run.stdout.is_empty() && run.stderr.is_empty(), "streamed output is not captured");
    assert!(high_water <= CONSOLE_STREAM_CAPACITY, "the stream held {high_water} bytes");
    let grew = peak.saturating_sub(base);
    assert!(grew < 1 << 20, "16 MiB written grew the OS's memory by {grew} bytes");
}

#[test]
fn standard_input_without_a_terminal_comes_from_the_embedder() {
    let (writer, input) = console_input();
    let (stdout, out) = console_output();
    let config = wasmos_vm::OsConfig {
        console: Console {
            stdin: b"typed ahead, ".to_vec(),
            input: Some(input),
            stdout: Some(stdout),
            ..Console::default()
        },
        ..wasm_config(&cat(), &["/bin/cat"], &[], b"")
    };
    let sent: Vec<u8> = (0..(1_usize << 20)).map(pattern).collect();
    let host = new_host();
    let (run, received, high_water) = test_runtime().block_on(async {
        let handle = start_os(&host, config).await;
        let leak = LeakCheck::of(&handle);
        let out = tokio::spawn(out.read_to_end());
        let data = sent.clone();
        let feeder = tokio::spawn(async move {
            writer.write_all(&data).await.unwrap_or_else(|e| panic!("write: {e}"));
            let high_water = writer.high_water();
            writer.close();
            high_water
        });
        let run = handle.wait().await;
        let high_water = feeder.await.unwrap_or_else(|e| panic!("feeder: {e}"));
        let received = out.await.unwrap_or_else(|e| panic!("stdout: {e}"));
        leak.assert_released();
        (run, received, high_water)
    });
    assert_eq!(run.outcome, OsOutcome::Exited(0), "crashes: {:#?}", run.crashes);
    let mut expected = b"typed ahead, ".to_vec();
    expected.extend_from_slice(&sent);
    assert_eq!(received.len(), expected.len());
    assert!(received == expected, "the guest read what the embedder wrote, in order");
    assert!(high_water <= CONSOLE_STREAM_CAPACITY, "the input held {high_water} bytes");
}

#[test]
fn a_memory_limit_too_small_for_the_streams_is_refused() {
    let (stdout, _out) = console_output();
    let config = wasmos_vm::OsConfig {
        console: Console { stdout: Some(stdout), ..Console::default() },
        memory_max: 4096,
        ..wasm_config(&cat(), &["/bin/cat"], &[], b"")
    };
    assert!(new_host().create_os(config).is_err());
}
