//! `linux/aarch64` executables as machine code made of their own instructions
//! (`docs/arch.md` section 8.17).
//!
//! Every test here asks for that code before it makes a host. On an arm64 host the programs
//! of `aarch64_elf.rs` and the vectors of `aarch64_differential.rs` then run as it, and are
//! held to what they give as compiled code: the same output, the same exit status, the same
//! registers. On any other host the request changes nothing and compiled code runs again.

// A failed step in a test should stop it with a message.
#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

mod aarch64_diff;
mod support;

use std::path::PathBuf;
use std::sync::{Arc, Once};

use aarch64_diff::cases::cases;
use aarch64_diff::run::compare_on_the_processor;
use support::{BaseImage, OsConfig, new_host, run_os_blocking, strs, wasm_config};
use wasmos_abi::signal::{SIGILL, SIGSEGV, SIGTRAP};
use wasmos_vm::{A64_NATIVE_ENV, CrashReason, CrashReport, Host, HostConfig, a64_native};

const HOW: &str = "in native code";

/// Asks for native code, before the first host of this process reads the answer.
fn ask() {
    static ASKED: Once = Once::new();
    ASKED.call_once(|| std::env::set_var(A64_NATIVE_ENV, "1"));
}

fn host() -> Arc<Host> {
    ask();
    new_host()
}

fn fixture(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../kernel/tests/fixtures").join(rel)
}

fn read(rel: &str) -> Vec<u8> {
    std::fs::read(fixture(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

fn expected(name: &str) -> String {
    let rel = format!("aarch64/{name}.expected");
    std::fs::read_to_string(fixture(&rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

/// Runs `argv` in an OS of 256 MiB that has each of `programs` under `/bin`, beside the
/// WebAssembly busybox as `/bin/sh`, and returns its output followed by a `status N` line.
fn run(programs: &[&str], argv: &[&str], env: &[&str]) -> String {
    run_on(&host(), programs, argv, env)
}

/// [`run`] on `host`.
fn run_on(host: &Arc<Host>, programs: &[&str], argv: &[&str], env: &[&str]) -> String {
    let mut rootfs = BaseImage::new();
    let busybox: Arc<[u8]> = Arc::from(read("dyncall/busybox-v2.wasm"));
    for path in ["/bin/busybox", "/bin/sh", "/bin/echo"] {
        rootfs.insert_file(path, 0o755, Arc::clone(&busybox));
    }
    for name in programs {
        rootfs.insert_file(&format!("/bin/{name}"), 0o755, read(&format!("aarch64/{name}.elf")));
    }
    let cfg = OsConfig { rootfs, argv: strs(argv), env: strs(env), memory_max: 256 << 20, ..OsConfig::default() };
    let out = run_os_blocking(host, cfg).unwrap_or_else(|e| panic!("{argv:?} failed to run: {e:?}"));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.is_empty(), "{argv:?} wrote to stderr:\n{stderr}");
    format!("{}status {}\n", String::from_utf8_lossy(&out.stdout), out.exit_code)
}

/// What [`run`] gives for a program that writes `name`'s expected output and exits with 0.
fn passes(name: &str) -> String {
    format!("{}status 0\n", expected(name))
}

/// The code runs where it can: an arm64 host with the atomic instructions of Armv8.1.
#[test]
fn native_code_is_what_runs_on_an_arm64_host() {
    ask();
    #[cfg(target_arch = "aarch64")]
    assert_eq!(a64_native(), std::arch::is_aarch64_feature_detected!("lse"));
    #[cfg(not(target_arch = "aarch64"))]
    assert!(!a64_native());
}

#[test]
fn arithmetic_control_flow_memory_and_tls() {
    let actual = run(&["torture"], &["/bin/torture", "one", "two"], &["A64_MODE=fixture"]);
    assert_eq!(actual, passes("torture"));
}

#[test]
fn cxx_exceptions_unwind() {
    assert_eq!(run(&["exceptions"], &["/bin/exceptions"], &[]), passes("exceptions"));
}

/// A child goes on in the code its parent was in, a new program starts in its own, and a
/// stack that overflows is the signal it is in compiled code.
#[test]
fn fork_clone_spawn_exec_and_stack_overflow() {
    assert_eq!(run(&["process"], &["/bin/process"], &["PATH=/bin"]), expected("process"));
}

#[test]
fn signal_handlers_run() {
    assert_eq!(run(&["signals"], &["/bin/signals"], &[]), passes("signals"));
}

#[test]
fn brk_and_udf_raise_sigtrap_and_sigill() {
    assert_eq!(run(&["traps"], &["/bin/traps"], &[]), passes("traps"));

    let elf = read("aarch64/traps.elf");
    for (arg, sig, line, offset) in [("brk", SIGTRAP, "about to brk\n", 1892), ("udf", SIGILL, "about to udf\n", 1924)] {
        let cfg = OsConfig {
            memory_max: 64 << 20,
            ..wasm_config(&elf, &["/bin/traps", arg], &[], b"")
        };
        let out = run_os_blocking(&host(), cfg).unwrap_or_else(|e| panic!("{arg}: {e:?}"));
        assert_eq!(String::from_utf8_lossy(&out.stdout), line, "{arg}");
        assert_eq!(out.exit_code, 128 + i32::from(sig), "{arg}");
        let crash = out.main_crash().unwrap_or_else(|| panic!("{arg}: expected crash report"));
        assert_eq!(crash.signal, sig, "{arg}");
        // `main`, at the instruction, and libc's start code that called it.
        assert_eq!(frames(crash), [("sub_1011a8c", offset), ("sub_10127d0", 44), ("__a64_enter", 0)], "{arg}");
    }
}

/// Exclusive loads and stores are the host's, between threads that run at the same time.
#[test]
fn threads_run() {
    assert_eq!(run(&["threads"], &["/bin/threads"], &[]), passes("threads"));
}

/// The vector instructions are the host's as well.
#[test]
fn simd_instructions_run() {
    assert_eq!(run(&["simd"], &["/bin/simd"], &[]), passes("simd"));
}

#[test]
fn what_the_go_runtime_needs() {
    assert_eq!(run(&["goruntime"], &["/bin/goruntime"], &[]), passes("goruntime"));
}

#[test]
fn fault_handler_can_skip_faulting_instructions() {
    assert_eq!(
        run(&["goruntime"], &["/bin/goruntime", "skip"], &[]),
        "about to skip\nskipped: 2 faults at 0x28 and 0x30, pc and registers right 2, returned 0x777\nstatus 0\n"
    );
}

#[test]
fn fault_handler_can_fix_and_retry_faulting_instructions() {
    assert_eq!(
        run(&["goruntime"], &["/bin/goruntime", "retry"], &[]),
        "retried: 2 faults at 0x10 and 0x18, pc and registers right 2, returned 0x5533, stored 0x5533\n\
         resethand: ran 1, signaled 1, signal 11\nstatus 0\n"
    );
}

/// Calls and jumps through pointers go through the code's own table, which has an entry
/// for every instruction; `tablesfar` has 64 MiB between two parts of its code.
#[test]
fn calls_through_pointers_reach_their_functions() {
    assert_eq!(run(&["tables"], &["/bin/tables"], &[]), passes("tables"));
    assert_eq!(run(&["tablesfar"], &["/bin/tablesfar"], &[]), format!("{}status 0\n", expected("tables")));
}

/// The record a function keeps on the host's stack is taken off when it returns: 25.6
/// million calls, which would use the stack up if one stayed behind.
#[test]
fn calls_leave_nothing_on_the_host_stack() {
    assert_eq!(run(&["records"], &["/bin/records"], &[]), passes("records"));
}

/// The records of calls left by `longjmp` and by a handler's `siglongjmp` stay on the host
/// stack until the code's share of it is used up, and then go all at once: a thread with a
/// small stack fills it many times over here, and goes on each time (SUB-2736).
#[test]
fn records_left_many_times_do_not_use_up_a_small_host_stack() {
    ask();
    let config = HostConfig { fiber_stack_size: 1 << 20, ..HostConfig::default() };
    let host = Arc::new(Host::new(config).unwrap_or_else(|e| panic!("Host::new: {e:?}")));
    assert_eq!(run_on(&host, &["records"], &["/bin/records"], &[]), passes("records"));
}

#[test]
fn a_call_of_an_address_that_is_no_code_is_a_segfault() {
    for name in ["tables", "tablesfar"] {
        let elf = read(&format!("aarch64/{name}.elf"));
        let cfg = OsConfig { memory_max: 256 << 20, ..wasm_config(&elf, &["/bin/tables", "wild"], &[], b"") };
        let out = run_os_blocking(&host(), cfg).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(String::from_utf8_lossy(&out.stdout), "about to jump\n", "{name}");
        assert_eq!(out.exit_code, 128 + i32::from(SIGSEGV), "{name}");
    }
}

/// The functions a crash report names, and where in each, the youngest first.
fn frames(crash: &CrashReport) -> Vec<(&str, u64)> {
    crash.frames.iter().map(|f| (f.func_name.as_deref().unwrap_or("?"), f.func_offset.unwrap_or(u64::MAX))).collect()
}

/// A store to an address of no mapping is the same signal at the same address, and the
/// report has the same frames: the code is one function to the engine, but it says which
/// instruction each of its addresses is, and its records on the host stack say which
/// calls it is in (`docs/arch.md` §8.17).
#[test]
fn a_wild_store_is_a_segfault() {
    let cfg = OsConfig { memory_max: 64 << 20, ..wasm_config(&read("aarch64/crash.elf"), &["/bin/crash"], &[], b"") };
    let out = run_os_blocking(&host(), cfg).unwrap_or_else(|e| panic!("run: {e:?}"));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "about to crash\n");
    assert_eq!(out.exit_code, 128 + i32::from(SIGSEGV));

    let crash = out.main_crash().unwrap_or_else(|| panic!("expected a crash report"));
    assert_eq!(crash.signal, SIGSEGV);
    assert_eq!(crash.reason, CrashReason::MemoryOutOfBounds);
    assert_eq!(crash.fault_address, Some(0x3000_0000));
    // `store` at the store, `middle`, `main`, libc's start code, then the module's entry.
    let expected = [("sub_1010418", 8), ("sub_10103f0", 20), ("sub_10103c0", 36), ("sub_1010660", 44), ("__a64_enter", 0)];
    assert_eq!(frames(crash), expected);
}

/// One vector in sixteen, as in `aarch64_differential.rs`: what the host's processor does
/// with an instruction between this code's own is what the recorded one did.
#[test]
fn native_code_matches_the_processor() {
    ask();
    let cases = cases(16, 0);
    assert!(cases.len() > 8000, "{} vectors", cases.len());
    compare_on_the_processor(&cases, HOW);
}

/// Every vector. `A64_DIFF_PART=n/m` runs the `n`th of `m` parts.
#[test]
#[ignore = "about 170,000 vectors; run in release (CI, on the arm64 hosts)"]
fn every_vector_matches_the_processor_in_native_code() {
    ask();
    let all = cases(1, 0);
    let (part, parts) = std::env::var("A64_DIFF_PART")
        .ok()
        .and_then(|value| value.split_once('/').and_then(|(n, m)| Some((n.parse::<usize>().ok()?, m.parse::<usize>().ok()?))))
        .unwrap_or((0, 1));
    assert!(part < parts, "A64_DIFF_PART={part}/{parts}");
    let len = all.len().div_ceil(parts);
    compare_on_the_processor(all.chunks(len).nth(part).unwrap_or_default(), HOW);
}
