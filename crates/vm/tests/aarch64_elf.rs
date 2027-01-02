//! `linux/aarch64` ELF executables end to end (`docs/abi.md` section 18, `docs/arch.md`
//! section 8.15).
//!
//! The fixtures under `fixtures/aarch64/` are ordinary static AArch64 programs built against
//! stock musl. Nothing here translates or prepares them: each test hands the ELF file to the
//! kernel the way it hands it a WebAssembly module. `fixtures/aarch64/build.sh` rebuilds them.
//!
//! The programs run as compiled code here, on every host.

// A failed step in a test should stop it with a message.
#![allow(clippy::panic)]

mod support;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use support::{BaseImage, OsConfig, new_host, run_os_blocking, strs, wasm_config};
use wasmos_abi::TargetHeader;
use wasmos_abi::signal::{SIGILL, SIGSEGV, SIGTRAP};
use wasmos_vm::{CrashReason, Host, HostConfig};

const BUSYBOX: &str = "dyncall/busybox-v2.wasm";

/// A host whose AArch64 executables are compiled code, which is what these tests are of:
/// `aarch64_native.rs` runs the same programs as code made of their own instructions.
fn host() -> Arc<Host> {
    support::a64_compiled();
    new_host()
}

fn fixture(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures")
        .join(rel)
}

fn read(rel: &str) -> Vec<u8> {
    std::fs::read(fixture(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

fn expected(rel: &str) -> String {
    std::fs::read_to_string(fixture(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

/// A root with the WebAssembly busybox as `/bin/sh`, `/bin/echo` and `/bin/head`, and each of
/// `programs` (a name and a fixture) under `/bin`.
fn root_with(programs: &[(&str, &str)]) -> BaseImage {
    let mut base = BaseImage::new();
    let busybox: Arc<[u8]> = Arc::from(read(BUSYBOX));
    for path in ["/bin/busybox", "/bin/sh", "/bin/echo", "/bin/head"] {
        base.insert_file(path, 0o755, Arc::clone(&busybox));
    }
    for (name, rel) in programs {
        base.insert_file(&format!("/bin/{name}"), 0o755, read(rel));
    }
    base
}

/// Runs `argv` in an OS of 256 MiB with `rootfs` on `host` and returns its output followed by a
/// `status N` line.
fn run_on(host: &Arc<Host>, rootfs: BaseImage, argv: &[&str], env: &[&str]) -> String {
    let path = argv.first().copied().unwrap_or_default();
    let cfg = OsConfig {
        rootfs,
        argv: strs(argv),
        env: strs(env),
        memory_max: 256 << 20,
        ..OsConfig::default()
    };
    let out = run_os_blocking(host, cfg).unwrap_or_else(|e| panic!("{path} failed to run: {e:?}"));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.is_empty(), "{path} wrote to stderr:\n{stderr}");
    format!("{}status {}\n", String::from_utf8_lossy(&out.stdout), out.exit_code)
}

/// [`run_on`] in a root with busybox and `programs` (see [`root_with`]) on a new host.
fn run(programs: &[(&str, &str)], argv: &[&str], env: &[&str]) -> String {
    run_on(&host(), root_with(programs), argv, env)
}

fn scratch_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("wasmos-aarch64-{name}-{}-{nanos}", std::process::id()))
}

#[test]
fn an_aarch64_executable_compiles_to_an_abi_v2_module() {
    let elf = read("aarch64/torture.elf");
    let host = host();
    let (module, header) = host.compile(&elf).unwrap_or_else(|e| panic!("compile: {e:?}"));
    assert_eq!((header.major, header.minor, header.profile), (2, wasmos_abi::TARGET_ABI_MINOR, 0));
    // Any system call of a translated program can unwind for `fork`.
    assert_eq!(header.flags, TargetHeader::FLAG_FORK_INSTRUMENTED);

    // The module has the shape of one built for the ABI: the kernel's memory and kernel block,
    // typed system calls, and the exports a static image is entered and forked through.
    let imports: Vec<String> =
        module.imports().iter().map(|i| format!("{}.{}", i.module, i.name)).collect();
    for name in ["submilli.memory", "submilli.__kernel_block", "linux.SYS_writev", "linux.SYS_mprotect"] {
        assert!(imports.iter().any(|i| i == name), "missing import {name} in {imports:?}");
    }
    assert!(imports.iter().all(|i| i.starts_with("submilli.") || i.starts_with("linux.SYS_")));
    let exports = module.exports();
    for name in ["_start", "__submilli_thread_start", "__stack_pointer", "__tls_base", "a64.x0", "a64.sp", "a64.v31", "a64.pc"] {
        assert!(exports.iter().any(|e| e.name == name), "missing export {name}");
    }

    // The same bytes again are a cache hit, not a second translation.
    let before = host.module_cache_stats();
    host.compile(&elf).unwrap_or_else(|e| panic!("second compile: {e:?}"));
    let after = host.module_cache_stats();
    assert_eq!((after.hits, after.misses), (before.hits.saturating_add(1), before.misses));
}

#[test]
fn arithmetic_control_flow_memory_and_tls_match_a_native_build() {
    let programs = [("torture", "aarch64/torture.elf")];
    let actual = run(&programs, &["/bin/torture", "one", "two"], &["A64_MODE=fixture"]);
    assert_eq!(actual, format!("{}status 0\n", expected("aarch64/torture.expected")));
}

#[test]
fn cxx_exceptions_unwind_through_translated_frames() {
    let actual = run(&[("exceptions", "aarch64/exceptions.elf")], &["/bin/exceptions"], &[]);
    assert_eq!(actual, format!("{}status 0\n", expected("aarch64/exceptions.expected")));
}

#[test]
fn fork_clone_spawn_exec_and_stack_overflow() {
    let actual = run(&[("process", "aarch64/process.elf")], &["/bin/process"], &["PATH=/bin"]);
    assert_eq!(actual, expected("aarch64/process.expected"));
}

#[test]
fn signal_handlers_run_as_they_do_on_linux() {
    let actual = run(&[("signals", "aarch64/signals.elf")], &["/bin/signals"], &[]);
    assert_eq!(actual, format!("{}status 0\n", expected("aarch64/signals.expected")));
}

#[test]
fn brk_and_udf_raise_sigtrap_and_sigill_with_and_without_handlers() {
    let actual = run(&[("traps", "aarch64/traps.elf")], &["/bin/traps"], &[]);
    assert_eq!(actual, format!("{}status 0\n", expected("aarch64/traps.expected")));

    let elf = read("aarch64/traps.elf");
    for (arg, sig, line) in [("brk", SIGTRAP, "about to brk\n"), ("udf", SIGILL, "about to udf\n")] {
        let cfg = OsConfig {
            memory_max: 64 << 20,
            ..wasm_config(&elf, &["/bin/traps", arg], &[], b"")
        };
        let out = run_os_blocking(&host(), cfg).unwrap_or_else(|e| panic!("{arg}: {e:?}"));
        assert_eq!(String::from_utf8_lossy(&out.stdout), line, "{arg}");
        assert_eq!(out.exit_code, 128 + i32::from(sig), "{arg}");
        let crash = out.main_crash().unwrap_or_else(|| panic!("{arg}: expected crash report"));
        assert_eq!(crash.signal, sig, "{arg}");
    }
}

#[test]
fn threads_run_as_they_do_on_linux() {
    let actual = run(&[("threads", "aarch64/threads.elf")], &["/bin/threads"], &[]);
    assert_eq!(actual, format!("{}status 0\n", expected("aarch64/threads.expected")));
}

/// Advanced SIMD and CRC32 instructions, which the kernel executes for the module
/// (`docs/abi.md` section 18.9).
#[test]
fn simd_instructions_run_on_the_simd_unit() {
    let actual = run(&[("simd", "aarch64/simd.elf")], &["/bin/simd"], &[]);
    assert_eq!(actual, format!("{}status 0\n", expected("aarch64/simd.expected")));
}

#[test]
fn what_the_go_runtime_needs_from_the_kernel() {
    let actual = run(&[("goruntime", "aarch64/goruntime.elf")], &["/bin/goruntime"], &[]);
    assert_eq!(actual, format!("{}status 0\n", expected("aarch64/goruntime.expected")));
}

#[test]
fn fault_handler_can_skip_faulting_instructions() {
    let actual = run(&[("goruntime", "aarch64/goruntime.elf")], &["/bin/goruntime", "skip"], &[]);
    assert_eq!(
        actual,
        "about to skip\nskipped: 2 faults at 0x28 and 0x30, pc and registers right 2, returned 0x777\nstatus 0\n"
    );
}

#[test]
fn fault_handler_can_fix_and_retry_faulting_instructions() {
    let actual = run(&[("goruntime", "aarch64/goruntime.elf")], &["/bin/goruntime", "retry"], &[]);
    assert_eq!(
        actual,
        "retried: 2 faults at 0x10 and 0x18, pc and registers right 2, returned 0x5533, stored 0x5533\n\
         resethand: ran 1, signaled 1, signal 11\nstatus 0\n"
    );
}

/// Calls and jumps through pointers reach their functions when several functions share a
/// slot of the function table, and an address inside a function reaches it when the slot
/// holds the function after it (`docs/arch.md` section 8.12).
#[test]
fn functions_that_share_a_table_slot_are_told_apart() {
    let actual = run(&[("tables", "aarch64/tables.elf")], &["/bin/tables"], &[]);
    assert_eq!(actual, format!("{}status 0\n", expected("aarch64/tables.expected")));
}

/// Millions of calls made and returned from, and chains of them left by `longjmp` and by a
/// signal handler.
#[test]
fn chains_of_calls_are_made_and_left() {
    let actual = run(&[("records", "aarch64/records.elf")], &["/bin/records"], &[]);
    assert_eq!(actual, format!("{}status 0\n", expected("aarch64/records.expected")));
}

/// Frames left by `longjmp` and by a handler's `siglongjmp` stay on the host stack until it is
/// nearly used up, and then go all at once: a thread with a small stack fills it many times
/// over here, and goes on each time (SUB-2736).
#[test]
fn chains_left_many_times_do_not_use_up_a_small_host_stack() {
    support::a64_compiled();
    let config = HostConfig { fiber_stack_size: 1 << 20, ..HostConfig::default() };
    let host = Arc::new(Host::new(config).unwrap_or_else(|e| panic!("Host::new: {e:?}")));
    let actual = run_on(&host, root_with(&[("records", "aarch64/records.elf")]), &["/bin/records"], &[]);
    assert_eq!(actual, format!("{}status 0\n", expected("aarch64/records.expected")));
}

/// The same program with part of its code 64 MiB above the rest, far enough apart for a
/// table of its own.
#[test]
fn code_more_than_32_mib_apart_runs() {
    let actual = run(&[("tablesfar", "aarch64/tablesfar.elf")], &["/bin/tablesfar"], &[]);
    assert_eq!(actual, format!("{}status 0\n", expected("aarch64/tables.expected")));
}

/// A call of an address that no table has is a segfault, as on Linux, whether the module has
/// one table or finds the table for an address first.
#[test]
fn a_call_of_an_address_in_no_table_is_a_segfault() {
    for rel in ["aarch64/tables.elf", "aarch64/tablesfar.elf"] {
        let cfg = OsConfig {
            memory_max: 256 << 20,
            ..wasm_config(&read(rel), &["/bin/tables", "wild"], &[], b"")
        };
        let out = run_os_blocking(&host(), cfg).unwrap_or_else(|e| panic!("{rel}: {e:?}"));
        assert_eq!(String::from_utf8_lossy(&out.stdout), "about to jump\n", "{rel}");
        assert_eq!(out.exit_code, 128 + i32::from(SIGSEGV), "{rel}");
    }
}

/// A WebAssembly shell and AArch64 programs in one pipeline.
#[test]
fn a_wasm_shell_runs_and_pipes_aarch64_programs() {
    let script = "torture a | head -n 1; process echo from the shell; echo \"exit $?\"";
    let programs = [("torture", "aarch64/torture.elf"), ("process", "aarch64/process.elf")];
    let actual = run(&programs, &["/bin/sh", "-c", script], &["PATH=/bin"]);
    assert_eq!(actual, "tls 42 tls-ok 0\necho: from the shell\nexit 3\nstatus 0\n");
}

#[test]
fn compiled_code_is_served_from_the_disk_cache() {
    let cache_dir = scratch_dir("cache");
    let want = format!("{}status 0\n", expected("aarch64/exceptions.expected"));
    // Pass 1 translates, compiles and writes the `.cwasm`. Pass 2 is a new host, with nothing
    // in memory: it maps the file and translates nothing.
    for (pass, expect_hits) in [(1_u8, 0_usize), (2, 1)] {
        let host = Arc::new(
            Host::new(HostConfig { cache_dir: Some(&cache_dir), ..HostConfig::default() })
                .unwrap_or_else(|e| panic!("pass {pass}: {e:?}")),
        );
        let exceptions = read("aarch64/exceptions.elf");
        host.compile(&exceptions).unwrap_or_else(|e| panic!("pass {pass}: compile: {e:?}"));
        assert_eq!(host.cache_stats().map(|(hits, _)| hits), Some(expect_hits), "pass {pass}");
        let mut rootfs = BaseImage::new();
        rootfs.insert_file("/bin/exceptions", 0o755, exceptions);
        assert_eq!(run_on(&host, rootfs, &["/bin/exceptions"], &[]), want, "pass {pass}");
    }
    let _ = std::fs::remove_dir_all(&cache_dir);
}

#[test]
fn a_wild_store_is_a_segfault_with_aarch64_frames() {
    let cfg = OsConfig {
        memory_max: 64 << 20,
        ..wasm_config(&read("aarch64/crash.elf"), &["/bin/crash"], &[], b"")
    };
    let out = run_os_blocking(&host(), cfg).unwrap_or_else(|e| panic!("run: {e:?}"));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "about to crash\n");
    assert_eq!(out.exit_code, 128 + i32::from(SIGSEGV));

    let crash = out.main_crash().unwrap_or_else(|| panic!("expected a crash report"));
    assert_eq!(crash.signal, SIGSEGV);
    assert_eq!(crash.reason, CrashReason::MemoryOutOfBounds);
    assert_eq!(crash.fault_address, Some(0x3000_0000));
    // `store`, `middle`, `main`, libc's start code, then the module's entry loop. The binary is
    // stripped, so its functions are named by their address.
    let frames: Vec<(&str, u64)> =
        crash.frames.iter().map(|f| (f.func_name.as_deref().unwrap_or("?"), f.func_offset.unwrap_or(u64::MAX))).collect();
    assert_eq!(frames, [("sub_1010418", 8), ("sub_10103f0", 20), ("sub_10103c0", 36), ("sub_1010660", 44), ("__a64_enter", 0)]);
}

#[test]
fn executables_the_translator_refuses_are_enoexec() {
    let host = host();
    let good = read("aarch64/crash.elf");
    let refused = |bytes: &[u8], why: &str| {
        let err = match host.compile(bytes) {
            Ok(_) => panic!("{why}: compiled"),
            Err(e) => format!("{e:?}"),
        };
        assert!(err.contains("Enoexec"), "{why}: {err}");
    };

    // The second half of the file is missing.
    refused(good.get(..good.len() / 2).unwrap_or(&[]), "truncated");
    // Only the header is there.
    refused(good.get(..64).unwrap_or(&[]), "header only");
    // An entry point outside the code.
    let mut wild_entry = good.clone();
    wild_entry.get_mut(24..32).unwrap_or(&mut []).fill(0xff);
    refused(&wild_entry, "entry point outside the image");
    // (A file with a `PT_INTERP` is not refused: `aarch64_dynamic.rs` runs them.)
    // An x86-64 executable is not an image at all.
    let mut other_machine = good.clone();
    other_machine.get_mut(18..20).unwrap_or(&mut []).copy_from_slice(&62_u16.to_le_bytes());
    refused(&other_machine, "another architecture");

    host.compile(&good).unwrap_or_else(|e| panic!("the intact file: {e:?}"));
}

#[test]
fn fault_handlers_outside_the_null_page() {
    let actual = run(&[("faults", "aarch64/faults.elf")], &["/bin/faults"], &[]);
    assert_eq!(actual, format!("{}status 0\n", expected("aarch64/faults.expected")));

    let repro = run(&[("faults", "aarch64/faults.elf")], &["/bin/faults", "repro"], &[]);
    assert!(repro.starts_with("recovered after ") && repro.ends_with(" calls\nstatus 0\n"), "{repro}");
}

#[test]
fn host_stack_overflow_in_deep_recursion_delivers_sigsegv() {
    support::a64_compiled();
    let config = HostConfig { fiber_stack_size: 256 << 10, ..HostConfig::default() };
    let host = Arc::new(Host::new(config).unwrap_or_else(|e| panic!("Host::new: {e:?}")));
    let repro = run_on(&host, root_with(&[("faults", "aarch64/faults.elf")]), &["/bin/faults", "repro"], &[]);
    assert!(repro.starts_with("recovered after ") && repro.ends_with(" calls\nstatus 0\n"), "{repro}");
}

#[test]
fn fault_handlers_work_from_warm_disk_cache() {
    support::a64_compiled();
    let cache_dir = scratch_dir("faults-cache");
    let want = format!("{}status 0\n", expected("aarch64/faults.expected"));
    let faults = read("aarch64/faults.elf");
    for (pass, expect_hits) in [(1_u8, 0_usize), (2, 1)] {
        let host = Arc::new(
            Host::new(HostConfig { cache_dir: Some(&cache_dir), ..HostConfig::default() })
                .unwrap_or_else(|e| panic!("pass {pass}: {e:?}")),
        );
        host.compile(&faults).unwrap_or_else(|e| panic!("pass {pass}: compile: {e:?}"));
        assert_eq!(host.cache_stats().map(|(hits, _)| hits), Some(expect_hits), "pass {pass}");
        let mut rootfs = BaseImage::new();
        rootfs.insert_file("/bin/faults", 0o755, faults.clone());
        assert_eq!(run_on(&host, rootfs, &["/bin/faults"], &[]), want, "pass {pass}");
    }
    let _ = std::fs::remove_dir_all(&cache_dir);
}
