//! `linux/riscv64` ELF executables end to end (`docs/abi.md` section 16, `docs/arch.md`
//! section 8.12).
//!
//! The fixtures under `fixtures/rv64/` are ordinary static RISC-V programs built against
//! stock musl. Nothing here translates or prepares them: each test hands the ELF file to the
//! kernel the way it hands it a WebAssembly module. `fixtures/rv64/build.sh` rebuilds them.

// A failed step in a test should stop it with a message.
#![allow(clippy::panic)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use wasmos_abi::TargetHeader;
use wasmos_abi::signal::SIGSEGV;
use wasmos_vm::{CrashReason, Host, WasmOs};

const BUSYBOX: &str = "dyncall/busybox-v2.wasm";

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

/// An OS with the WebAssembly busybox as `/bin/sh` and `/bin/echo`, and each of `programs`
/// (a name and a fixture) under `/bin`.
fn os_with(host: Option<Arc<Host>>, programs: &[(&str, &str)]) -> WasmOs {
    let mut os = match host {
        Some(host) => WasmOs::with_host(host, 256 << 20),
        None => WasmOs::new(256 << 20).unwrap_or_else(|e| panic!("create OS: {e:?}")),
    };
    os.register_multicall_binary("/bin/busybox", &["/bin/sh", "/bin/echo", "/bin/head"], &read(BUSYBOX))
        .unwrap_or_else(|e| panic!("register busybox: {e:?}"));
    for (name, rel) in programs {
        os.register_binary(&format!("/bin/{name}"), &read(rel))
            .unwrap_or_else(|e| panic!("register {name}: {e:?}"));
    }
    os
}

/// Runs `argv` and returns its output followed by a `status N` line.
fn run(os: &WasmOs, argv: &[&str], env: &[&str]) -> String {
    // The kernel sleeps on a Tokio timer when every thread is blocked.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap_or_else(|e| panic!("create runtime: {e}"));
    let path = argv.first().copied().unwrap_or_default();
    let out = runtime
        .block_on(os.run_registered(path, argv, env, b""))
        .unwrap_or_else(|e| panic!("{path} failed to run: {e:?}"));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.is_empty(), "{path} wrote to stderr:\n{stderr}");
    format!("{}status {}\n", String::from_utf8_lossy(&out.stdout), out.exit_code)
}

fn scratch_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("wasmos-rv64-{name}-{}-{nanos}", std::process::id()))
}

#[test]
fn a_riscv64_executable_compiles_to_an_abi_v2_module() {
    let elf = read("rv64/torture.elf");
    let os = WasmOs::new(64 << 20).unwrap_or_else(|e| panic!("create OS: {e:?}"));
    let (module, header) = os.compile(&elf).unwrap_or_else(|e| panic!("compile: {e:?}"));
    assert_eq!((header.major, header.minor, header.profile), (2, wasmos_abi::TARGET_ABI_MINOR, 0));
    // Any system call of a translated program can unwind for `fork`.
    assert_eq!(header.flags, TargetHeader::FLAG_FORK_INSTRUMENTED);

    // The module has the shape of one built for the ABI: the kernel's memory and kernel block,
    // typed system calls, and the exports a static image is entered and forked through.
    let imports: Vec<String> =
        module.imports().map(|i| format!("{}.{}", i.module(), i.name())).collect();
    for name in ["submilli.memory", "submilli.__kernel_block", "linux.SYS_writev", "linux.SYS_mprotect"] {
        assert!(imports.iter().any(|i| i == name), "missing import {name} in {imports:?}");
    }
    assert!(imports.iter().all(|i| i.starts_with("submilli.") || i.starts_with("linux.SYS_")));
    for name in ["_start", "__submilli_thread_start", "__stack_pointer", "__tls_base", "rv64.x10", "rv64.f31", "rv64.pc"] {
        assert!(module.get_export(name).is_some(), "missing export {name}");
    }

    // The same bytes again are a cache hit, not a second translation.
    let before = os.module_cache_stats();
    os.compile(&elf).unwrap_or_else(|e| panic!("second compile: {e:?}"));
    let after = os.module_cache_stats();
    assert_eq!((after.hits, after.misses), (before.hits.saturating_add(1), before.misses));
}

#[test]
fn arithmetic_control_flow_memory_and_tls_match_a_native_build() {
    let os = os_with(None, &[("torture", "rv64/torture.elf")]);
    let actual = run(&os, &["/bin/torture", "one", "two"], &["RV64_MODE=fixture"]);
    assert_eq!(actual, format!("{}status 0\n", expected("rv64/torture.expected")));
}

#[test]
fn cxx_exceptions_unwind_through_translated_frames() {
    let os = os_with(None, &[("exceptions", "rv64/exceptions.elf")]);
    let actual = run(&os, &["/bin/exceptions"], &[]);
    assert_eq!(actual, format!("{}status 0\n", expected("rv64/exceptions.expected")));
}

#[test]
fn fork_clone_spawn_exec_and_stack_overflow() {
    let os = os_with(None, &[("process", "rv64/process.elf")]);
    let actual = run(&os, &["/bin/process"], &["PATH=/bin"]);
    assert_eq!(actual, expected("rv64/process.expected"));
}

#[test]
fn signal_handlers_run_as_they_do_on_linux() {
    let os = os_with(None, &[("signals", "rv64/signals.elf")]);
    let actual = run(&os, &["/bin/signals"], &[]);
    assert_eq!(actual, format!("{}status 0\n", expected("rv64/signals.expected")));
}

#[test]
fn threads_run_as_they_do_on_linux() {
    let os = os_with(None, &[("threads", "rv64/threads.elf")]);
    let actual = run(&os, &["/bin/threads"], &[]);
    assert_eq!(actual, format!("{}status 0\n", expected("rv64/threads.expected")));
}

#[test]
fn vector_instructions_run_on_the_vector_unit() {
    let os = os_with(None, &[("vector", "rv64/vector.elf")]);
    let actual = run(&os, &["/bin/vector"], &[]);
    assert_eq!(actual, format!("{}status 0\n", expected("rv64/vector.expected")));
}

#[test]
fn what_the_go_runtime_needs_from_the_kernel() {
    let os = os_with(None, &[("goruntime", "rv64/goruntime.elf")]);
    let actual = run(&os, &["/bin/goruntime"], &[]);
    assert_eq!(actual, format!("{}status 0\n", expected("rv64/goruntime.expected")));
}

/// Calls and jumps through pointers reach their functions when several functions share a
/// slot of the function table, and an address inside a function reaches it when the slot
/// holds the function after it (`docs/arch.md` section 8.12).
#[test]
fn functions_that_share_a_table_slot_are_told_apart() {
    let os = os_with(None, &[("tables", "rv64/tables.elf")]);
    let actual = run(&os, &["/bin/tables"], &[]);
    assert_eq!(actual, format!("{}status 0\n", expected("rv64/tables.expected")));
}

/// The same program with part of its code 64 MiB above the rest: more than the 32 MiB an
/// executable's code could span, and far enough apart for a table of its own.
#[test]
fn code_more_than_32_mib_apart_runs() {
    let os = os_with(None, &[("tablesfar", "rv64/tablesfar.elf")]);
    let actual = run(&os, &["/bin/tablesfar"], &[]);
    assert_eq!(actual, format!("{}status 0\n", expected("rv64/tables.expected")));
}

/// A call of an address that no table has is a segfault, as on Linux, whether the module has
/// one table or finds the table for an address first.
#[test]
fn a_call_of_an_address_in_no_table_is_a_segfault() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap_or_else(|e| panic!("create runtime: {e}"));
    for rel in ["rv64/tables.elf", "rv64/tablesfar.elf"] {
        let os = WasmOs::new(256 << 20).unwrap_or_else(|e| panic!("create OS: {e:?}"));
        let out = runtime
            .block_on(os.run_command(&read(rel), &["/bin/tables", "wild"], &[], b""))
            .unwrap_or_else(|e| panic!("{rel}: {e:?}"));
        assert_eq!(String::from_utf8_lossy(&out.stdout), "about to jump\n", "{rel}");
        assert_eq!(out.exit_code, 128 + i32::from(SIGSEGV), "{rel}");
    }
}

/// riscv64 numbers four open flags differently from the ABI (`docs/abi.md` section 16.3).
#[test]
fn open_flags_are_riscv64s() {
    let os = os_with(None, &[("openflags", "rv64/openflags.elf")]);
    let actual = run(&os, &["/bin/openflags"], &[]);
    assert_eq!(actual, format!("{}status 0\n", expected("rv64/openflags.expected")));
}

#[test]
fn a_wasm_shell_runs_and_pipes_riscv64_programs() {
    let os = os_with(None, &[("torture", "rv64/torture.elf"), ("process", "rv64/process.elf")]);
    let script = "torture a | head -n 1; process echo from the shell; echo \"exit $?\"";
    let actual = run(&os, &["/bin/sh", "-c", script], &["PATH=/bin"]);
    assert_eq!(actual, "tls 42 tls-ok 0\necho: from the shell\nexit 3\nstatus 0\n");
}

#[test]
fn compiled_code_is_served_from_the_disk_cache() {
    let cache_dir = scratch_dir("cache");
    let want = format!("{}status 0\n", expected("rv64/exceptions.expected"));
    // Pass 1 translates, compiles and writes the `.cwasm`. Pass 2 is a new host, with nothing
    // in memory: it maps the file and translates nothing.
    for (pass, expect_hits) in [(1_u8, 0_usize), (2, 1)] {
        let host = Arc::new(
            Host::with_cache_dir(Some(&cache_dir)).unwrap_or_else(|e| panic!("pass {pass}: {e:?}")),
        );
        let mut os = WasmOs::with_host(Arc::clone(&host), 256 << 20);
        os.register_binary("/bin/exceptions", &read("rv64/exceptions.elf"))
            .unwrap_or_else(|e| panic!("pass {pass}: register: {e:?}"));
        assert_eq!(host.cache_stats().map(|(hits, _)| hits), Some(expect_hits), "pass {pass}");
        assert_eq!(run(&os, &["/bin/exceptions"], &[]), want, "pass {pass}");
    }
    let _ = std::fs::remove_dir_all(&cache_dir);
}

#[test]
fn a_wild_store_is_a_segfault_with_riscv_frames() {
    let os = WasmOs::new(64 << 20).unwrap_or_else(|e| panic!("create OS: {e:?}"));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap_or_else(|e| panic!("create runtime: {e}"));
    let out = runtime
        .block_on(os.run_command(&read("rv64/crash.elf"), &["/bin/crash"], &[], b""))
        .unwrap_or_else(|e| panic!("run: {e:?}"));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "about to crash\n");
    assert_eq!(out.exit_code, 128 + i32::from(SIGSEGV));

    let crash = out.main_crash().unwrap_or_else(|| panic!("expected a crash report"));
    assert_eq!(crash.signal, SIGSEGV);
    assert_eq!(crash.reason, CrashReason::MemoryOutOfBounds);
    assert_eq!(crash.fault_address, Some(0x3000_0000));
    // `store`, `middle`, `main`, libc's start code, then the module's entry loop. The binary is
    // stripped, so its functions are named by their address.
    let names: Vec<&str> = crash.frames.iter().filter_map(|f| f.func_name.as_deref()).collect();
    let (entry, guest) = names.split_last().unwrap_or_else(|| panic!("no frames"));
    assert_eq!(*entry, "__rv64_enter", "{names:?}");
    assert!(guest.len() >= 4, "expected the whole call chain, got {names:?}");
    assert!(guest.iter().all(|name| name.starts_with("sub_")), "{names:?}");
}

#[test]
fn executables_the_translator_refuses_are_enoexec() {
    let os = WasmOs::new(64 << 20).unwrap_or_else(|e| panic!("create OS: {e:?}"));
    let good = read("rv64/crash.elf");
    let refused = |bytes: &[u8], why: &str| {
        let err = match os.compile(bytes) {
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
    // A program header turned into `PT_INTERP`: a dynamically linked executable.
    let phoff = good.get(32..40).and_then(|b| b.try_into().ok()).map_or(0, u64::from_le_bytes);
    let mut dynamic = good.clone();
    let p_type = usize::try_from(phoff).ok().and_then(|at| dynamic.get_mut(at..at.saturating_add(4)));
    p_type.unwrap_or(&mut []).copy_from_slice(&3_u32.to_le_bytes());
    refused(&dynamic, "dynamically linked");
    // An x86-64 executable is not an image at all.
    let mut other_machine = good.clone();
    other_machine.get_mut(18..20).unwrap_or(&mut []).copy_from_slice(&62_u16.to_le_bytes());
    refused(&other_machine, "another architecture");

    os.compile(&good).unwrap_or_else(|e| panic!("the intact file: {e:?}"));
}
