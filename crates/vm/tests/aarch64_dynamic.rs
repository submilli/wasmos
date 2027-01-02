//! Dynamically linked `linux/aarch64` programs end to end (`docs/abi.md` §18.10,
//! `docs/arch.md` §8.14).
//!
//! The dynamic linker is the stock one of a distribution: `fixtures/aarch64/alpine/` has
//! `/lib/ld-musl-aarch64.so.1` and `/bin/busybox` as Alpine Linux 3.22 ships them for aarch64.
//! `fixtures/aarch64/dyn/` is a program of ours linked against them, with a library it is linked
//! against and one it opens (`build.sh` there). Nothing here prepares any of the files: each
//! goes into the root file system as a distribution's package would put it.

// A failed step in a test should stop it with a message.
#![allow(clippy::panic, clippy::arithmetic_side_effects)]

mod support;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use support::{BaseImage, OsConfig, RunOutput, new_host, run_os_blocking, strs};
use wasmos_abi::signal::{SIGSEGV, SIGTRAP};
use wasmos_vm::{CrashReason, CrashReport, Host, HostConfig};

const LINKER: &str = "/lib/ld-musl-aarch64.so.1";

fn read(rel: &str) -> Arc<[u8]> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../kernel/tests/fixtures/aarch64").join(rel);
    Arc::from(std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display())))
}

fn expected(rel: &str) -> String {
    String::from_utf8_lossy(&read(rel)).into_owned()
}

/// A root with Alpine's dynamic linker and busybox, and our program with its libraries where
/// the linker looks for them.
fn root() -> BaseImage {
    let mut base = BaseImage::new();
    base.insert_file(LINKER, 0o755, read("alpine/ld-musl-aarch64.elf"));
    base.insert_symlink("/lib/libc.musl-aarch64.so.1", "ld-musl-aarch64.so.1");
    base.insert_file("/bin/busybox", 0o755, read("alpine/busybox.elf"));
    for applet in ["sh", "echo", "cat", "wc", "tr", "sort", "seq", "ls"] {
        base.insert_symlink(&format!("/bin/{applet}"), "/bin/busybox");
    }
    base.insert_file("/bin/dynamic", 0o755, read("dyn/dynamic.elf"));
    base.insert_file("/bin/dynamicfixed", 0o755, read("dyn/dynamicfixed.elf"));
    base.insert_file("/usr/lib/libgreet.so", 0o755, read("dyn/libgreet.elf"));
    base.insert_file("/usr/lib/plugin.so", 0o755, read("dyn/plugin.elf"));
    base
}

/// Runs `argv` in an OS of 256 MiB on `host`; `run_os_blocking` asserts that the run left no
/// memory charged.
fn run_in(host: &Arc<Host>, base: BaseImage, argv: &[&str]) -> RunOutput {
    let cfg = OsConfig {
        rootfs: base,
        argv: strs(argv),
        env: strs(&["PATH=/bin"]),
        memory_max: 256 << 20,
        ..OsConfig::default()
    };
    run_os_blocking(host, cfg).unwrap_or_else(|e| panic!("{argv:?}: {e:?}"))
}

/// Runs `argv` and returns its output followed by a `status N` line.
fn run(host: &Arc<Host>, argv: &[&str]) -> String {
    let out = run_in(host, root(), argv);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.is_empty(), "{argv:?} wrote to stderr:\n{stderr}\ncrashes: {:#?}", out.crashes);
    format!("{}status {}\n", String::from_utf8_lossy(&out.stdout), out.exit_code)
}

/// The program calls its library and is called back, shares data and thread-local storage
/// with it, jumps through it, takes a signal in it, opens another library from a thread
/// while three more run, forks, and runs itself again.
#[test]
fn a_program_runs_with_the_libraries_its_dynamic_linker_maps() {
    let want = format!("{}status 0\n", expected("dyn/dynamic.expected"));
    assert_eq!(run(&new_host(), &["/bin/dynamic"]), want);
}

/// The same program linked for a fixed address: the linker maps only the libraries, and the
/// program has its own copy of the library's data.
#[test]
fn an_executable_that_is_not_position_independent_is_linked_the_same_way() {
    let want = format!("{}status 0\n", expected("dyn/dynamic.expected"));
    assert_eq!(run(&new_host(), &["/bin/dynamicfixed"]), want);
}

/// A dynamically linked program from a stock distribution image.
#[test]
fn a_program_from_a_stock_distribution_image_runs() {
    let script = "echo $((6 * 7)); seq 1 100 | sort -rn | wc -l; echo shell | tr a-z A-Z; \
                  ls /usr/lib; cat /nonexistent 2>/dev/null; echo \"cat $?\"";
    let actual = run(&new_host(), &["/bin/sh", "-c", script]);
    assert_eq!(actual, "42\n100\nSHELL\nlibgreet.so\nplugin.so\ncat 1\nstatus 0\n");
}

/// A library is translated and compiled once for a host, whichever program maps it.
#[test]
fn a_library_is_compiled_once_and_shared_between_programs() {
    let host = Arc::new(
        Host::new(HostConfig::default()).unwrap_or_else(|e| panic!("create host: {e:?}")),
    );
    assert_eq!(run(&host, &["/bin/echo", "one"]), "one\nstatus 0\n");
    // The program and the dynamic linker, which is also its libc.
    let first = host.module_cache_stats();
    assert_eq!((first.misses, first.hits), (2, 0), "{first:?}");

    // Another process of the same program compiles nothing.
    assert_eq!(run(&host, &["/bin/echo", "two"]), "two\nstatus 0\n");
    let second = host.module_cache_stats();
    assert_eq!((second.misses, second.hits), (2, 2), "{second:?}");

    // Another program brings itself and its two libraries, and shares libc: three files
    // compiled, and the fourth taken from the first program. Its child that runs it again
    // compiles nothing either.
    let want = format!("{}status 0\n", expected("dyn/dynamic.expected"));
    assert_eq!(run(&host, &["/bin/dynamic"]), want);
    let third = host.module_cache_stats();
    assert_eq!(third.misses, 5, "{third:?}");
    assert!(third.hits > second.hits, "{third:?}");
}

/// A dynamic linker is a program too: given another program, it maps and runs it; asked to
/// list one's libraries, it does what `ldd` is.
#[test]
fn a_dynamic_linker_runs_as_a_command() {
    let want = "libgreet: loaded\nprogram: constructors\nexec: dynamic with 7 shared, 20 + 22 = 42\n\
                program: destructors\nlibgreet: unloaded\nstatus 9\n";
    assert_eq!(run(&new_host(), &[LINKER, "/bin/dynamic", "child"]), want);

    let listed = run(&new_host(), &[LINKER, "--list", "/bin/dynamic"]);
    assert!(listed.contains("libgreet.so => /usr/lib/libgreet.so"), "{listed}");
    assert!(listed.ends_with("status 0\n"), "{listed}");
}

fn scratch_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    std::env::temp_dir().join(format!("wasmos-aarch64-dynamic-{name}-{}-{nanos}", std::process::id()))
}

/// Each file has a cache entry of its own on disk: a second host compiles none of them.
/// With code of their own instructions an object's entry is for the address it is mapped
/// at (`docs/arch.md` §8.17), and the plugin is opened by one of four threads while the
/// others map their stacks, so where it lands, and so whether its entry is found, depends
/// on which of them runs first; the program, its linker and its library are always found.
#[test]
fn every_object_has_a_cache_entry_on_disk() {
    let cache_dir = scratch_dir("cache");
    let want = format!("{}status 0\n", expected("dyn/dynamic.expected"));
    let found = if wasmos_vm::a64_native() { 3..=4 } else { 4..=4 };
    for (pass, expect_hits) in [(1_u8, 0..=0_usize), (2, found)] {
        let host = Arc::new(
            Host::new(HostConfig {
                cache_dir: Some(&cache_dir),
                ..HostConfig::default()
            }).unwrap_or_else(|e| panic!("pass {pass}: {e:?}")),
        );
        assert_eq!(run(&host, &["/bin/dynamic"]), want, "pass {pass}");
        // The program, the dynamic linker, the library and the plugin.
        let hits = host.cache_stats().map_or(0, |(hits, _)| hits);
        assert!(expect_hits.contains(&hits), "pass {pass}: {hits} hits");
    }
    let _ = std::fs::remove_dir_all(&cache_dir);
}

/// As on Linux, a program whose dynamic linker is not there cannot be run.
#[test]
fn a_program_without_its_dynamic_linker_does_not_start() {
    let mut base = root();
    base.remove_subtree("/bin/dynamic");
    base.insert_file("/bin/dynamic", 0o755, {
        // The same program, asking for a linker the image does not have.
        let mut elf = read("dyn/dynamic.elf").to_vec();
        let at = elf.windows(LINKER.len()).position(|w| w == LINKER.as_bytes());
        let at = at.unwrap_or_else(|| panic!("no PT_INTERP path in the fixture"));
        if let Some(path) = elf.get_mut(at..at + LINKER.len()) {
            path.copy_from_slice(b"/lib/ld-none-aarch64.so.1");
        }
        elf
    });
    let out = run_in(&new_host(), base, &["/bin/sh", "-c", "/bin/dynamic; echo \"status $?\""]);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "status 127\n", "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not found"), "{}", String::from_utf8_lossy(&out.stderr));
}

/// A `SIGSEGV` handler in a dynamically linked program can retry and skip faulting
/// instructions inside a shared library (`docs/abi.md` §18.6).
#[test]
fn fault_handler_can_retry_and_skip_in_a_shared_library() {
    let want = "libgreet: loaded\nprogram: constructors\nlibgreet fault resume: faults 2, returned 0x201\n\
                program: destructors\nlibgreet: unloaded\nstatus 0\n";
    assert_eq!(run(&new_host(), &["/bin/dynamic", "fault"]), want);
}

/// `(module, func_name, func_offset)` for every frame of `crash`, youngest first.
fn crash_frames(crash: &CrashReport) -> Vec<(&str, &str, u64)> {
    crash
        .frames
        .iter()
        .map(|f| {
            (
                f.module.as_deref().unwrap_or("?"),
                f.func_name.as_deref().unwrap_or("?"),
                f.func_offset.unwrap_or(u64::MAX),
            )
        })
        .collect()
}

/// Asserts that `crash`'s frames start with `prefix`, pass through `ld-musl`, and end at
/// `entry_module`'s `__a64_enter`.
fn assert_crash_frames(crash: &CrashReport, prefix: &[(&str, &str, u64)], entry_module: &str) {
    let got = crash_frames(crash);
    assert_eq!(got.get(..prefix.len()), Some(prefix), "full backtrace: {got:#?}");
    let tail = got.get(prefix.len()..).unwrap_or(&[]);
    assert!(tail.iter().any(|&(m, _, _)| m == LINKER), "expected {LINKER} in tail: {got:#?}");
    assert_eq!(tail.last().copied(), Some((entry_module, "__a64_enter", 0)), "full backtrace: {got:#?}");
}

/// A crash (wild store or `brk`) inside a shared library names the library's functions and
/// the program's callers below them, in both own code and compiled code (`SUB-2771`).
#[test]
fn crash_in_a_shared_library_reports_library_and_program_frames() {
    let host = new_host();

    // Framed and leaf functions in `libgreet.so` ending in a wild store (`SIGSEGV`).
    let out = run_in(&host, root(), &["/bin/dynamic", "crash-fault"]);
    assert_eq!(out.exit_code, 128 + i32::from(SIGSEGV));
    let crash = out.main_crash().unwrap_or_else(|| panic!("crash-fault: expected crash report"));
    assert_eq!(crash.signal, SIGSEGV);
    assert_eq!(crash.reason, CrashReason::MemoryOutOfBounds);
    assert_eq!(crash.fault_address, Some(0x3000_0000));
    assert_crash_frames(
        crash,
        &[
            ("/usr/lib/libgreet.so", "greet_crash_store", 8),
            ("/usr/lib/libgreet.so", "greet_crash_fault", 32),
            ("/usr/lib/libgreet.so", "greet_crash_fault", 16),
            ("/bin/dynamic", "crash_caller_fault", 40),
            ("/bin/dynamic", "main", 1428),
        ],
        "/bin/dynamic",
    );

    // A frameless leaf in `libgreet.so` called directly from the program: its caller comes
    // from the link register rather than a host stack record.
    let out = run_in(&host, root(), &["/bin/dynamic", "crash-leaf"]);
    assert_eq!(out.exit_code, 128 + i32::from(SIGSEGV));
    let crash = out.main_crash().unwrap_or_else(|| panic!("crash-leaf: expected crash report"));
    assert_eq!(crash.signal, SIGSEGV);
    assert_eq!(crash.reason, CrashReason::MemoryOutOfBounds);
    assert_eq!(crash.fault_address, Some(0x3000_0000));
    assert_crash_frames(
        crash,
        &[
            ("/usr/lib/libgreet.so", "greet_crash_store", 8),
            ("/bin/dynamic", "crash_caller_leaf", 44),
            ("/bin/dynamic", "main", 1436),
        ],
        "/bin/dynamic",
    );

    // A `brk` in `libgreet.so` calls the executable's trap helper stub, so `libgreet.so` is
    // absent from the engine's own frames and must be found in the process's loaded modules.
    let out = run_in(&host, root(), &["/bin/dynamic", "crash-brk"]);
    assert_eq!(out.exit_code, 128 + i32::from(SIGTRAP));
    let crash = out.main_crash().unwrap_or_else(|| panic!("crash-brk: expected crash report"));
    assert_eq!(crash.signal, SIGTRAP);
    assert_crash_frames(
        crash,
        &[
            ("/usr/lib/libgreet.so", "greet_crash_brk", 0),
            ("/bin/dynamic", "crash_caller_brk", 40),
            ("/bin/dynamic", "main", 1444),
        ],
        "/bin/dynamic",
    );
}

/// Crashes spanning a `dlopen`ed intermediate library (`plugin.so` -> `libgreet.so`) and
/// programs launched through the dynamic linker as a command resolve frames across every
/// loaded module (`SUB-2771`).
#[test]
fn crash_across_dlopen_library_and_linker_reports_every_module() {
    let host = new_host();

    let out = run_in(&host, root(), &["/bin/dynamic", "crash-plugin-fault"]);
    assert_eq!(out.exit_code, 128 + i32::from(SIGSEGV));
    let crash = out.main_crash().unwrap_or_else(|| panic!("crash-plugin-fault: expected crash report"));
    assert_eq!(crash.signal, SIGSEGV);
    assert_eq!(crash.reason, CrashReason::MemoryOutOfBounds);
    assert_eq!(crash.fault_address, Some(0x3000_0000));
    assert_crash_frames(
        crash,
        &[
            ("/usr/lib/libgreet.so", "greet_crash_store", 8),
            ("/usr/lib/libgreet.so", "greet_crash_fault", 32),
            ("/usr/lib/plugin.so", "plugin_crash_fault", 8),
            ("/bin/dynamic", "crash_caller_plugin", 120),
            ("/bin/dynamic", "main", 1456),
        ],
        "/bin/dynamic",
    );

    let out = run_in(&host, root(), &["/bin/dynamic", "crash-plugin-brk"]);
    assert_eq!(out.exit_code, 128 + i32::from(SIGTRAP));
    let crash = out.main_crash().unwrap_or_else(|| panic!("crash-plugin-brk: expected crash report"));
    assert_eq!(crash.signal, SIGTRAP);
    assert_crash_frames(
        crash,
        &[
            ("/usr/lib/libgreet.so", "greet_crash_brk", 0),
            ("/usr/lib/plugin.so", "plugin_crash_brk", 8),
            ("/bin/dynamic", "crash_caller_plugin", 120),
            ("/bin/dynamic", "main", 1456),
        ],
        "/bin/dynamic",
    );

    // Launched via `ld-musl`: `/bin/dynamic` itself is a mapped object, not the main module.
    let out = run_in(&host, root(), &[LINKER, "/bin/dynamic", "crash-fault"]);
    assert_eq!(out.exit_code, 128 + i32::from(SIGSEGV));
    let crash = out.main_crash().unwrap_or_else(|| panic!("linker crash-fault: expected crash report"));
    assert_eq!(crash.signal, SIGSEGV);
    assert_eq!(crash.reason, CrashReason::MemoryOutOfBounds);
    assert_eq!(crash.fault_address, Some(0x3000_0000));
    assert_crash_frames(
        crash,
        &[
            ("/usr/lib/libgreet.so", "greet_crash_store", 8),
            ("/usr/lib/libgreet.so", "greet_crash_fault", 32),
            ("/usr/lib/libgreet.so", "greet_crash_fault", 16),
            ("/bin/dynamic", "crash_caller_fault", 40),
            ("/bin/dynamic", "main", 1428),
        ],
        LINKER,
    );

    let out = run_in(&host, root(), &[LINKER, "/bin/dynamic", "crash-brk"]);
    assert_eq!(out.exit_code, 128 + i32::from(SIGTRAP));
    let crash = out.main_crash().unwrap_or_else(|| panic!("linker crash-brk: expected crash report"));
    assert_eq!(crash.signal, SIGTRAP);
    assert_crash_frames(
        crash,
        &[
            ("/usr/lib/libgreet.so", "greet_crash_brk", 0),
            ("/bin/dynamic", "crash_caller_brk", 40),
            ("/bin/dynamic", "main", 1444),
        ],
        LINKER,
    );
}
