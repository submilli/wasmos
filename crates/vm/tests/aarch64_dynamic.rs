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
use wasmos_vm::{Host, HostConfig};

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
