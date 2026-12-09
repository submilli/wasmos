//! Dynamically linked `linux/riscv64` programs end to end (`docs/abi.md` §16.10,
//! `docs/arch.md` §8.14).
//!
//! The dynamic linker is the stock one of a distribution: `fixtures/rv64/alpine/` has
//! `/lib/ld-musl-riscv64.so.1` and `/bin/busybox` as Alpine Linux 3.22 ships them for riscv64.
//! `fixtures/rv64/dyn/` is a program of ours linked against them, with a library it is linked
//! against and one it opens (`build.sh` there). Nothing here prepares any of the files: each
//! goes into the root file system as a distribution's package would put it.

// A failed step in a test should stop it with a message.
#![allow(clippy::panic, clippy::arithmetic_side_effects)]

mod support;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use support::{BaseImage, NetworkConfig, RunOutput, VmRunConfig, WasmOs, WinSize};
use wasmos_vm::Host;

const LINKER: &str = "/lib/ld-musl-riscv64.so.1";

fn read(rel: &str) -> Arc<[u8]> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../kernel/tests/fixtures/rv64").join(rel);
    Arc::from(std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display())))
}

fn expected(rel: &str) -> String {
    String::from_utf8_lossy(&read(rel)).into_owned()
}

/// A root with Alpine's dynamic linker and busybox, and our program with its libraries where
/// the linker looks for them.
fn root() -> BaseImage {
    let mut base = BaseImage::new();
    base.insert_file(LINKER, 0o755, read("alpine/ld-musl-riscv64.elf"));
    base.insert_symlink("/lib/libc.musl-riscv64.so.1", "ld-musl-riscv64.so.1");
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

fn run_in(os: &WasmOs, base: BaseImage, argv: &[&str]) -> RunOutput {
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: argv.iter().map(|arg| (*arg).to_string()).collect(),
        env: vec!["PATH=/bin".to_string()],
        workdir: "/".to_string(),
        interactive_tty: false,
        raw_host_tty: false,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("create runtime: {e}"));
    let out = runtime.block_on(os.run_vm(cfg, None, None)).unwrap_or_else(|e| panic!("{argv:?}: {e:?}"));
    assert_eq!(os.budget().used(), 0, "{argv:?} left memory charged");
    out
}

/// Runs `argv` and returns its output followed by a `status N` line.
fn run(os: &WasmOs, argv: &[&str]) -> String {
    let out = run_in(os, root(), argv);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.is_empty(), "{argv:?} wrote to stderr:\n{stderr}\ncrashes: {:#?}", out.crashes);
    format!("{}status {}\n", String::from_utf8_lossy(&out.stdout), out.exit_code)
}

fn os() -> WasmOs {
    WasmOs::new(256 << 20).unwrap_or_else(|e| panic!("create OS: {e:?}"))
}

/// The program calls its library and is called back, shares data and thread-local storage
/// with it, jumps through it, takes a signal in it, opens another library from a thread
/// while three more run, forks, and runs itself again.
#[test]
fn a_program_runs_with_the_libraries_its_dynamic_linker_maps() {
    let want = format!("{}status 0\n", expected("dyn/dynamic.expected"));
    assert_eq!(run(&os(), &["/bin/dynamic"]), want);
}

/// The same program linked for a fixed address: the linker maps only the libraries, and the
/// program has its own copy of the library's data.
#[test]
fn an_executable_that_is_not_position_independent_is_linked_the_same_way() {
    let want = format!("{}status 0\n", expected("dyn/dynamic.expected"));
    assert_eq!(run(&os(), &["/bin/dynamicfixed"]), want);
}

/// What M4-23 is done by: a dynamically linked program from a stock distribution image.
#[test]
fn a_program_from_a_stock_distribution_image_runs() {
    let script = "echo $((6 * 7)); seq 1 100 | sort -rn | wc -l; echo shell | tr a-z A-Z; \
                  ls /usr/lib; cat /nonexistent 2>/dev/null; echo \"cat $?\"";
    let actual = run(&os(), &["/bin/sh", "-c", script]);
    assert_eq!(actual, "42\n100\nSHELL\nlibgreet.so\nplugin.so\ncat 1\nstatus 0\n");
}

/// A library is translated and compiled once for a host, whichever program maps it.
#[test]
fn a_library_is_compiled_once_and_shared_between_programs() {
    let host = Arc::new(Host::new().unwrap_or_else(|e| panic!("create host: {e:?}")));
    let os = WasmOs::with_host(Arc::clone(&host), 256 << 20);
    assert_eq!(run(&os, &["/bin/echo", "one"]), "one\nstatus 0\n");
    // The program and the dynamic linker, which is also its libc.
    let first = os.module_cache_stats();
    assert_eq!((first.misses, first.hits), (2, 0), "{first:?}");

    // Another process of the same program compiles nothing.
    assert_eq!(run(&os, &["/bin/echo", "two"]), "two\nstatus 0\n");
    let second = os.module_cache_stats();
    assert_eq!((second.misses, second.hits), (2, 2), "{second:?}");

    // Another program brings itself and its two libraries, and shares libc: three files
    // compiled, and the fourth taken from the first program. Its child that runs it again
    // compiles nothing either.
    let want = format!("{}status 0\n", expected("dyn/dynamic.expected"));
    assert_eq!(run(&os, &["/bin/dynamic"]), want);
    let third = os.module_cache_stats();
    assert_eq!(third.misses, 5, "{third:?}");
    assert!(third.hits > second.hits, "{third:?}");
}

/// A dynamic linker is a program too: given another program, it maps and runs it; asked to
/// list one's libraries, it does what `ldd` is.
#[test]
fn a_dynamic_linker_runs_as_a_command() {
    let want = "libgreet: loaded\nprogram: constructors\nexec: dynamic with 7 shared, 20 + 22 = 42\n\
                program: destructors\nlibgreet: unloaded\nstatus 9\n";
    assert_eq!(run(&os(), &[LINKER, "/bin/dynamic", "child"]), want);

    let listed = run(&os(), &[LINKER, "--list", "/bin/dynamic"]);
    assert!(listed.contains("libgreet.so => /usr/lib/libgreet.so"), "{listed}");
    assert!(listed.ends_with("status 0\n"), "{listed}");
}

fn scratch_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    std::env::temp_dir().join(format!("wasmos-rv64-dynamic-{name}-{}-{nanos}", std::process::id()))
}

/// Each file has a cache entry of its own on disk: a second host compiles none of them.
#[test]
fn every_object_has_a_cache_entry_on_disk() {
    let cache_dir = scratch_dir("cache");
    let want = format!("{}status 0\n", expected("dyn/dynamic.expected"));
    for (pass, expect_hits) in [(1_u8, 0_usize), (2, 4)] {
        let host = Arc::new(
            Host::with_cache_dir(Some(&cache_dir)).unwrap_or_else(|e| panic!("pass {pass}: {e:?}")),
        );
        let os = WasmOs::with_host(Arc::clone(&host), 256 << 20);
        assert_eq!(run(&os, &["/bin/dynamic"]), want, "pass {pass}");
        // The program, the dynamic linker, the library and the plugin.
        assert_eq!(host.cache_stats().map(|(hits, _)| hits), Some(expect_hits), "pass {pass}");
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
            path.copy_from_slice(b"/lib/ld-none-riscv64.so.1");
        }
        elf
    });
    let out = run_in(&os(), base, &["/bin/sh", "-c", "/bin/dynamic; echo \"status $?\""]);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "status 127\n", "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not found"), "{}", String::from_utf8_lossy(&out.stderr));
}
