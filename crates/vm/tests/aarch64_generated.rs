//! Code a translated `linux/aarch64` program generates at run time (`docs/arch.md` §8.16,
//! `docs/abi.md` §18.12): `fixtures/aarch64/dyn/jit.c` maps executable memory, writes
//! instructions into it and calls them, as a JavaScript engine does. `jitstatic.elf` is the
//! same program linked statically.

// A failed step in a test should stop it with a message.
#![allow(clippy::panic, clippy::arithmetic_side_effects)]

mod support;

use std::path::PathBuf;
use std::sync::Arc;

use support::{BaseImage, OsConfig, new_host, run_os_blocking, strs};

fn read(rel: &str) -> Arc<[u8]> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../kernel/tests/fixtures/aarch64").join(rel);
    Arc::from(std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display())))
}

/// The output of `/bin/jit`, which is `program`, followed by a `status N` line, in a root
/// with Alpine's dynamic linker.
fn run(program: &str, argv: &[&str]) -> String {
    let mut base = BaseImage::new();
    base.insert_file("/lib/ld-musl-aarch64.so.1", 0o755, read("alpine/ld-musl-aarch64.elf"));
    base.insert_symlink("/lib/libc.musl-aarch64.so.1", "ld-musl-aarch64.so.1");
    base.insert_file("/bin/jit", 0o755, read(program));
    base.insert_file("/usr/lib/libgreet.so", 0o755, read("dyn/libgreet.elf"));
    let cfg = OsConfig {
        rootfs: base,
        argv: strs(argv),
        env: strs(&["PATH=/bin"]),
        memory_max: 256 << 20,
        ..OsConfig::default()
    };
    let out = run_os_blocking(&new_host(), cfg).unwrap_or_else(|e| panic!("{argv:?}: {e:?}"));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.is_empty(), "{argv:?} wrote to stderr:\n{stderr}\ncrashes: {:#?}", out.crashes);
    format!("{}status {}\n", String::from_utf8_lossy(&out.stdout), out.exit_code)
}

/// The program calls code it wrote, which calls back into the program and into itself, runs
/// long enough to be translated, is changed in place, makes a system call, faults with a
/// handler that repairs the fault from the exact registers, is interrupted by a signal, runs
/// on a second thread and in a `fork` child, makes a `fork` and a thread and returns from a
/// handler with its own `svc` (`clone`, `rt_sigreturn`), and faults once its pages are not
/// executable.
#[test]
fn a_translated_program_runs_the_code_it_generates() {
    let want = format!("{}status 0\n", String::from_utf8_lossy(&read("dyn/jit.expected")));
    assert_eq!(run("dyn/jit.elf", &["/bin/jit"]), want);
}

/// The same program linked statically, which has no directory of modules: an address none of
/// its tables has runs generated code (`docs/abi.md` §18.12). It prints what the dynamically
/// linked one does, but for the library a static program cannot open.
#[test]
fn a_statically_linked_program_runs_the_code_it_generates() {
    let dynamic = String::from_utf8_lossy(&read("dyn/jit.expected")).into_owned();
    let mut want: String = dynamic
        .lines()
        .filter(|line| !line.starts_with("libgreet:") && !line.starts_with("after a library's code:"))
        .map(|line| format!("{line}\n"))
        .collect();
    want.push_str("after a library's code: no room\nstatus 0\n");
    assert_eq!(run("dyn/jitstatic.elf", &["/bin/jit"]), want);
}
