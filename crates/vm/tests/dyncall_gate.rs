//! Dynamic-call gates under the kernel (`docs/abi.md` section 12.1).
//!
//! `postlink` replaces every indirect call with a call to a gate. A target below `DYN_BASE`
//! goes through the function table as before; a target at or above it is RV64 code and goes
//! to the kernel through `submilli.dyncall_<sig>`, which interprets it. The fixture calls an
//! address where nothing is mapped, so the first fetch is a segmentation fault; calls that
//! run code are in `rv64_dyncall_calls.rs`.
//!
//! The signal tests in `signals_v2.rs` run gated binaries too: libc calls every handler
//! through a gate.
//!
//! See `tests/fixtures/dyncall/README.md` for how the binaries were built.

// A failed step in a test should stop it with a message.
#![allow(clippy::panic)]

use std::path::PathBuf;
use std::sync::Arc;

use wasmos_kernel::vfs::BaseImage;
use wasmos_vm::{Host, HostConfig, OsConfig};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures/dyncall")
        .join(name)
}

/// Run a fixture with `argv` and return its output followed by `status N`.
fn run(wasm_name: &str, argv: &[&str]) -> String {
    let wasm =
        std::fs::read(fixture(wasm_name)).unwrap_or_else(|e| panic!("read {wasm_name}: {e}"));
    let host = Arc::new(
        Host::new(HostConfig::default()).unwrap_or_else(|e| panic!("create Host: {e:?}")),
    );
    let exe = argv.first().copied().unwrap_or("/bin/app");
    let mut rootfs = BaseImage::new();
    rootfs.insert_file(exe, 0o755, wasm);
    let cfg = OsConfig {
        rootfs,
        argv: argv.iter().map(|a| (*a).to_string()).collect(),
        memory_max: 256 << 20,
        ..OsConfig::default()
    };
    // The kernel sleeps on a Tokio timer when every thread is blocked.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap_or_else(|e| panic!("create runtime: {e}"));
    let out = runtime
        .block_on(host.create_os(cfg).unwrap_or_else(|e| panic!("create OS: {e:?}")).run())
        .unwrap_or_else(|e| panic!("{wasm_name} failed to run: {e:?}"));
    format!(
        "{}status {}\n",
        String::from_utf8_lossy(&out.stdout),
        out.exit_code
    )
}

/// Run `NAME.wasm` and compare with `NAME.expected`.
fn check(name: &str) {
    let expected = std::fs::read_to_string(fixture(&format!("{name}.expected")))
        .unwrap_or_else(|e| panic!("read {name}.expected: {e}"));
    let path = format!("/bin/{name}");
    let actual = run(&format!("{name}.wasm"), &[path.as_str()]);
    assert_eq!(actual, expected, "{name}: output differs");
}

#[test]
fn table_target_is_called_and_unmapped_dynamic_target_is_sigsegv() {
    check("dyncall");
}

/// The call through the pointer is both gated and a fork call site: the frames above the
/// gate unwind and rewind through it, in the parent and in the child.
#[test]
fn fork_through_a_function_pointer() {
    check("fork_through_pointer");
}

/// A whole program: busybox built for ABI v2, gated and fork-instrumented, running a shell
/// script that forks for a pipeline, a command substitution and a subshell. Its applets are
/// called through a table of function pointers, so every one of them goes through a gate.
#[test]
fn busybox_runs_a_shell_script() {
    let script = "echo hello; echo a b c | wc -w; x=$(echo sub); echo \"got $x\"; \
                  (exit 3); echo \"status $?\"; \
                  for i in 1 2 3; do echo $i; done | sort -r | head -2";
    let actual = run("busybox-v2.wasm", &["/bin/busybox", "sh", "-c", script]);
    assert_eq!(actual, "hello\n3\ngot sub\nstatus 3\n3\n2\nstatus 0\n");
}
