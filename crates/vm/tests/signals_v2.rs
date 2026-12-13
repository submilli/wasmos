//! ABI v2 signal delivery, end to end: C programs built against the v2 libc run under the
//! kernel and their output is compared with `tests/fixtures/signals/NAME.expected`.
//!
//! The same programs pass against the toolchain's own test host
//! (`musl/1.2.5/tests/sigtest` in the toolchain repository), which plays the kernel's part.
//! Passing here as well means the two sides agree on `docs/abi.md` section 10.
//!
//! See `tests/fixtures/signals/README.md` for how the binaries were built.

// A failed step in a test should stop it with a message.
#![allow(clippy::panic)]

use std::path::PathBuf;
use std::sync::Arc;

use wasmos_kernel::vfs::BaseImage;
use wasmos_vm::{Host, HostConfig, OsConfig};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures/signals")
        .join(name)
}

fn check(name: &str) {
    let wasm = std::fs::read(fixture(&format!("{name}.wasm")))
        .unwrap_or_else(|e| panic!("read {name}.wasm: {e}"));
    let expected = std::fs::read_to_string(fixture(&format!("{name}.expected")))
        .unwrap_or_else(|e| panic!("read {name}.expected: {e}"));

    let host = Arc::new(
        Host::new(HostConfig::default()).unwrap_or_else(|e| panic!("create host: {e:?}")),
    );
    let path = format!("/bin/{name}");
    let mut rootfs = BaseImage::new();
    rootfs.insert_file(&path, 0o755, wasm);
    let os = host
        .create_os(OsConfig {
            rootfs,
            argv: vec![path],
            memory_max: 64 << 20,
            ..OsConfig::default()
        })
        .unwrap_or_else(|e| panic!("create OS: {e:?}"));
    // The kernel sleeps on a Tokio timer when every thread is blocked.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap_or_else(|e| panic!("create runtime: {e}"));
    let out = runtime
        .block_on(os.run())
        .unwrap_or_else(|e| panic!("{name} failed to run: {e:?}"));
    let actual = format!(
        "{}status {}\n",
        String::from_utf8_lossy(&out.stdout),
        out.exit_code
    );
    assert_eq!(actual, expected, "{name}: output differs");
}

#[test]
fn raise_runs_the_handler_before_returning() {
    check("raise");
}

#[test]
fn siginfo_and_ucontext() {
    check("siginfo");
}

#[test]
fn blocked_signal_is_delivered_when_unblocked() {
    check("mask");
}

#[test]
fn nodefer_and_resethand() {
    check("resethand");
}

#[test]
fn nested_handlers() {
    check("nested");
}

#[test]
fn alternate_stack() {
    check("altstack");
}

#[test]
fn siglongjmp_out_of_a_handler() {
    check("longjmp");
}

#[test]
fn sigsuspend_restores_the_original_mask() {
    check("sigsuspend");
}

#[test]
fn handler_edits_the_mask_it_returns_to() {
    check("ucmask");
}

#[test]
fn interrupted_read_restarts_or_fails_with_eintr() {
    check("restart_thread");
}

#[test]
fn fork_is_refused_inside_a_handler() {
    check("fork_in_handler");
}
