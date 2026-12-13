//! `SYS_spawn` end to end (`docs/abi.md` section 9).
//!
//! `fixtures/spawn/spawn.c` uses `posix_spawn`, `posix_spawnp`, `system` and `popen` from the
//! v2 libc, which implements them with one `SYS_spawn` each. busybox is installed as `/bin/sh`
//! and its applets. See `tests/fixtures/spawn/README.md` for how the binary was built.

// A failed step in a test should stop it with a message.
#![allow(clippy::panic)]

use std::path::PathBuf;
use std::sync::Arc;

use wasmos_abi::TargetHeader;
use wasmos_kernel::vfs::BaseImage;
use wasmos_vm::{Host, HostConfig, OsConfig};

fn fixture(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures")
        .join(rel)
}

fn read(rel: &str) -> Vec<u8> {
    std::fs::read(fixture(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

/// The import section names every function the module imports; the fixture must not import
/// `SYS_fork` at all.
fn imports_fork(wasm: &[u8]) -> bool {
    wasm.windows(b"SYS_fork".len()).any(|w| w == b"SYS_fork")
}

#[test]
fn a_program_that_only_spawns_has_no_fork_instrumentation() {
    let wasm = read("spawn/spawn.wasm");
    let host = Host::new(HostConfig::default()).unwrap_or_else(|e| panic!("create host: {e:?}"));
    let (_, hdr) = host
        .compile(&wasm)
        .unwrap_or_else(|e| panic!("compile spawn.wasm: {e:?}"));
    assert_eq!(hdr.flags & TargetHeader::FLAG_FORK_INSTRUMENTED, 0);
    assert!(!imports_fork(&wasm), "spawn.wasm imports SYS_fork");
}

#[test]
fn posix_spawn_system_and_popen() {
    let spawn = read("spawn/spawn.wasm");
    let busybox = read("dyncall/busybox-v2.wasm");
    let expected = std::fs::read_to_string(fixture("spawn/spawn.expected"))
        .unwrap_or_else(|e| panic!("read spawn.expected: {e}"));

    let busybox = Arc::<[u8]>::from(busybox);
    let mut rootfs = BaseImage::new();
    for path in ["/bin/busybox", "/bin/sh", "/bin/echo", "/bin/pwd", "/bin/true"] {
        rootfs.insert_file(path, 0o755, Arc::clone(&busybox));
    }
    rootfs.insert_file("/bin/spawn", 0o755, spawn);
    let host = Arc::new(
        Host::new(HostConfig::default()).unwrap_or_else(|e| panic!("create host: {e:?}")),
    );
    let os = host
        .create_os(OsConfig {
            rootfs,
            argv: vec!["/bin/spawn".to_string()],
            env: vec!["PATH=/bin".to_string()],
            memory_max: 256 << 20,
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
        .unwrap_or_else(|e| panic!("spawn failed to run: {e:?}"));
    let actual = format!(
        "{}status {}\n",
        String::from_utf8_lossy(&out.stdout),
        out.exit_code
    );
    assert_eq!(
        actual,
        expected,
        "output differs; stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
