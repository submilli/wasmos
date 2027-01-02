//! End-to-end VM verification for the ABI v2 `clone`/`vfork`/`clone3` WebAssembly fixture
//! compiled with toolchain 0.2.11 (`docs/abi.md` §5.4, §8.2; `docs/arch-plan.md` M3-09).

#![allow(clippy::panic)]

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use wasmos_abi::TargetHeader;
use wasmos_kernel::vfs::BaseImage;
use wasmos_vm::{Host, HostConfig, OsConfig};

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../kernel/tests/fixtures")
}

#[test]
fn clone_vfork_fixture_exercises_all_four_fork_imports_and_matches_expected() {
    let dir = fixtures_dir();
    let wasm = fs::read(dir.join("fork_exec/clone_vfork.wasm"))
        .unwrap_or_else(|e| panic!("read clone_vfork.wasm: {e}"));
    let busybox = fs::read(dir.join("dyncall/busybox-v2.wasm"))
        .unwrap_or_else(|e| panic!("read busybox-v2.wasm: {e}"));
    let expected = fs::read_to_string(dir.join("fork_exec/clone_vfork.expected"))
        .unwrap_or_else(|e| panic!("read clone_vfork.expected: {e}"));

    let host = Arc::new(
        Host::new(HostConfig::default()).unwrap_or_else(|e| panic!("Host::new: {e:?}")),
    );
    let (module, hdr) = host
        .compile(&wasm)
        .unwrap_or_else(|e| panic!("compile clone_vfork.wasm: {e:?}"));
    assert_eq!(hdr.major, 2);
    assert_ne!(
        hdr.flags & TargetHeader::FLAG_FORK_INSTRUMENTED,
        0,
        "clone_vfork.wasm must carry FLAG_FORK_INSTRUMENTED"
    );

    let linux_imports: BTreeSet<String> = module
        .imports()
        .iter()
        .filter(|imp| imp.module == "linux")
        .map(|imp| imp.name.clone())
        .collect();
    for required in ["SYS_fork", "SYS_clone", "SYS_clone3", "SYS__syscall"] {
        assert!(
            linux_imports.contains(required),
            "clone_vfork.wasm must import linux.{required}; got {linux_imports:?}"
        );
    }

    host.compile(&busybox).unwrap_or_else(|e| panic!("compile busybox: {e:?}"));
    let busybox: Arc<[u8]> = Arc::from(busybox);
    let mut rootfs = BaseImage::new();
    rootfs.insert_file("/bin/busybox", 0o755, Arc::clone(&busybox));
    rootfs.insert_file("/bin/true", 0o755, busybox);
    rootfs.insert_file("/bin/clone_vfork", 0o755, wasm);
    let cfg = OsConfig {
        rootfs,
        argv: vec!["/bin/clone_vfork".to_string()],
        env: vec!["PATH=/bin".to_string()],
        memory_max: 64 << 20,
        ..OsConfig::default()
    };

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap_or_else(|e| panic!("create runtime: {e}"));
    let out = runtime
        .block_on(Arc::clone(&host).create_os(cfg).unwrap_or_else(|e| panic!("create_os: {e:?}")).run())
        .unwrap_or_else(|e| panic!("run clone_vfork: {e:?}"));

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
    assert_eq!(host.live_address_spaces(), 0);
}
