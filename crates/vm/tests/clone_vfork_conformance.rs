//! End-to-end VM verification for the ABI v2 `clone`/`vfork`/`clone3` WebAssembly fixture
//! compiled with toolchain 0.2.11 (`docs/abi.md` §5.4, §8.2; `docs/arch-plan.md` M3-09).

#![allow(clippy::panic)]

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use wasmos_abi::TargetHeader;
use wasmos_vm::WasmOs;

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

    let mut os = WasmOs::new(64 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}"));
    let (module, hdr) = os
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
        .filter(|imp| imp.module() == "linux")
        .map(|imp| imp.name().to_string())
        .collect();
    for required in ["SYS_fork", "SYS_clone", "SYS_clone3", "SYS__syscall"] {
        assert!(
            linux_imports.contains(required),
            "clone_vfork.wasm must import linux.{required}; got {linux_imports:?}"
        );
    }

    os.register_multicall_binary("/bin/busybox", &["/bin/true"], &busybox)
        .unwrap_or_else(|e| panic!("register busybox: {e:?}"));
    os.register_binary("/bin/clone_vfork", &wasm)
        .unwrap_or_else(|e| panic!("register clone_vfork: {e:?}"));

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap_or_else(|e| panic!("create runtime: {e}"));
    let out = runtime
        .block_on(os.run_registered("/bin/clone_vfork", &["/bin/clone_vfork"], &["PATH=/bin"], b""))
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
    assert_eq!(os.host().live_address_spaces(), 0);
}
