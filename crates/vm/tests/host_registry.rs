//! M8-01: one Host and the OSes on it. The Host's registry lists every OS from `create_os` until
//! the `Os` is gone, and two OSes that run the same executable at the same time run one
//! compiled copy of it (`docs/arch.md` §3.4, §13.1; `docs/arch-plan.md` M8-01).

#![allow(clippy::panic)]

mod support;

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use support::{
    BaseImage, Console, OsConfig, OsState, WasmProg, new_host, start_os, strs, test_runtime,
    wasm_config,
};
use wasmos_vm::{OsInfo, console_input};

const MEMORY_MAX: u64 = 64 << 20;

fn busybox() -> Arc<[u8]> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures/dyncall/busybox-v2.wasm");
    Arc::from(fs::read(path).unwrap_or_else(|e| panic!("read busybox-v2.wasm: {e}")))
}

/// A root with busybox as `/bin/busybox` and `/bin/sh`.
fn busybox_root(busybox: &Arc<[u8]>) -> BaseImage {
    let mut root = BaseImage::new();
    root.insert_file("/bin/busybox", 0o755, Arc::clone(busybox));
    root.insert_symlink("/bin/sh", "/bin/busybox");
    root
}

#[test]
fn two_running_oses_share_one_compiled_busybox() {
    let host = new_host();
    let busybox = busybox();
    assert_eq!(host.os_count(), 0);

    let outputs = test_runtime().block_on(async {
        let mut running = Vec::new();
        for name in ["a", "b"] {
            // Each shell waits for a line on its console, so both OSes run at once until the
            // test sends one.
            let (writer, input) = console_input();
            let config = OsConfig {
                rootfs: busybox_root(&busybox),
                argv: strs(&["/bin/sh", "-c", &format!("read line; echo \"$line-{name}\"")]),
                env: strs(&["PATH=/bin"]),
                memory_max: MEMORY_MAX,
                console: Console { input: Some(input), ..Console::default() },
                ..OsConfig::default()
            };
            running.push((start_os(&host, config).await, writer));
        }

        let ids: Vec<_> = running.iter().map(|(handle, _)| handle.id()).collect();
        assert_ne!(ids.first(), ids.get(1), "each OS has its own id");
        let listed = host.oses();
        assert_eq!(listed.iter().map(|info| info.id).collect::<Vec<_>>(), ids);
        for info in &listed {
            assert_eq!(info.state, OsState::Running, "{info:?}");
            assert_eq!(info.memory_max, MEMORY_MAX);
            assert!(info.memory_used > 0, "a running OS is charged for something: {info:?}");
        }

        // Both main processes are loaded: busybox was compiled once, for the first OS, and
        // the second loaded the same module from the Host's cache.
        let stats = host.module_cache_stats();
        assert_eq!((stats.entries, stats.misses), (1, 1), "one compiled copy: {stats:?}");
        assert!(stats.hits >= 1, "the second OS took busybox from the cache: {stats:?}");

        let mut outputs = Vec::new();
        for (handle, writer) in running {
            writer
                .write_all(b"go\n")
                .await
                .unwrap_or_else(|e| panic!("console write: {e:?}"));
            writer.close();
            outputs.push(handle.wait().await);
        }
        outputs
    });

    let stdout: Vec<_> = outputs.iter().map(|out| String::from_utf8_lossy(&out.stdout)).collect();
    assert_eq!(stdout, ["go-a\n", "go-b\n"], "{outputs:?}");
    assert!(outputs.iter().all(|out| out.exit_code == 0), "{outputs:?}");
    assert_eq!(host.os_count(), 0, "a dropped OS leaves the registry");
    assert_eq!(host.module_cache_stats().misses, 1);
}

#[test]
fn the_registry_lists_an_os_from_create_until_it_is_dropped() {
    let host = new_host();
    let wasm = WasmProg::new().finish();

    // A configuration `create_os` refuses makes no OS.
    let refused = OsConfig { vcpus: 0, ..wasm_config(&wasm, &[], &[], b"") };
    assert!(host.create_os(refused).is_err());
    assert_eq!(host.os_count(), 0);

    // An OS that never starts is listed as created, and leaves when it is dropped.
    let os = host
        .create_os(wasm_config(&wasm, &[], &[], b""))
        .unwrap_or_else(|e| panic!("create_os: {e:?}"));
    let first = os.id();
    let info = host.os_info(first).unwrap_or_else(|| panic!("a created OS is listed"));
    let expected = OsInfo {
        id: first,
        state: OsState::Created,
        vcpus: 1,
        memory_max: 128 << 20,
        memory_used: info.memory_used,
    };
    assert_eq!(info, expected);
    drop(os);
    assert_eq!(host.os_info(first), None);

    // An OS that has ended is still listed while something holds it, then never again; the
    // next OS has a new id.
    let os = test_runtime().block_on(async {
        let handle = start_os(&host, wasm_config(&wasm, &[], &[], b"")).await;
        let os = Arc::clone(handle.os());
        assert_eq!(handle.wait().await.exit_code, 0);
        os
    });
    assert!(os.id() > first, "{:?} after {first:?}", os.id());
    assert_eq!(host.os_info(os.id()).map(|info| info.state), Some(OsState::Ended));
    assert_eq!(host.os_count(), 1);
    drop(os);
    assert_eq!(host.os_count(), 0);
    assert!(host.oses().is_empty());
}
