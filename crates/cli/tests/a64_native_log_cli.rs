//! End-to-end CLI tests for `WASMOS_A64_NATIVE_LOG`, `WASMOS_A64_NATIVE=0`, warm-cache
//! reporting, and `wasmos inspect` AArch64 own-code status (`SUB-2739`).

#![allow(clippy::panic)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::SystemTime;

mod common;
use common::append_tar_file;

#[test]
fn cli_reports_aarch64_own_code_status_cold_warm_and_disabled() {
    let fixture_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures/aarch64/torture.elf");
    let torture = fs::read(&fixture_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", fixture_path.display()));

    let mut tar = Vec::new();
    append_tar_file(&mut tar, "bin/torture", 0o755, &torture);
    tar.resize(tar.len().saturating_add(1024), 0);

    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let work = std::env::temp_dir().join(format!(
        "wasmos-cli-a64-native-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&work).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let tar_path = work.join("rootfs.tar");
    let store_dir = work.join("store");
    let cache_dir = work.join("cache");
    let log_file = work.join("a64.log");
    fs::write(&tar_path, &tar).unwrap_or_else(|e| panic!("write tar: {e}"));

    let bin = env!("CARGO_BIN_EXE_wasmos");
    let run_cli = |envs: &[(&str, &str)]| {
        let mut cmd = Command::new(bin);
        cmd.arg("--store-dir")
            .arg(&store_dir)
            .arg("run")
            .arg("--rm")
            .arg("--cache-dir")
            .arg(&cache_dir)
            .arg("--network")
            .arg("none")
            .arg(&tar_path)
            .arg("/bin/torture")
            .env_remove("WASMOS_A64_NATIVE")
            .env_remove("WASMOS_A64_NATIVE_LOG");
        for &(k, v) in envs {
            cmd.env(k, v);
        }
        cmd.output().unwrap_or_else(|e| panic!("spawn wasmos: {e}"))
    };

    let expect_own = wasmos_vm::a64_host_reason().is_none();

    // 1. Cold run with `WASMOS_A64_NATIVE_LOG=stderr` reports status and populates disk cache.
    let cold = run_cli(&[("WASMOS_A64_NATIVE_LOG", "stderr")]);
    assert_eq!(cold.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&cold.stderr));
    let cold_err = String::from_utf8_lossy(&cold.stderr);
    assert!(cold_err.contains("wasmos: a64-native /bin/torture:"), "got: {cold_err}");
    if expect_own {
        assert!(
            cold_err.contains(": own blocks=") && cold_err.contains(" compiled="),
            "expected own-code line on arm64, got: {cold_err}"
        );
    } else {
        assert!(
            cold_err.contains(": compiled reason="),
            "expected compiled reason on non-arm64, got: {cold_err}"
        );
    }

    // 2. Warm disk-cache hit with `WASMOS_A64_NATIVE_LOG=<file>` logs the cached report.
    let log_str = log_file.to_string_lossy().to_string();
    let warm = run_cli(&[("WASMOS_A64_NATIVE_LOG", &log_str)]);
    assert_eq!(warm.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&warm.stderr));
    assert!(warm.stderr.is_empty(), "expected clean stderr when logging to file");
    let logged = fs::read_to_string(&log_file).unwrap_or_else(|e| panic!("read log: {e}"));
    assert!(logged.contains("wasmos: a64-native /bin/torture:"), "log file: {logged}");
    if expect_own {
        assert!(logged.contains(": own blocks="), "log file: {logged}");
    }

    // 3. `WASMOS_A64_NATIVE=0` reports disabled reason explicitly.
    let disabled = run_cli(&[("WASMOS_A64_NATIVE", "0"), ("WASMOS_A64_NATIVE_LOG", "stderr")]);
    assert_eq!(disabled.status.code(), Some(0));
    let disabled_err = String::from_utf8_lossy(&disabled.stderr);
    assert!(
        disabled_err.contains("compiled reason=\"disabled by WASMOS_A64_NATIVE=0\""),
        "expected env disable reason, got: {disabled_err}"
    );

    // 4. With `WASMOS_A64_NATIVE_LOG` unset, normal execution is quiet.
    let quiet = run_cli(&[]);
    assert_eq!(quiet.status.code(), Some(0));
    assert!(quiet.stderr.is_empty(), "expected empty stderr, got: {}", String::from_utf8_lossy(&quiet.stderr));

    // 5. `wasmos inspect` JSON includes `aarch64_native`.
    let inspect = Command::new(bin)
        .arg("--store-dir")
        .arg(&store_dir)
        .arg("inspect")
        .arg(&fixture_path)
        .env("WASMOS_CACHE_DIR", &cache_dir)
        .env_remove("WASMOS_A64_NATIVE")
        .env_remove("WASMOS_A64_NATIVE_LOG")
        .output()
        .unwrap_or_else(|e| panic!("spawn wasmos inspect: {e}"));
    assert_eq!(inspect.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&inspect.stderr));
    let doc: serde_json::Value = serde_json::from_slice(&inspect.stdout)
        .unwrap_or_else(|e| panic!("parse inspect json: {e}"));
    let native = doc.get("aarch64_native").unwrap_or_else(|| panic!("missing aarch64_native: {doc}"));
    assert_eq!(native.get("built"), Some(&serde_json::json!(true)));
    assert!(native.get("blocks_built").and_then(serde_json::Value::as_u64).unwrap_or(0) > 0);
    assert_eq!(
        native.get("mode"),
        Some(&serde_json::json!(if expect_own { "own" } else { "compiled" }))
    );

    let _ = fs::remove_dir_all(&work);
}
