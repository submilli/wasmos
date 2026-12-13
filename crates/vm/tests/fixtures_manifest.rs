//! Verifies that every committed binary fixture under `tests/fixtures/` is recorded in
//! `manifest.json` with its SHA-256 digest, a non-empty toolchain digest, and a valid
//! ABI v2 `submilli.target` header (plan issue M0-16). A `linux/riscv64` `.elf` fixture has no
//! header of its own: the kernel must translate it into a module that has one.

#![allow(clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use sha2::{Digest, Sha256};
use wasmos_vm::{Host, HostConfig};

fn collect_binaries(dir: &Path, root: &Path, out: &mut BTreeSet<String>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()));
    for entry in entries {
        let entry = entry.unwrap_or_else(|e| panic!("dir entry: {e}"));
        let path = entry.path();
        if path.is_dir() {
            collect_binaries(&path, root, out);
        } else if matches!(
            path.extension().and_then(|s| s.to_str()),
            Some("wasm" | "so" | "elf")
        ) {
            let rel = path
                .strip_prefix(root)
                .unwrap_or_else(|e| panic!("strip_prefix: {e}"))
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel);
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[test]
fn every_committed_fixture_names_its_toolchain_digest_and_validates_as_abi_v2() {
    let fixtures_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../kernel/tests/fixtures");
    let manifest_path = fixtures_dir.join("manifest.json");
    let raw = fs::read_to_string(&manifest_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", manifest_path.display()));
    let manifest: Value =
        serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse manifest.json: {e}"));

    assert_eq!(manifest.get("schema_version").and_then(Value::as_u64), Some(1));
    assert_eq!(manifest.get("abi_major").and_then(Value::as_u64), Some(2));

    let toolchains = manifest
        .get("toolchains")
        .and_then(Value::as_object)
        .unwrap_or_else(|| panic!("manifest.toolchains must be an object"));
    let mut tc_digests = BTreeMap::new();
    for (k, v) in toolchains {
        let d = v
            .get("digest")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("toolchain {k} missing digest"));
        assert!(!d.trim().is_empty(), "toolchain {k} has empty digest");
        tc_digests.insert(k.clone(), d.to_string());
    }

    let entries = manifest
        .get("fixtures")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("manifest.fixtures must be an array"));
    assert!(!entries.is_empty(), "manifest.fixtures must not be empty");

    let host = Host::new(HostConfig::default()).unwrap_or_else(|e| panic!("create Host: {e:?}"));
    let mut recorded = BTreeSet::new();

    for entry in entries {
        let rel = entry
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("fixture entry missing path: {entry}"));
        assert!(
            recorded.insert(rel.to_string()),
            "duplicate fixture entry in manifest.json: {rel}"
        );

        let tc_key = entry
            .get("toolchain")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{rel}: missing toolchain"));
        let tc_digest = entry
            .get("toolchain_digest")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{rel}: missing toolchain_digest"));
        assert_eq!(
            tc_digests.get(tc_key).map(String::as_str),
            Some(tc_digest),
            "{rel}: toolchain_digest does not match toolchains[{tc_key}]"
        );

        let bytes = fs::read(fixtures_dir.join(rel))
            .unwrap_or_else(|e| panic!("{rel}: failed to read: {e}"));
        assert_eq!(
            entry.get("sha256").and_then(Value::as_str),
            Some(sha256_hex(&bytes).as_str()),
            "{rel}: sha256 mismatch with manifest.json"
        );
        assert_eq!(
            entry.get("size").and_then(Value::as_u64),
            u64::try_from(bytes.len()).ok(),
            "{rel}: size mismatch with manifest.json"
        );
        // A RISC-V shared object is no program: the kernel translates it when a dynamic
        // linker maps it, which `rv64_dynamic.rs` has it do.
        if entry.get("object").and_then(Value::as_bool) == Some(true) {
            assert!(rel.ends_with(".elf"), "{rel}: only a RISC-V fixture can be an object");
            continue;
        }
        let (_, hdr) = host
            .compile(&bytes)
            .unwrap_or_else(|e| panic!("{rel}: failed ABI v2 validation: {e:?}"));
        assert_eq!(hdr.major, 2, "{rel}: expected ABI major 2");
    }

    let mut on_disk = BTreeSet::new();
    collect_binaries(&fixtures_dir, &fixtures_dir, &mut on_disk);
    assert_eq!(
        on_disk, recorded,
        "committed binaries under tests/fixtures/ must match manifest.json exactly"
    );
}
