//! Deterministic, socket-free lifecycle and ABI enforcement tests for `wpkg`.

mod support;

use std::fs;

use serde_json::json;

use support::{
    build_tgz, build_tgz_with_links, minimal_wasm_with_abi, temp_root, write_rootfs_abi,
    MockRegistry,
};
use wpkg::db::PkgDb;
use wpkg::model::PkgSpec;
use wpkg::ops::Wpkg;

#[test]
fn full_lifecycle_install_deps_upgrade_remove() -> Result<(), String> {
    let reg = MockRegistry::new();
    let root = temp_root("lifecycle")?;
    write_rootfs_abi(&root, 2)?;

    let hello_v2_wasm = minimal_wasm_with_abi(2);

    let libfoo_meta = serde_json::to_vec(&json!({
        "name": "libfoo",
        "abi": 2,
        "version": "1.0.0",
        "rev": 0,
        "full_version": "1.0.0-r0",
        "tag": "v2-1.0.0-r0",
        "kind": "runtime",
        "description": "Helper library",
        "runtime_deps": [],
        "files": ["/usr/share/libfoo/data.txt", "/usr/share/shared.txt"]
    }))
    .map_err(|e| e.to_string())?;
    let libfoo_tgz = build_tgz(
        &[
            ("usr/share/libfoo/data.txt", b"foo-v1", 0o644),
            ("usr/share/shared.txt", b"shared", 0o644),
            ("usr/share/wasmos-pkg/libfoo.json", &libfoo_meta, 0o644),
        ],
        &[],
    )?;
    let (libfoo_md, libfoo_ld) =
        reg.publish_tgz_with_abi("wasmos-pkgs/libfoo", "v2-1.0.0-r0", Some(2), libfoo_tgz)?;

    let hello_v1_meta = serde_json::to_vec(&json!({
        "name": "hello",
        "abi": 2,
        "version": "1.0.0",
        "rev": 0,
        "full_version": "1.0.0-r0",
        "tag": "v2-1.0.0-r0",
        "kind": "runtime",
        "description": "Hello app",
        "runtime_deps": ["libfoo"],
        "files": ["/usr/bin/hello", "/usr/bin/hi", "/usr/share/hello-old.txt", "/usr/share/shared.txt"]
    }))
    .map_err(|e| e.to_string())?;
    let hello_v1_tgz = build_tgz(
        &[
            ("usr/bin/hello", &hello_v2_wasm, 0o755),
            ("usr/share/hello-old.txt", b"old", 0o644),
            ("usr/share/shared.txt", b"shared", 0o644),
            ("usr/share/wasmos-pkg/hello.json", &hello_v1_meta, 0o644),
        ],
        &[("usr/bin/hi", "/usr/bin/hello")],
    )?;
    let (hello1_md, hello1_ld) =
        reg.publish_tgz_with_abi("wasmos-pkgs/hello", "v2-1.0.0-r0", Some(2), hello_v1_tgz)?;

    reg.publish_index(
        2,
        "2026-01-01T00:00:00Z",
        json!([
            {
                "name": "libfoo",
                "abi": 2,
                "version": "1.0.0",
                "rev": 0,
                "full_version": "1.0.0-r0",
                "tag": "v2-1.0.0-r0",
                "kind": "runtime",
                "description": "Helper library",
                "runtime_deps": [],
                "image": format!("{}/wasmos-pkgs/libfoo@{libfoo_md}", reg.host),
                "manifest_digest": libfoo_md,
                "layer_digest": libfoo_ld
            },
            {
                "name": "hello",
                "abi": 2,
                "version": "1.0.0",
                "rev": 0,
                "full_version": "1.0.0-r0",
                "tag": "v2-1.0.0-r0",
                "kind": "runtime",
                "description": "Hello app",
                "runtime_deps": ["libfoo"],
                "image": format!("{}/wasmos-pkgs/hello@{hello1_md}", reg.host),
                "manifest_digest": hello1_md,
                "layer_digest": hello1_ld
            }
        ]),
    )?;

    let wpkg = Wpkg::new(PkgDb::new(root.clone()), reg.client("wasmos-pkgs"));
    let mut buf = Vec::new();

    wpkg.install(&[PkgSpec::parse("hello")?], false, &mut buf)?;
    assert_eq!(
        fs::read(root.join("usr/bin/hello")).map_err(|e| e.to_string())?,
        hello_v2_wasm
    );
    assert!(root.join("usr/bin/hi").symlink_metadata().is_ok());
    assert!(root.join("usr/share/libfoo/data.txt").is_file());
    assert!(root.join("usr/share/hello-old.txt").is_file());

    // Removing `libfoo` must fail while `hello` depends on it.
    assert!(wpkg
        .remove(&["libfoo".to_string()], false, &mut buf)
        .is_err());

    // Publish `hello` v2-2.0.0-r0 (drops `hello-old.txt` and `hi`) and upgrade.
    let mut hello_v2_wasm_new = hello_v2_wasm;
    hello_v2_wasm_new.extend_from_slice(&[0x00, 0x01, 0x00]);
    let hello_v2_meta = serde_json::to_vec(&json!({
        "name": "hello",
        "abi": 2,
        "version": "2.0.0",
        "rev": 0,
        "full_version": "2.0.0-r0",
        "tag": "v2-2.0.0-r0",
        "kind": "runtime",
        "description": "Hello app v2",
        "runtime_deps": ["libfoo"],
        "files": ["/usr/bin/hello", "/usr/share/shared.txt"]
    }))
    .map_err(|e| e.to_string())?;
    let hello_v2_tgz = build_tgz(
        &[
            ("usr/bin/hello", &hello_v2_wasm_new, 0o755),
            ("usr/share/shared.txt", b"shared", 0o644),
            ("usr/share/wasmos-pkg/hello.json", &hello_v2_meta, 0o644),
        ],
        &[],
    )?;
    let (hello2_md, hello2_ld) =
        reg.publish_tgz_with_abi("wasmos-pkgs/hello", "v2-2.0.0-r0", Some(2), hello_v2_tgz)?;
    reg.publish_index(
        2,
        "2026-01-02T00:00:00Z",
        json!([
            {
                "name": "libfoo",
                "abi": 2,
                "version": "1.0.0",
                "rev": 0,
                "full_version": "1.0.0-r0",
                "tag": "v2-1.0.0-r0",
                "kind": "runtime",
                "description": "Helper library",
                "runtime_deps": [],
                "image": format!("{}/wasmos-pkgs/libfoo@{libfoo_md}", reg.host),
                "manifest_digest": libfoo_md,
                "layer_digest": libfoo_ld
            },
            {
                "name": "hello",
                "abi": 2,
                "version": "2.0.0",
                "rev": 0,
                "full_version": "2.0.0-r0",
                "tag": "v2-2.0.0-r0",
                "kind": "runtime",
                "description": "Hello app v2",
                "runtime_deps": ["libfoo"],
                "image": format!("{}/wasmos-pkgs/hello@{hello2_md}", reg.host),
                "manifest_digest": hello2_md,
                "layer_digest": hello2_ld
            }
        ]),
    )?;

    wpkg.upgrade(&[], &mut buf)?;
    assert_eq!(
        fs::read(root.join("usr/bin/hello")).map_err(|e| e.to_string())?,
        hello_v2_wasm_new
    );
    assert!(!root.join("usr/share/hello-old.txt").exists());
    assert!(!root.join("usr/bin/hi").exists());

    // Remove `hello`: shared file must remain because `libfoo` still owns it.
    wpkg.remove(&["hello".to_string()], false, &mut buf)?;
    assert!(!root.join("usr/bin/hello").exists());
    assert!(root.join("usr/share/shared.txt").is_file());

    // Now `libfoo` can be removed cleanly, including the shared file.
    wpkg.remove(&["libfoo".to_string()], false, &mut buf)?;
    assert!(!root.join("usr/share/shared.txt").exists());
    assert!(!root.join("usr/share/libfoo/data.txt").exists());

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn rejects_v1_package_in_v2_image_and_v2_package_in_v1_image() -> Result<(), String> {
    let reg = MockRegistry::new();
    let root_v2 = temp_root("abi-v2-reject")?;
    write_rootfs_abi(&root_v2, 2)?;

    let wasm_v1 = minimal_wasm_with_abi(1);
    let wasm_v2 = minimal_wasm_with_abi(2);

    // 1. Legacy v1 package (no org.wasmos.abi annotation, no abi field in meta)
    let legacy_meta = serde_json::to_vec(&json!({
        "name": "legacy",
        "version": "1.0.0",
        "rev": 0,
        "full_version": "1.0.0-r0",
        "kind": "runtime",
        "files": ["/usr/bin/legacy"]
    }))
    .map_err(|e| e.to_string())?;
    let legacy_tgz = build_tgz(
        &[
            ("usr/bin/legacy", &wasm_v1, 0o755),
            ("usr/share/wasmos-pkg/legacy.json", &legacy_meta, 0o644),
        ],
        &[],
    )?;
    let (legacy_md, _) =
        reg.publish_tgz_with_abi("wasmos-pkgs/legacy", "1.0.0-r0", None, legacy_tgz)?;

    // 2. Explicit v1-annotated package
    let v1_meta = serde_json::to_vec(&json!({
        "name": "toolv1",
        "abi": 1,
        "version": "1.0.0",
        "rev": 0,
        "full_version": "1.0.0-r0",
        "kind": "runtime",
        "files": ["/usr/bin/toolv1"]
    }))
    .map_err(|e| e.to_string())?;
    let v1_tgz = build_tgz(
        &[
            ("usr/bin/toolv1", &wasm_v1, 0o755),
            ("usr/share/wasmos-pkg/toolv1.json", &v1_meta, 0o644),
        ],
        &[],
    )?;
    let _ = reg.publish_tgz_with_abi("wasmos-pkgs/toolv1", "v1-1.0.0-r0", Some(1), v1_tgz)?;

    // 3. Mislabeled manifest (claims ABI 2) with v1 embedded metadata
    let spoof_meta_tgz = build_tgz(
        &[
            ("usr/bin/spoof1", &wasm_v2, 0o755),
            ("usr/share/wasmos-pkg/spoof1.json", &v1_meta, 0o644),
        ],
        &[],
    )?;
    let _ =
        reg.publish_tgz_with_abi("wasmos-pkgs/spoof1", "v2-1.0.0-r0", Some(2), spoof_meta_tgz)?;

    // 4. Mislabeled manifest + metadata (claims ABI 2) containing a v1 Wasm binary
    let spoof_bin_meta = serde_json::to_vec(&json!({
        "name": "spoof2",
        "abi": 2,
        "version": "1.0.0",
        "rev": 0,
        "full_version": "1.0.0-r0",
        "kind": "runtime",
        "files": ["/usr/bin/spoof2"]
    }))
    .map_err(|e| e.to_string())?;
    let spoof_bin_tgz = build_tgz(
        &[
            ("usr/bin/spoof2", &wasm_v1, 0o755),
            ("usr/share/wasmos-pkg/spoof2.json", &spoof_bin_meta, 0o644),
        ],
        &[],
    )?;
    let _ =
        reg.publish_tgz_with_abi("wasmos-pkgs/spoof2", "v2-1.0.0-r0", Some(2), spoof_bin_tgz)?;

    reg.publish_index(2, "2026-01-01T00:00:00Z", json!([]))?;

    let wpkg_v2 = Wpkg::new(PkgDb::new(root_v2.clone()), reg.client("wasmos-pkgs"));
    let mut buf = Vec::new();

    fn assert_abi_rejected(res: Result<(), String>, label: &str) -> Result<(), String> {
        match res {
            Err(err) if err.contains("ABI mismatch") => Ok(()),
            Err(err) => Err(format!("{label}: unexpected error: {err}")),
            Ok(()) => Err(format!("{label}: expected ABI mismatch error, got Ok")),
        }
    }

    assert_abi_rejected(
        wpkg_v2.install(&[PkgSpec::parse("legacy@1.0.0-r0")?], false, &mut buf),
        "legacy v1 tag",
    )?;
    assert!(!root_v2.join("usr/bin/legacy").exists());

    assert_abi_rejected(
        wpkg_v2.install(
            &[PkgSpec::parse(&format!("legacy@{legacy_md}"))?],
            false,
            &mut buf,
        ),
        "legacy v1 digest",
    )?;
    assert!(!root_v2.join("usr/bin/legacy").exists());

    assert_abi_rejected(
        wpkg_v2.install(&[PkgSpec::parse("toolv1@v1-1.0.0-r0")?], false, &mut buf),
        "v1 package",
    )?;
    assert!(!root_v2.join("usr/bin/toolv1").exists());

    assert_abi_rejected(
        wpkg_v2.install(&[PkgSpec::parse("spoof1@v2-1.0.0-r0")?], false, &mut buf),
        "v1 metadata",
    )?;
    assert!(!root_v2.join("usr/bin/spoof1").exists());

    assert_abi_rejected(
        wpkg_v2.install(&[PkgSpec::parse("spoof2@v2-1.0.0-r0")?], false, &mut buf),
        "v1 Wasm binary header",
    )?;
    assert!(!root_v2.join("usr/bin/spoof2").exists());

    // Reverse direction: a v2 package must also be rejected in a v1 image.
    let root_v1 = temp_root("abi-v1-reject")?;
    write_rootfs_abi(&root_v1, 1)?;
    reg.publish_index(1, "2026-01-01T00:00:00Z", json!([]))?;

    let wpkg_v1 = Wpkg::new(PkgDb::new(root_v1.clone()), reg.client("wasmos-pkgs"));
    assert_abi_rejected(
        wpkg_v1.install(&[PkgSpec::parse("spoof2@v2-1.0.0-r0")?], false, &mut buf),
        "v2 package in v1 image",
    )?;
    assert!(!root_v1.join("usr/bin/spoof2").exists());

    let _ = fs::remove_dir_all(&root_v2);
    let _ = fs::remove_dir_all(&root_v1);
    Ok(())
}

#[test]
fn bearer_auth_and_multiarch_wasm64_index_selection() -> Result<(), String> {
    let reg = MockRegistry::with_bearer_token("ephemeral-ghcr-token");
    let tgz = build_tgz(&[("usr/share/doc/readme.txt", b"ok", 0o644)], &[])?;
    let (wasm64_md, wasm64_ld) =
        reg.publish_tgz_with_abi("wasmos-pkgs/docpkg", "sub-wasm64", Some(2), tgz)?;

    let oci_index = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                "platform": { "os": "linux", "architecture": "amd64" }
            },
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": wasm64_md,
                "platform": { "os": "linux", "architecture": "wasm64" }
            }
        ]
    }))
    .map_err(|e| e.to_string())?;
    reg.insert_route(
        "/v2/wasmos-pkgs/docpkg/manifests/v2-1.0.0-r0".to_string(),
        "application/vnd.oci.image.index.v1+json",
        oci_index,
    )?;

    let client = reg.client("wasmos-pkgs");
    let pulled = client.pull_package("docpkg", "v2-1.0.0-r0", Some(2))?;
    assert_eq!(pulled.manifest_digest, wasm64_md);
    assert_eq!(pulled.layer_digest, wasm64_ld);
    assert_eq!(pulled.abi_major, Some(2));
    Ok(())
}

#[test]
fn corrupted_blob_sha256_rolls_back_staged_install_without_touching_rootfs() -> Result<(), String> {
    let reg = MockRegistry::new();
    let root = temp_root("stream-rollback")?;
    write_rootfs_abi(&root, 2)?;
    let existing = root.join("usr/bin/app");
    fs::create_dir_all(root.join("usr/bin")).map_err(|e| e.to_string())?;
    fs::write(&existing, b"original-good-binary").map_err(|e| e.to_string())?;

    let meta = serde_json::to_vec(&json!({
        "name": "app",
        "abi": 2,
        "version": "1.0.0",
        "rev": 0,
        "full_version": "1.0.0-r0",
        "tag": "v2-1.0.0-r0",
        "kind": "runtime",
        "description": "App",
        "runtime_deps": [],
        "files": ["/usr/bin/app", "/usr/bin/app-new"]
    }))
    .map_err(|e| e.to_string())?;
    let good_wasm = minimal_wasm_with_abi(2);
    let good_tgz = build_tgz(
        &[
            ("usr/bin/app", &good_wasm, 0o755),
            ("usr/bin/app-new", b"new-file", 0o644),
            ("usr/share/wasmos-pkg/app.json", &meta, 0o644),
        ],
        &[],
    )?;
    let (_, expected_ld) =
        reg.publish_tgz_with_abi("wasmos-pkgs/app", "v2-1.0.0-r0", Some(2), good_tgz)?;

    // Serve a different valid gzip tarball at the same blob digest route so gzip/tar/ABI
    // succeed and the post-stream SHA-256 verification must catch the tampering and roll back.
    let tampered_tgz = build_tgz(
        &[
            ("usr/bin/app", &good_wasm, 0o755),
            ("usr/bin/app-new", b"tampered", 0o644),
            ("usr/share/wasmos-pkg/app.json", &meta, 0o644),
        ],
        &[],
    )?;
    reg.insert_route(
        format!("/v2/wasmos-pkgs/app/blobs/{expected_ld}"),
        "application/octet-stream",
        tampered_tgz,
    )?;
    reg.publish_index(2, "2026-01-01T00:00:00Z", json!([]))?;

    let wpkg = Wpkg::new(PkgDb::new(root.clone()), reg.client("wasmos-pkgs"));
    let mut buf = Vec::new();
    let err = wpkg
        .install(&[PkgSpec::parse("app@v2-1.0.0-r0")?], true, &mut buf)
        .err()
        .ok_or_else(|| "expected SHA-256 mismatch error".to_string())?;
    assert!(
        err.contains("SHA-256 mismatch"),
        "expected SHA-256 mismatch error, got: {err}"
    );
    assert_eq!(
        fs::read(&existing).map_err(|e| e.to_string())?,
        b"original-good-binary"
    );
    assert!(!root.join("usr/bin/app-new").exists());
    let state_dir = root.join("var/lib/wpkg");
    if state_dir.is_dir() {
        for entry in fs::read_dir(&state_dir).map_err(|e| e.to_string())? {
            let name = entry
                .map_err(|e| e.to_string())?
                .file_name()
                .to_string_lossy()
                .into_owned();
            assert!(
                !name.starts_with(".staging-"),
                "leftover staging dir: {name}"
            );
        }
    }
    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn streaming_install_preserves_hardlinks_across_staging_commit() -> Result<(), String> {
    let reg = MockRegistry::new();
    let root = temp_root("stream-hardlinks")?;
    write_rootfs_abi(&root, 2)?;

    let meta = serde_json::to_vec(&json!({
        "name": "tool",
        "abi": 2,
        "version": "1.0.0",
        "rev": 0,
        "full_version": "1.0.0-r0",
        "tag": "v2-1.0.0-r0",
        "kind": "runtime",
        "description": "Hardlinked tool",
        "runtime_deps": [],
        "files": ["/usr/bin/tool", "/usr/libexec/tool-alias"]
    }))
    .map_err(|e| e.to_string())?;
    let bin = minimal_wasm_with_abi(2);
    let tgz = build_tgz_with_links(
        &[
            ("usr/bin/tool", &bin, 0o755),
            ("usr/share/wasmos-pkg/tool.json", &meta, 0o644),
        ],
        &[],
        &[("usr/libexec/tool-alias", "usr/bin/tool")],
    )?;
    let _ = reg.publish_tgz_with_abi("wasmos-pkgs/tool", "v2-1.0.0-r0", Some(2), tgz)?;
    reg.publish_index(2, "2026-01-01T00:00:00Z", json!([]))?;

    let wpkg = Wpkg::new(PkgDb::new(root.clone()), reg.client("wasmos-pkgs"));
    let mut buf = Vec::new();
    wpkg.install(&[PkgSpec::parse("tool@v2-1.0.0-r0")?], false, &mut buf)?;

    let p1 = root.join("usr/bin/tool");
    let p2 = root.join("usr/libexec/tool-alias");
    assert_eq!(fs::read(&p1).map_err(|e| e.to_string())?, bin);
    assert_eq!(fs::read(&p2).map_err(|e| e.to_string())?, bin);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m1 = fs::metadata(&p1).map_err(|e| e.to_string())?;
        let m2 = fs::metadata(&p2).map_err(|e| e.to_string())?;
        assert_eq!(m1.ino(), m2.ino());
        assert_eq!(m1.nlink(), 2);
    }

    let _ = fs::remove_dir_all(&root);
    Ok(())
}
