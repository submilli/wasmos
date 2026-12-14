//! Archives on disk: rootfs imports in each compression, `docker save` and OCI layout
//! tarballs, and the caps on both (`docs/arch.md` §13.6).

#![allow(clippy::panic)]

use std::io::Write;

use serde_json::json;

use crate::test_support::{digest_of, files_in, scratch, tar_of};
use crate::{ImageLimits, ImageStore, OciRuntimeConfig};

fn gzip(raw: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let _ = enc.write_all(raw);
    enc.finish().unwrap_or_default()
}

fn docker_save(files: &[(&str, &[u8])]) -> Vec<u8> {
    tar_of(files)
}

#[test]
fn imports_rootfs_tar_tags_lists_and_loads_docker_save_archive() {
    let dir = scratch("archive-import");
    let store = ImageStore::new(&dir);
    let rootfs_tar = tar_of(&[("hello.txt", b"world\n")]);
    let cfg = OciRuntimeConfig {
        working_dir: "/work".to_string(),
        cmd: vec!["/bin/sh".to_string()],
        ..OciRuntimeConfig::default()
    };
    assert!(store
        .import_rootfs_archive("local/app:v1", rootfs_tar.as_slice(), cfg)
        .is_ok());
    assert!(store.has_reference("local/app:v1"));
    assert!(store.tag("local/app:v1", "local/app:v2").is_ok());
    assert!(store.has_reference("local/app:v2"));
    assert_eq!(store.list().as_ref().map(Vec::len), Ok(2));
    let (base, rcfg, _) = store
        .load("local/app:v2")
        .unwrap_or_else(|e| panic!("load: {e}"));
    assert_eq!(rcfg.working_dir, "/work");
    assert_eq!(rcfg.cmd, vec!["/bin/sh".to_string()]);
    assert_eq!(base.read_file("/hello.txt"), Some(b"world\n".as_slice()));

    let docker_cfg = serde_json::to_vec(&OciRuntimeConfig::default().to_oci_config_value(&[]))
        .unwrap_or_default();
    let docker_manifest = serde_json::to_vec(&json!([{
        "Config": "config.json",
        "RepoTags": ["ghcr.io/org/saved:1.0"],
        "Layers": ["./layer.tar"]
    }]))
    .unwrap_or_default();
    let blobs_before = files_in(&dir, "blobs/sha256");
    let save_tar = docker_save(&[
        ("config.json", &docker_cfg),
        ("layer.tar", &rootfs_tar),
        ("repositories", b"{}"),
        ("manifest.json", &docker_manifest),
    ]);
    let tags = store.load_oci_or_docker_archive(save_tar.as_slice());
    assert_eq!(tags, Ok(vec!["ghcr.io/org/saved:1.0".to_string()]));
    let (base, _, _) = store
        .load("ghcr.io/org/saved:1.0")
        .unwrap_or_else(|e| panic!("load: {e}"));
    assert_eq!(base.read_file("/hello.txt"), Some(b"world\n".as_slice()));
    // The configuration, the layer and the manifest made for them; not `repositories` or
    // `manifest.json`, and nothing is left staged.
    assert_eq!(
        files_in(&dir, "blobs/sha256"),
        blobs_before.saturating_add(3)
    );
    assert_eq!(files_in(&dir, "ingest"), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_rootfs_in_each_compression_imports_to_the_same_files() {
    let raw = tar_of(&[
        ("etc/os-release", b"ID=wasmos\n"),
        ("bin/sh", &[7_u8; 5000]),
    ]);
    let Ok(zst) = zstd::stream::encode_all(raw.as_slice(), 3) else {
        return;
    };
    let dir = scratch("archive-compressions");
    let store = ImageStore::new(&dir);
    for (tag, archive) in [("plain", raw.clone()), ("gz", gzip(&raw)), ("zst", zst)] {
        let reference = format!("local/c:{tag}");
        let info = store
            .import_rootfs_archive(&reference, archive.as_slice(), OciRuntimeConfig::default())
            .unwrap_or_else(|e| panic!("import {tag}: {e}"));
        assert_eq!(info.layer_count, 1);
        let (base, _, cfg) = store
            .load(&reference)
            .unwrap_or_else(|e| panic!("load {tag}: {e}"));
        assert_eq!(
            base.read_file("/etc/os-release"),
            Some(b"ID=wasmos\n".as_slice())
        );
        assert_eq!(base.read_file("/bin/sh").map(<[u8]>::len), Some(5000));
        let diff_id = cfg
            .pointer("/rootfs/diff_ids/0")
            .and_then(serde_json::Value::as_str);
        assert_eq!(
            diff_id,
            Some(digest_of(&raw).as_str()),
            "{tag}: the diff_id is the tar's"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_import_past_the_caps_leaves_nothing_behind() {
    let dir = scratch("archive-import-caps");
    let limits = ImageLimits {
        max_unpacked_bytes: 1 << 20,
        ..ImageLimits::default()
    };
    let store = ImageStore::with_limits(&dir, limits);
    let big = tar_of(&[("zeros", &vec![0_u8; 8 << 20])]);
    for (name, archive) in [("plain", big.clone()), ("gz", gzip(&big))] {
        let err = store
            .import_rootfs_archive(
                "local/bomb:v1",
                archive.as_slice(),
                OciRuntimeConfig::default(),
            )
            .err()
            .unwrap_or_default();
        assert!(err.contains("max_unpacked_bytes"), "{name}: {err}");
    }
    let limits = ImageLimits {
        max_layer_bytes: 4096,
        ..ImageLimits::default()
    };
    let err = ImageStore::with_limits(&dir, limits)
        .import_rootfs_archive(
            "local/bomb:v1",
            gzip(&big).as_slice(),
            OciRuntimeConfig::default(),
        )
        .err()
        .unwrap_or_default();
    assert!(err.contains("max_layer_bytes"), "{err}");
    assert!(!store.has_reference("local/bomb:v1"));
    assert_eq!(files_in(&dir, "blobs/sha256"), 0);
    assert_eq!(files_in(&dir, "ingest"), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_oci_layout_archive_is_checked_against_its_blob_names() {
    let layer = tar_of(&[("a", b"a")]);
    let digest = digest_of(&layer);
    let name = digest.replacen("sha256:", "blobs/sha256/", 1);
    let index = serde_json::to_vec(&json!({ "manifests": [] })).unwrap_or_default();
    let dir = scratch("archive-oci-layout");
    let store = ImageStore::new(&dir);
    let honest = docker_save(&[("index.json", &index), (&name, &layer)]);
    // No image is named, so nothing is loaded; but the blob was accepted.
    let err = store
        .load_oci_or_docker_archive(honest.as_slice())
        .err()
        .unwrap_or_default();
    assert!(err.contains("neither"), "{err}");
    let forged = docker_save(&[("index.json", &index), (&name, b"not the layer")]);
    let err = store
        .load_oci_or_docker_archive(forged.as_slice())
        .err()
        .unwrap_or_default();
    assert!(err.contains("hashes to"), "{err}");
    assert_eq!(files_in(&dir, "ingest"), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_archive_file_past_the_limits_is_refused_while_it_is_read() {
    let dir = scratch("archive-caps");
    let limits = ImageLimits {
        max_layer_bytes: 4096,
        max_image_bytes: 6000,
        ..ImageLimits::default()
    };
    let store = ImageStore::with_limits(&dir, limits);
    let one = docker_save(&[("layer.tar", &[0_u8; 5000])]);
    let err = store
        .load_oci_or_docker_archive(one.as_slice())
        .err()
        .unwrap_or_default();
    assert!(err.contains("max_layer_bytes"), "{err}");
    let two = docker_save(&[("a.tar", &[0_u8; 4000]), ("b.tar", &[0_u8; 4000])]);
    let err = store
        .load_oci_or_docker_archive(two.as_slice())
        .err()
        .unwrap_or_default();
    assert!(err.contains("max_image_bytes"), "{err}");
    assert_eq!(files_in(&dir, "ingest"), 0);
    let _ = std::fs::remove_dir_all(&dir);
}
