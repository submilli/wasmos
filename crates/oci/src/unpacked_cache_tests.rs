//! Tests for the bounded, verified, cross-process on-disk unpacked OCI image cache.

#![allow(clippy::panic)]

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, SystemTime};

use wasmos_kernel::vfs::{BaseEntry, BaseImage};

use crate::test_support::{files_in, scratch, tar_of, TestImage, REF};
use crate::{ImageLimits, ImageStore, LoadSource, MockTransport, OciRuntimeConfig};

fn assert_base_images_equal(a: &BaseImage, b: &BaseImage) {
    assert_eq!((&a.env, &a.entrypoint, &a.cmd, &a.workdir), (&b.env, &b.entrypoint, &b.cmd, &b.workdir));
    assert_eq!(a.entry_count(), b.entry_count());
    for ((pa, ea), (pb, eb)) in a.iter().zip(b.iter()) {
        assert_eq!(pa, pb);
        match (ea, eb) {
            (
                BaseEntry::Dir { mode: m1, uid: u1, gid: g1, mtime: t1 },
                BaseEntry::Dir { mode: m2, uid: u2, gid: g2, mtime: t2 },
            ) => assert_eq!((m1, u1, g1, t1), (m2, u2, g2, t2)),
            (
                BaseEntry::File { mode: m1, uid: u1, gid: g1, mtime: t1, data: d1 },
                BaseEntry::File { mode: m2, uid: u2, gid: g2, mtime: t2, data: d2 },
            ) => {
                assert_eq!((m1, u1, g1, t1), (m2, u2, g2, t2));
                assert_eq!(d1.as_ref(), d2.as_ref());
            }
            (
                BaseEntry::Symlink { target: s1, mtime: t1 },
                BaseEntry::Symlink { target: s2, mtime: t2 },
            ) => assert_eq!((s1, t1), (s2, t2)),
            _ => panic!("entry variant mismatch at `{pa}`"),
        }
    }
}

fn rich_tar(marker: &[u8]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut dhdr = tar::Header::new_gnu();
    dhdr.set_entry_type(tar::EntryType::Directory);
    dhdr.set_size(0);
    dhdr.set_mode(0o750);
    dhdr.set_uid(1000);
    dhdr.set_gid(1001);
    dhdr.set_mtime(1_700_000_123);
    dhdr.set_cksum();
    builder.append_data(&mut dhdr, "opt/app", &[][..]).unwrap_or_else(|e| panic!("tar dir: {e}"));

    let mut fhdr = tar::Header::new_gnu();
    fhdr.set_size(u64::try_from(marker.len()).unwrap_or(0));
    fhdr.set_mode(0o640);
    fhdr.set_uid(1000);
    fhdr.set_gid(1001);
    fhdr.set_mtime(1_700_000_456);
    fhdr.set_cksum();
    builder.append_data(&mut fhdr, "opt/app/data.txt", marker).unwrap_or_else(|e| panic!("tar file: {e}"));

    let mut shdr = tar::Header::new_gnu();
    shdr.set_entry_type(tar::EntryType::Symlink);
    shdr.set_size(0);
    shdr.set_mode(0o777);
    shdr.set_mtime(1_700_000_789);
    shdr.set_cksum();
    builder.append_link(&mut shdr, "opt/app/link.txt", "data.txt").unwrap_or_else(|e| panic!("tar symlink: {e}"));

    builder.into_inner().unwrap_or_default()
}

fn custom_cfg(tag: &str) -> OciRuntimeConfig {
    let mut labels = BTreeMap::new();
    labels.insert("com.submilli.version".to_string(), tag.to_string());
    OciRuntimeConfig {
        env: vec![format!("APP_TAG={tag}"), "PATH=/bin:/usr/bin".to_string()],
        entrypoint: vec!["/bin/sh".to_string()],
        cmd: vec!["-c".to_string(), format!("echo {tag}")],
        working_dir: format!("/opt/{tag}"),
        user: "1000:1000".to_string(),
        labels,
        ..OciRuntimeConfig::default()
    }
}

fn remove_layer_blobs(store: &ImageStore, image_ref: &str) {
    let digest = store
        .manifest_digest(image_ref)
        .unwrap_or_else(|e| panic!("manifest_digest: {e}"));
    let manifest_bytes = fs::read(
        store
            .blob_path(&digest)
            .unwrap_or_else(|e| panic!("blob_path: {e}")),
    )
    .unwrap_or_else(|e| panic!("read manifest: {e}"));
    let doc: serde_json::Value =
        serde_json::from_slice(&manifest_bytes).unwrap_or_else(|e| panic!("json: {e}"));
    let layers = store
        .manifest_layers(&doc)
        .unwrap_or_else(|e| panic!("layers: {e}"));
    for layer in layers {
        let path = store
            .blob_path(&layer.digest)
            .unwrap_or_else(|e| panic!("layer blob_path: {e}"));
        fs::remove_file(&path).unwrap_or_else(|e| panic!("remove layer {}: {e}", path.display()));
    }
}

fn set_mtime(path: &Path, age_secs: u64) {
    if let Some(t) = SystemTime::now().checked_sub(Duration::from_secs(age_secs)) {
        let f = fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap_or_else(|e| panic!("open {}: {e}", path.display()));
        f.set_modified(t)
            .unwrap_or_else(|e| panic!("set_modified {}: {e}", path.display()));
    }
}

#[test]
fn miss_then_hit_avoids_layer_unpacking_and_preserves_image_and_config() {
    let dir = scratch("unpacked-hit");
    let store = ImageStore::new(&dir);
    let info = store
        .import_rootfs_archive("local/app:v1", &rich_tar(b"hello-v1")[..], custom_cfg("v1"))
        .unwrap_or_else(|e| panic!("import: {e}"));

    // Cold load: unpacks layers and writes verified snapshot.
    let (base_cold, cfg_cold, doc_cold, rep_cold) = store
        .load_with_report("local/app:v1")
        .unwrap_or_else(|e| panic!("cold load: {e}"));
    assert_eq!(rep_cold.source, LoadSource::Unpacked);
    assert_eq!(rep_cold.manifest_digest.as_deref(), Some(info.manifest_digest.as_str()));
    assert!(rep_cold.cache_bytes.unwrap_or(0) > 0);
    assert_eq!(store.unpacked_cache_stats().entries, 1);
    assert_eq!(files_in(&dir, "unpacked/tmp"), 0);

    // Remove the compressed layer blob: a warm hit MUST succeed without touching layer blobs.
    remove_layer_blobs(&store, "local/app:v1");

    // Tag reference hit.
    let (base_warm, cfg_warm, doc_warm, rep_warm) = store
        .load_with_report("local/app:v1")
        .unwrap_or_else(|e| panic!("warm load: {e}"));
    assert_eq!(rep_warm.source, LoadSource::UnpackedCacheHit);
    assert_eq!(rep_warm.cache_key, rep_cold.cache_key);
    assert_base_images_equal(&base_cold, &base_warm);
    assert_eq!(cfg_cold, cfg_warm);
    assert_eq!(doc_cold, doc_warm);

    // Digest reference and secondary alias tag resolve to the same content key and hit.
    let digest_ref = format!("local/app@{}", info.manifest_digest);
    assert!(store.has_reference(&digest_ref));
    let (base_dig, cfg_dig, _, rep_dig) = store
        .load_with_report(&digest_ref)
        .unwrap_or_else(|e| panic!("digest load: {e}"));
    assert_eq!(rep_dig.source, LoadSource::UnpackedCacheHit);
    assert_base_images_equal(&base_cold, &base_dig);
    assert_eq!(cfg_cold, cfg_dig);

    store
        .tag("local/app:v1", "local/app:alias")
        .unwrap_or_else(|e| panic!("tag: {e}"));
    let (_, _, _, rep_alias) = store
        .load_with_report("local/app:alias")
        .unwrap_or_else(|e| panic!("alias load: {e}"));
    assert_eq!(rep_alias.source, LoadSource::UnpackedCacheHit);
    assert_eq!(store.unpacked_cache_stats().entries, 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn retagging_invalidates_stale_entry_immediately() {
    let dir = scratch("unpacked-retag");
    let store = ImageStore::new(&dir);
    store
        .import_rootfs_archive("local/app:latest", &rich_tar(b"version-1")[..], custom_cfg("v1"))
        .unwrap_or_else(|e| panic!("import v1: {e}"));

    let (base1, cfg1, _, rep1) = store
        .load_with_report("local/app:latest")
        .unwrap_or_else(|e| panic!("load v1: {e}"));
    assert_eq!(rep1.source, LoadSource::Unpacked);
    assert_eq!(base1.read_file("/opt/app/data.txt"), Some(b"version-1".as_slice()));
    assert_eq!(cfg1.working_dir, "/opt/v1");

    let (_, _, _, rep1_hit) = store
        .load_with_report("local/app:latest")
        .unwrap_or_else(|e| panic!("hit v1: {e}"));
    assert_eq!(rep1_hit.source, LoadSource::UnpackedCacheHit);

    // Import v2 and retag `local/app:latest` to it.
    store
        .import_rootfs_archive("local/app:v2", &rich_tar(b"version-2")[..], custom_cfg("v2"))
        .unwrap_or_else(|e| panic!("import v2: {e}"));
    store
        .tag("local/app:v2", "local/app:latest")
        .unwrap_or_else(|e| panic!("retag: {e}"));

    let (base2, cfg2, _, rep2) = store
        .load_with_report("local/app:latest")
        .unwrap_or_else(|e| panic!("load v2: {e}"));
    assert_eq!(rep2.source, LoadSource::Unpacked);
    assert_ne!(rep2.cache_key, rep1.cache_key);
    assert_eq!(base2.read_file("/opt/app/data.txt"), Some(b"version-2".as_slice()));
    assert_eq!(cfg2.working_dir, "/opt/v2");

    let (_, _, _, rep2_hit) = store
        .load_with_report("local/app:latest")
        .unwrap_or_else(|e| panic!("hit v2: {e}"));
    assert_eq!(rep2_hit.source, LoadSource::UnpackedCacheHit);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn corrupt_and_interrupted_entries_are_rejected_and_refilled() {
    let dir = scratch("unpacked-corrupt");
    let store = ImageStore::new(&dir);
    store
        .import_rootfs_archive("local/app:v1", &rich_tar(b"integrity-check")[..], custom_cfg("v1"))
        .unwrap_or_else(|e| panic!("import: {e}"));

    let (expected_base, expected_cfg, _, rep) = store
        .load_with_report("local/app:v1")
        .unwrap_or_else(|e| panic!("initial load: {e}"));
    let key = rep.cache_key.unwrap_or_else(|| panic!("missing cache key"));
    let cache_path = store.unpacked_entry_path(&key);
    let good_bytes = fs::read(&cache_path).unwrap_or_else(|e| panic!("read cache: {e}"));

    // 1. Truncated header.
    fs::write(&cache_path, good_bytes.get(..12).unwrap_or_default())
        .unwrap_or_else(|e| panic!("write trunc: {e}"));
    assert_corrupt_recovers(&store, &expected_base, &expected_cfg);

    // 2. Flipped bit in header (bad header CRC).
    let mut bad_hdr = good_bytes.clone();
    if let Some(b) = bad_hdr.get_mut(20) {
        *b ^= 0x01;
    }
    fs::write(&cache_path, &bad_hdr).unwrap_or_else(|e| panic!("write bad_hdr: {e}"));
    assert_corrupt_recovers(&store, &expected_base, &expected_cfg);

    // 3. Wrong format version with recomputed valid header CRC.
    let mut bad_ver = good_bytes.clone();
    if let Some(dst) = bad_ver.get_mut(8..12) {
        dst.copy_from_slice(&99_u32.to_le_bytes());
    }
    let new_crc = crc32fast::hash(bad_ver.get(..84).unwrap_or_default());
    if let Some(dst) = bad_ver.get_mut(84..88) {
        dst.copy_from_slice(&new_crc.to_le_bytes());
    }
    fs::write(&cache_path, &bad_ver).unwrap_or_else(|e| panic!("write bad_ver: {e}"));
    assert_corrupt_recovers(&store, &expected_base, &expected_cfg);

    // 4. Flipped bit in payload (bad payload CRC).
    let mut bad_payload = good_bytes.clone();
    let last = bad_payload.len().saturating_sub(1);
    if let Some(b) = bad_payload.get_mut(last) {
        *b ^= 0x80;
    }
    fs::write(&cache_path, &bad_payload).unwrap_or_else(|e| panic!("write bad_payload: {e}"));
    assert_corrupt_recovers(&store, &expected_base, &expected_cfg);

    // 5. Trailing garbage byte appended.
    let mut with_tail = good_bytes;
    with_tail.push(0x42);
    fs::write(&cache_path, &with_tail).unwrap_or_else(|e| panic!("write tail: {e}"));
    assert_corrupt_recovers(&store, &expected_base, &expected_cfg);

    // 6. Symlink placed at cache entry path is refused and replaced.
    #[cfg(unix)]
    {
        let decoy = dir.join("decoy.txt");
        fs::write(&decoy, b"not-a-cache-file").unwrap_or_else(|e| panic!("write decoy: {e}"));
        let _ = fs::remove_file(&cache_path);
        std::os::unix::fs::symlink(&decoy, &cache_path)
            .unwrap_or_else(|e| panic!("symlink: {e}"));
        assert_corrupt_recovers(&store, &expected_base, &expected_cfg);
        assert!(!fs::symlink_metadata(&cache_path)
            .unwrap_or_else(|e| panic!("lstat: {e}"))
            .file_type()
            .is_symlink());
    }

    // 7. Interrupted temp file in `unpacked/tmp/` does not interfere and is reaped when stale.
    let tmp_dir = store.unpacked_cache_dir().join("tmp");
    fs::create_dir_all(&tmp_dir).unwrap_or_else(|e| panic!("mkdir tmp: {e}"));
    let partial = tmp_dir.join("99999-interrupted");
    let mut f = fs::File::create(&partial).unwrap_or_else(|e| panic!("create tmp: {e}"));
    let _ = f.write_all(b"partial-write");
    drop(f);
    set_mtime(&partial, 3600);
    let (_, _, _, hit_rep) = store
        .load_with_report("local/app:v1")
        .unwrap_or_else(|e| panic!("load with stale tmp: {e}"));
    assert_eq!(hit_rep.source, LoadSource::UnpackedCacheHit);

    let _ = fs::remove_dir_all(&dir);
}

fn assert_corrupt_recovers(
    store: &ImageStore,
    expected_base: &BaseImage,
    expected_cfg: &OciRuntimeConfig,
) {
    let (base, cfg, _, rep) = store
        .load_with_report("local/app:v1")
        .unwrap_or_else(|e| panic!("recover from corruption: {e}"));
    assert_eq!(rep.source, LoadSource::Unpacked);
    assert_base_images_equal(expected_base, &base);
    assert_eq!(expected_cfg, &cfg);

    let (base2, cfg2, _, rep2) = store
        .load_with_report("local/app:v1")
        .unwrap_or_else(|e| panic!("hit after recovery: {e}"));
    assert_eq!(rep2.source, LoadSource::UnpackedCacheHit);
    assert_base_images_equal(expected_base, &base2);
    assert_eq!(expected_cfg, &cfg2);
}

#[test]
fn bounded_cache_evicts_lru_entries_and_respects_zero_or_small_cap() {
    let dir = scratch("unpacked-evict");
    let setup = ImageStore::new(&dir);
    let payload = vec![b'X'; 32 * 1024];
    for name in ["local/img:a", "local/img:b", "local/img:c"] {
        let mut p = payload.clone();
        p.extend_from_slice(name.as_bytes());
        setup
            .import_rootfs_archive(name, &tar_of(&[("blob.bin", &p)])[..], OciRuntimeConfig::default())
            .unwrap_or_else(|e| panic!("import {name}: {e}"));
    }

    // Measure single entry size first.
    let (_, _, _, rep_a) = setup
        .load_with_report("local/img:a")
        .unwrap_or_else(|e| panic!("load a: {e}"));
    let one_size = rep_a.cache_bytes.unwrap_or(0);
    assert!(one_size > 32 * 1024);

    // Budget fits 2 entries (~2.2x one_size) so loading 3rd evicts the oldest down to <= 80%.
    let cap = one_size.saturating_mul(2).saturating_add(one_size / 5);
    let bounded = ImageStore::with_limits(
        &dir,
        ImageLimits {
            max_unpacked_cache_bytes: cap,
            ..ImageLimits::default()
        },
    );
    let key_a = rep_a.cache_key.unwrap_or_default();
    set_mtime(&bounded.unpacked_entry_path(&key_a), 300);

    let (_, _, _, rep_b) = bounded
        .load_with_report("local/img:b")
        .unwrap_or_else(|e| panic!("load b: {e}"));
    assert_eq!(rep_b.source, LoadSource::Unpacked);
    let key_b = rep_b.cache_key.unwrap_or_default();
    set_mtime(&bounded.unpacked_entry_path(&key_b), 200);

    let (_, _, _, rep_c) = bounded
        .load_with_report("local/img:c")
        .unwrap_or_else(|e| panic!("load c: {e}"));
    assert_eq!(rep_c.source, LoadSource::Unpacked);

    let stats = bounded.unpacked_cache_stats();
    assert!(
        stats.total_bytes <= cap,
        "cache {} exceeds cap {cap}",
        stats.total_bytes
    );
    assert!(!bounded.unpacked_entry_path(&key_a).exists(), "oldest entry A must be evicted");
    assert!(
        bounded
            .load_with_report("local/img:c")
            .unwrap_or_else(|e| panic!("hit c: {e}"))
            .3
            .source
            == LoadSource::UnpackedCacheHit
    );

    // Oversized image (> cap) still loads cleanly without caching or leaving temp files.
    let tiny = ImageStore::with_limits(
        &dir,
        ImageLimits {
            max_unpacked_cache_bytes: 1024,
            ..ImageLimits::default()
        },
    );
    let (_, _, _, rep_tiny) = tiny
        .load_with_report("local/img:a")
        .unwrap_or_else(|e| panic!("tiny cap load: {e}"));
    assert_eq!(rep_tiny.source, LoadSource::Unpacked);
    assert_eq!(rep_tiny.cache_bytes, None);
    assert_eq!(files_in(&dir, "unpacked/tmp"), 0);

    // Cap == 0 disables the unpacked cache entirely.
    let disabled_dir = scratch("unpacked-disabled");
    let disabled = ImageStore::with_limits(
        &disabled_dir,
        ImageLimits {
            max_unpacked_cache_bytes: 0,
            ..ImageLimits::default()
        },
    );
    disabled
        .import_rootfs_archive("local/img:z", &tar_of(&[("a", b"1")])[..], OciRuntimeConfig::default())
        .unwrap_or_else(|e| panic!("import z: {e}"));
    for _ in 0..2 {
        let (_, _, _, rep) = disabled
            .load_with_report("local/img:z")
            .unwrap_or_else(|e| panic!("load z: {e}"));
        assert_eq!(rep.source, LoadSource::Unpacked);
    }
    assert_eq!(disabled.unpacked_cache_stats().entries, 0);

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&disabled_dir);
}

#[test]
fn cache_hit_honors_stricter_image_limits_without_deleting_valid_entry() {
    let dir = scratch("unpacked-limits");
    let default_store = ImageStore::new(&dir);
    let tar = tar_of(&[
        ("dir/sub/long_file_name_for_path_limit.txt", &[b'A'; 4096]),
        ("dir/second.txt", b"two"),
    ]);
    default_store
        .import_rootfs_archive("local/lim:v1", &tar[..], OciRuntimeConfig::default())
        .unwrap_or_else(|e| panic!("import: {e}"));
    let (_, _, _, rep) = default_store
        .load_with_report("local/lim:v1")
        .unwrap_or_else(|e| panic!("populate: {e}"));
    assert_eq!(rep.source, LoadSource::Unpacked);

    // Tighter `max_unpacked_bytes`, `max_entries`, `max_path_bytes`, and `max_layers` all fail.
    let cases = [
        (ImageLimits { max_unpacked_bytes: 1024, ..ImageLimits::default() }, "max_unpacked_bytes"),
        (ImageLimits { max_entries: 1, ..ImageLimits::default() }, "max_entries"),
        (ImageLimits { max_path_bytes: 16, ..ImageLimits::default() }, "max_path_bytes"),
        (ImageLimits { max_layers: 0, ..ImageLimits::default() }, "max_layers"),
    ];
    for (limits, expected_msg) in cases {
        let err = ImageStore::with_limits(&dir, limits)
            .load_with_report("local/lim:v1")
            .err()
            .unwrap_or_default();
        assert!(
            err.contains(expected_msg),
            "expected `{expected_msg}` error, got `{err}`"
        );
    }

    // Valid cached entry must remain intact for callers whose limits allow it.
    let (_, _, _, rep_after) = default_store
        .load_with_report("local/lim:v1")
        .unwrap_or_else(|e| panic!("hit after limit failures: {e}"));
    assert_eq!(rep_after.source, LoadSource::UnpackedCacheHit);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn concurrent_fills_deduplicate_unpacking_and_never_serve_partial_data() {
    let dir = scratch("unpacked-concurrent");
    let img = TestImage::new(vec![
        tar_of(&[("a.txt", b"layer-one"), ("shared.txt", b"old")]),
        tar_of(&[("shared.txt", b"new"), ("big.bin", &[0x5A_u8; 64 * 1024])]),
    ]);
    let mock = MockTransport::new();
    img.serve(&mock);
    ImageStore::new(&dir)
        .pull_with_transport(REF, &mock, &mut |_| {})
        .unwrap_or_else(|e| panic!("pull: {e}"));

    const WORKERS: usize = 8;
    let barrier = Arc::new(Barrier::new(WORKERS));
    let sources: Vec<LoadSource> = thread::scope(|scope| {
        let handles: Vec<_> = (0..WORKERS)
            .map(|_| {
                let dir = dir.clone();
                let barrier = Arc::clone(&barrier);
                scope.spawn(move || {
                    let store = ImageStore::new(&dir);
                    barrier.wait();
                    let (base, _, _, rep) = store
                        .load_with_report(REF)
                        .unwrap_or_else(|e| panic!("concurrent load: {e}"));
                    assert_eq!(base.read_file("/shared.txt"), Some(b"new".as_slice()));
                    assert_eq!(base.read_file("/big.bin").map(<[u8]>::len), Some(64 * 1024));
                    rep.source
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_else(|_| panic!("worker panicked")))
            .collect()
    });

    let unpacked_count = sources
        .iter()
        .filter(|&&s| s == LoadSource::Unpacked)
        .count();
    let hit_count = sources
        .iter()
        .filter(|&&s| s == LoadSource::UnpackedCacheHit)
        .count();
    assert_eq!(unpacked_count, 1, "expected exactly 1 unpack across {WORKERS} concurrent fillers");
    assert_eq!(hit_count, WORKERS.saturating_sub(1));
    assert_eq!(files_in(&dir, "unpacked/tmp"), 0);

    let _ = fs::remove_dir_all(&dir);
}
