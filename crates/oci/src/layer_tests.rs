//! Layer unpacking: whiteouts across compressions, and every cap of the image's
//! `UnpackBudget` (`docs/arch.md` §13.6).

use std::io::{BufReader, Write};

use wasmos_kernel::budget::MemoryBudget;
use wasmos_kernel::vfs::{BaseImage, ProcView, Vfs};

use super::{BaseImageLayerExt, Compression};
use crate::limits::{ImageLimits, UnpackBudget};

pub(crate) fn push_tar_file(builder: &mut tar::Builder<Vec<u8>>, path: &str, data: &[u8]) -> bool {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_size(u64::try_from(data.len()).unwrap_or(0));
    header.set_mode(0o644);
    header.set_mtime(1_700_000_000);
    header.set_cksum();
    builder.append_data(&mut header, path, data).is_ok()
}

fn push_tar_dir(builder: &mut tar::Builder<Vec<u8>>, path: &str) -> bool {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Directory);
    header.set_size(0);
    header.set_mode(0o755);
    header.set_mtime(1_700_000_000);
    header.set_cksum();
    builder
        .append_data(&mut header, path, std::io::empty())
        .is_ok()
}

fn tar_of(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for (path, data) in files {
        assert!(push_tar_file(&mut b, path, data));
    }
    b.into_inner().unwrap_or_default()
}

fn gzip(raw: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let _ = enc.write_all(raw);
    enc.finish().unwrap_or_default()
}

fn budget() -> UnpackBudget {
    ImageLimits::default().unpack_budget()
}

fn apply(image: &mut BaseImage, layer: &[u8], budget: &mut UnpackBudget) -> Result<(), String> {
    image.apply_layer(BufReader::new(layer), "", budget)
}

#[test]
fn base_image_tar_targz_and_zstd_multi_layer_whiteouts() {
    let l1 = tar_of(&[
        ("etc/keep.conf", b"keep-v1"),
        ("etc/secret.conf", b"secret-v1"),
        ("app/old_a.txt", b"old-a"),
        ("app/nested/old_b.txt", b"old-b"),
        ("opt/legacy/run.sh", b"#!/bin/sh\n"),
    ]);

    let mut l2 = tar::Builder::new(Vec::new());
    assert!(push_tar_file(&mut l2, "etc/.wh.secret.conf", b""));
    assert!(push_tar_file(&mut l2, "opt/.wh.legacy", b""));
    assert!(push_tar_dir(&mut l2, "app"));
    assert!(push_tar_file(&mut l2, "app/.wh..wh..opq", b""));
    assert!(push_tar_file(&mut l2, "app/new.txt", b"fresh-v2"));
    let l2_gz = gzip(&l2.into_inner().unwrap_or_default());

    let l3_tar = tar_of(&[("app/auto.txt", b"auto-v3")]);
    let Ok(l3_zst) = zstd::stream::encode_all(std::io::Cursor::new(&l3_tar), 1) else {
        return;
    };
    assert_eq!(Compression::sniff("", &l3_zst), Compression::Zstd);
    assert_eq!(Compression::sniff("", &l2_gz), Compression::Gzip);
    assert_eq!(Compression::sniff("", &l1), Compression::None);

    let mut base = BaseImage::new();
    let mut budget = budget();
    assert!(apply(&mut base, &l1, &mut budget).is_ok());
    assert!(base
        .apply_layer(
            BufReader::new(l2_gz.as_slice()),
            "application/vnd.oci.image.layer.v1.tar+gzip",
            &mut budget
        )
        .is_ok());
    assert!(apply(&mut base, &l3_zst, &mut budget).is_ok());
    let spent = ImageLimits::default()
        .max_unpacked_bytes
        .saturating_sub(budget.bytes_left());
    let raw = u64::try_from(l1.len().saturating_add(l3_tar.len())).unwrap_or(0);
    assert!(
        spent > raw,
        "every layer's tar stream is counted ({spent} <= {raw})"
    );

    let vfs = Vfs::from_base_image(&base, MemoryBudget::new(4 << 20));
    let view = ProcView::idle(1, 64 << 20, wasmos_kernel::state::DEFAULT_PIDS_MAX);
    assert_eq!(
        vfs.read_all("/etc/keep.conf", &view),
        Ok(b"keep-v1".to_vec())
    );
    assert!(vfs.read_all("/etc/secret.conf", &view).is_err());
    assert!(vfs.stat("/opt/legacy", &view).is_err());
    assert!(vfs.read_all("/opt/legacy/run.sh", &view).is_err());
    assert!(vfs.read_all("/app/old_a.txt", &view).is_err());
    assert!(vfs.read_all("/app/nested/old_b.txt", &view).is_err());
    assert_eq!(
        vfs.read_all("/app/new.txt", &view),
        Ok(b"fresh-v2".to_vec())
    );
    assert_eq!(
        vfs.read_all("/app/auto.txt", &view),
        Ok(b"auto-v3".to_vec())
    );
    let entries = vfs.readdir("/app", &view).unwrap_or_default();
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec![".", "..", "auto.txt", "new.txt"]);
}

#[test]
fn a_file_larger_than_what_is_left_is_refused_before_it_is_read() {
    let limits = ImageLimits {
        max_unpacked_bytes: 64 << 10,
        ..ImageLimits::default()
    };
    let mut budget = limits.unpack_budget();
    let mut base = BaseImage::new();
    let first = tar_of(&[("a", &[1_u8; 20 << 10])]);
    assert!(apply(&mut base, &first, &mut budget).is_ok());
    // The second layer alone fits the cap; with the first, it does not.
    let second = tar_of(&[("b", &[2_u8; 50 << 10])]);
    let err = apply(&mut base, &second, &mut budget)
        .err()
        .unwrap_or_default();
    assert!(
        err.contains("max_unpacked_bytes") && err.contains("`/b`"),
        "{err}"
    );
    assert!(base.read_file("/b").is_none());
}

#[test]
fn a_gzip_bomb_stops_at_the_cap() {
    // 64 MiB of zeros compress to well under 1 MiB, the cap.
    let bomb = gzip(&tar_of(&[("zeros", &vec![0_u8; 64 << 20])]));
    assert!(bomb.len() < 1 << 20, "{}", bomb.len());
    let limits = ImageLimits {
        max_unpacked_bytes: 1 << 20,
        ..ImageLimits::default()
    };
    let mut budget = limits.unpack_budget();
    let err = apply(&mut BaseImage::new(), &bomb, &mut budget)
        .err()
        .unwrap_or_default();
    assert!(err.contains("max_unpacked_bytes"), "{err}");
}

#[test]
fn a_long_name_of_any_size_is_cut_off_by_the_cap() {
    // A GNU long-name entry, which the tar reader reads whole, that claims 16 MiB.
    let mut raw = Vec::new();
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::GNULongName);
    header.set_size(16 << 20);
    header.set_path("././@LongLink").unwrap_or_default();
    header.set_cksum();
    raw.extend_from_slice(header.as_bytes());
    raw.resize(raw.len().saturating_add(16 << 20), b'a');
    let limits = ImageLimits {
        max_unpacked_bytes: 1 << 20,
        ..ImageLimits::default()
    };
    let mut budget = limits.unpack_budget();
    let err = apply(&mut BaseImage::new(), &raw, &mut budget)
        .err()
        .unwrap_or_default();
    assert!(err.contains("max_unpacked_bytes"), "{err}");
}

#[test]
fn entries_and_path_lengths_are_capped() {
    let limits = ImageLimits {
        max_entries: 3,
        ..ImageLimits::default()
    };
    let mut budget = limits.unpack_budget();
    let four = tar_of(&[("a", b""), ("b", b""), ("c", b""), ("d", b"")]);
    let err = apply(&mut BaseImage::new(), &four, &mut budget)
        .err()
        .unwrap_or_default();
    assert!(err.contains("max_entries"), "{err}");

    let limits = ImageLimits {
        max_path_bytes: 64,
        ..ImageLimits::default()
    };
    let long = format!("dir/{}", "x".repeat(100));
    let err = apply(
        &mut BaseImage::new(),
        &tar_of(&[(&long, b"")]),
        &mut limits.unpack_budget(),
    )
    .err()
    .unwrap_or_default();
    assert!(err.contains("max_path_bytes"), "{err}");
}
