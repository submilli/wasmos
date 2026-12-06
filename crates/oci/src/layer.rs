//! OCI `.tar`, `.tar.gz`, and `.tar.zst` layer unpacking with `.wh.` and `.wh..wh..opq` whiteouts.

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::sync::Arc;

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use wasmos_kernel::vfs::{normalize_lexical, BaseEntry, BaseImage};

/// Extension trait adding OCI tar/gzip/zstd layer unpacking and whiteout support to [`BaseImage`].
pub trait BaseImageLayerExt {
    /// Applies a `.tar` stream reader (supporting OCI `.wh.<name>` and `.wh..wh..opq` whiteouts).
    fn apply_tar_reader<R: Read>(&mut self, reader: R) -> Result<(), String>;

    /// Applies an uncompressed `.tar` layer.
    fn apply_tar_layer(&mut self, tar_bytes: &[u8]) -> Result<(), String>;

    /// Applies a gzip-compressed `.tar.gz` / `.tgz` layer.
    fn apply_targz_layer(&mut self, gz_bytes: &[u8]) -> Result<(), String>;

    /// Applies a zstd-compressed `.tar.zst` layer.
    fn apply_zstd_layer(&mut self, zst_bytes: &[u8]) -> Result<(), String>;

    /// Auto-detects layer compression (zstd, gzip, or plain tar) from `media_type` or magic bytes.
    fn apply_layer_bytes_auto(&mut self, layer_bytes: &[u8], media_type: &str)
        -> Result<(), String>;
}

impl BaseImageLayerExt for BaseImage {
    fn apply_tar_reader<R: Read>(&mut self, reader: R) -> Result<(), String> {
        let mut archive = tar::Archive::new(reader);
        let entries = archive.entries().map_err(|e| e.to_string())?;
        for entry_res in entries {
            let mut entry = entry_res.map_err(|e| e.to_string())?;
            let raw_path = entry.path().map_err(|e| e.to_string())?.into_owned();
            let path_str = raw_path.to_string_lossy();
            let norm = normalize_lexical(&format!("/{path_str}"));

            // Handle OCI whiteouts (`.wh..wh..opq` and `.wh.<name>`)
            if let Some((parent, base)) = split_parent(&norm) {
                if base == ".wh..wh..opq" {
                    self.clear_dir_children(parent);
                    continue;
                } else if let Some(target_name) = base.strip_prefix(".wh.") {
                    let victim = join_clean(parent, target_name);
                    self.remove_subtree(&victim);
                    continue;
                }
            }

            let mode = entry.header().mode().unwrap_or(0o644) & 0o7777;
            let uid = u32::try_from(entry.header().uid().unwrap_or(0)).unwrap_or(0);
            let gid = u32::try_from(entry.header().gid().unwrap_or(0)).unwrap_or(0);
            let mtime =
                i64::try_from(entry.header().mtime().unwrap_or(1_700_000_000)).unwrap_or(1_700_000_000);
            let entry_type = entry.header().entry_type();

            if entry_type.is_dir() {
                self.put_entry(
                    &norm,
                    BaseEntry::Dir {
                        mode: if mode == 0 { 0o755 } else { mode },
                        uid,
                        gid,
                        mtime,
                    },
                );
            } else if entry_type.is_symlink() {
                if let Ok(Some(link)) = entry.link_name() {
                    self.put_entry(
                        &norm,
                        BaseEntry::Symlink {
                            target: link.to_string_lossy().into_owned(),
                            mtime,
                        },
                    );
                }
            } else if entry_type.is_hard_link() {
                if let Ok(Some(link)) = entry.link_name() {
                    let target_norm = normalize_lexical(&format!("/{}", link.to_string_lossy()));
                    if let Some(existing) = self.entry(&target_norm).cloned() {
                        self.put_entry(&norm, existing);
                    }
                }
            } else if entry_type.is_file() {
                let mut buf = Vec::new();
                entry.read_to_end(&mut buf).map_err(|e| e.to_string())?;
                self.put_entry(
                    &norm,
                    BaseEntry::File {
                        mode: if mode == 0 { 0o644 } else { mode },
                        uid,
                        gid,
                        mtime,
                        data: Arc::from(buf),
                    },
                );
            }
        }
        self.ensure_default_skeleton();
        Ok(())
    }

    fn apply_tar_layer(&mut self, tar_bytes: &[u8]) -> Result<(), String> {
        self.apply_tar_reader(Cursor::new(tar_bytes))
    }

    fn apply_targz_layer(&mut self, gz_bytes: &[u8]) -> Result<(), String> {
        let decoder = GzDecoder::new(Cursor::new(gz_bytes));
        self.apply_tar_reader(decoder)
    }

    fn apply_zstd_layer(&mut self, zst_bytes: &[u8]) -> Result<(), String> {
        let decoder = zstd::stream::read::Decoder::new(Cursor::new(zst_bytes))
            .map_err(|e| e.to_string())?;
        self.apply_tar_reader(decoder)
    }

    fn apply_layer_bytes_auto(
        &mut self,
        layer_bytes: &[u8],
        media_type: &str,
    ) -> Result<(), String> {
        if media_type.ends_with("zstd")
            || matches!(layer_bytes.get(..4), Some([0x28, 0xb5, 0x2f, 0xfd]))
        {
            self.apply_zstd_layer(layer_bytes)
        } else if media_type.ends_with("gzip")
            || matches!(layer_bytes.get(..2), Some([0x1f, 0x8b]))
        {
            self.apply_targz_layer(layer_bytes)
        } else {
            self.apply_tar_layer(layer_bytes)
        }
    }
}

/// Normalizes a raw `.tar`, `.tar.gz`, or `.tar.zst` rootfs archive into
/// `(uncompressed_tar_bytes, gzip_compressed_tar_bytes)` after validating tar entries.
pub(crate) fn normalize_rootfs_archive_to_targz(
    archive_bytes: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let (uncompressed_tar, gz_layer) = if matches!(archive_bytes.get(..2), Some([0x1f, 0x8b])) {
        let mut dec = GzDecoder::new(Cursor::new(archive_bytes));
        let mut raw = Vec::new();
        dec.read_to_end(&mut raw)
            .map_err(|e| format!("gunzip rootfs: {e}"))?;
        (raw, archive_bytes.to_vec())
    } else if matches!(archive_bytes.get(..4), Some([0x28, 0xb5, 0x2f, 0xfd])) {
        let mut dec =
            zstd::stream::read::Decoder::new(Cursor::new(archive_bytes)).map_err(|e| e.to_string())?;
        let mut raw = Vec::new();
        dec.read_to_end(&mut raw)
            .map_err(|e| format!("unzstd rootfs: {e}"))?;
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&raw).map_err(|e| e.to_string())?;
        (raw, enc.finish().map_err(|e| e.to_string())?)
    } else {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(archive_bytes).map_err(|e| e.to_string())?;
        (
            archive_bytes.to_vec(),
            enc.finish().map_err(|e| e.to_string())?,
        )
    };

    let mut test_img = BaseImage::new();
    test_img.apply_tar_layer(&uncompressed_tar)?;
    Ok((uncompressed_tar, gz_layer))
}

/// Extracts all regular files from an outer `docker save` or `oci-archive` tar into a map.
pub(crate) fn extract_tar_files_map(
    archive_bytes: &[u8],
) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut files = BTreeMap::new();
    let mut archive = tar::Archive::new(Cursor::new(archive_bytes));
    for entry_res in archive.entries().map_err(|e| e.to_string())? {
        let mut entry = entry_res.map_err(|e| e.to_string())?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let raw_p = entry
            .path()
            .map_err(|e| e.to_string())?
            .to_string_lossy()
            .into_owned();
        let clean_p = raw_p
            .trim_start_matches("./")
            .trim_start_matches('/')
            .to_string();
        let mut buf = Vec::new();
        entry.read_to_end(&mut buf).map_err(|e| e.to_string())?;
        files.insert(clean_p, buf);
    }
    Ok(files)
}

fn split_parent(norm_path: &str) -> Option<(&str, &str)> {
    if norm_path == "/" {
        return None;
    }
    let idx = norm_path.rfind('/')?;
    let base = norm_path.get(idx.saturating_add(1)..)?;
    let parent = if idx == 0 {
        "/"
    } else {
        norm_path.get(..idx)?
    };
    Some((parent, base))
}

fn join_clean(dir: &str, seg: &str) -> String {
    if dir == "/" {
        format!("/{seg}")
    } else {
        format!("{dir}/{seg}")
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::Write;

    use wasmos_kernel::budget::MemoryBudget;
    use wasmos_kernel::vfs::{BaseImage, ProcView, Vfs};

    use super::BaseImageLayerExt;

    fn push_tar_file(builder: &mut tar::Builder<Vec<u8>>, path: &str, data: &[u8]) -> bool {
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

    fn gzip_compress(raw: &[u8]) -> Option<Vec<u8>> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(raw).ok()?;
        enc.finish().ok()
    }

    #[test]
    fn base_image_tar_targz_and_zstd_multi_layer_whiteouts() {
        let mut l1 = tar::Builder::new(Vec::new());
        assert!(push_tar_file(&mut l1, "etc/keep.conf", b"keep-v1"));
        assert!(push_tar_file(&mut l1, "etc/secret.conf", b"secret-v1"));
        assert!(push_tar_file(&mut l1, "app/old_a.txt", b"old-a"));
        assert!(push_tar_file(&mut l1, "app/nested/old_b.txt", b"old-b"));
        assert!(push_tar_file(&mut l1, "opt/legacy/run.sh", b"#!/bin/sh\n"));
        let Ok(l1_bytes) = l1.into_inner() else { return };

        let mut l2 = tar::Builder::new(Vec::new());
        assert!(push_tar_file(&mut l2, "etc/.wh.secret.conf", b""));
        assert!(push_tar_file(&mut l2, "opt/.wh.legacy", b""));
        assert!(push_tar_dir(&mut l2, "app"));
        assert!(push_tar_file(&mut l2, "app/.wh..wh..opq", b""));
        assert!(push_tar_file(&mut l2, "app/new.txt", b"fresh-v2"));
        let Ok(l2_tar) = l2.into_inner() else { return };
        let Some(l2_gz) = gzip_compress(&l2_tar) else {
            return;
        };

        let mut l3 = tar::Builder::new(Vec::new());
        assert!(push_tar_file(&mut l3, "app/auto.txt", b"auto-v3"));
        let Ok(l3_tar) = l3.into_inner() else { return };
        let Ok(l3_zst) = zstd::stream::encode_all(std::io::Cursor::new(&l3_tar), 1) else {
            return;
        };

        let mut base = BaseImage::new();
        assert!(base.apply_tar_layer(&l1_bytes).is_ok());
        assert!(base.apply_targz_layer(&l2_gz).is_ok());
        assert!(base.apply_layer_bytes_auto(&l3_zst, "").is_ok());

        let vfs = Vfs::from_base_image(&base, MemoryBudget::new(4 << 20));
        let view = ProcView {
            current_pid: 1,
            current_tid: 1,
            mounts: Default::default(),
            vcpu_count: 1,
            mem_total_bytes: 64 << 20,
            mem_used_bytes: 0,
            mem_oom_count: 0,
            mem_oom_kill_count: 0,
            pids_max: wasmos_kernel::state::DEFAULT_PIDS_MAX,
            pids_current: 1,
            pids_max_events: 0,
            uptime_ticks: 0,
            boot_time_secs: 0,
            procs: BTreeMap::new(),
        };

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

        let app_entries_res = vfs.readdir("/app", &view);
        assert!(app_entries_res.is_ok());
        if let Ok(app_entries) = app_entries_res {
            let names: Vec<&str> = app_entries.iter().map(|e| e.name.as_str()).collect();
            assert_eq!(names, vec![".", "..", "auto.txt", "new.txt"]);
        }
    }
}
