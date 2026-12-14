//! OCI layer unpacking, streamed: a `.tar`, `.tar.gz` or `.tar.zst` layer is read from its
//! file through the decompressor and the tar reader straight into the [`BaseImage`], with
//! `.wh.<name>` and `.wh..wh..opq` whiteouts. Nothing holds a layer whole; what the image
//! keeps, and what the tar reader holds on the way, is bounded by the image's
//! [`UnpackBudget`] (`docs/arch.md` §13.6).

use std::io::{BufRead, Read};
use std::sync::Arc;

use flate2::read::GzDecoder;
use wasmos_kernel::vfs::{normalize_lexical, BaseEntry, BaseImage};

use crate::limits::{CapState, CappedReader, UnpackBudget};

/// How a layer is compressed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compression {
    None,
    Gzip,
    Zstd,
}

const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

impl Compression {
    /// From the layer's media type, or else from its first bytes.
    #[must_use]
    pub fn sniff(media_type: &str, head: &[u8]) -> Self {
        if media_type.ends_with("zstd") || head.starts_with(&ZSTD_MAGIC) {
            Self::Zstd
        } else if media_type.ends_with("gzip") || head.starts_with(&GZIP_MAGIC) {
            Self::Gzip
        } else {
            Self::None
        }
    }

    /// Peeks at the start of `reader` without consuming it.
    pub fn sniff_reader<R: BufRead>(media_type: &str, reader: &mut R) -> Result<Self, String> {
        let head = reader.fill_buf().map_err(|e| e.to_string())?;
        Ok(Self::sniff(media_type, head))
    }

    /// The uncompressed stream of `reader`.
    pub fn decoder<'a, R: Read + 'a>(self, reader: R) -> Result<Box<dyn Read + 'a>, String> {
        Ok(match self {
            Self::None => Box::new(reader),
            Self::Gzip => Box::new(GzDecoder::new(reader)),
            Self::Zstd => {
                Box::new(zstd::stream::read::Decoder::new(reader).map_err(|e| e.to_string())?)
            }
        })
    }
}

/// Extension trait adding streamed OCI layer unpacking to [`BaseImage`].
pub trait BaseImageLayerExt {
    /// Applies one layer read from `layer`, compressed as `media_type` or its first bytes
    /// say, and spends what it unpacks to from `budget`.
    fn apply_layer<R: BufRead>(
        &mut self,
        layer: R,
        media_type: &str,
        budget: &mut UnpackBudget,
    ) -> Result<(), String>;

    /// Applies an uncompressed tar stream.
    fn apply_tar<R: Read>(&mut self, tar: R, budget: &mut UnpackBudget) -> Result<(), String>;
}

impl BaseImageLayerExt for BaseImage {
    fn apply_layer<R: BufRead>(
        &mut self,
        mut layer: R,
        media_type: &str,
        budget: &mut UnpackBudget,
    ) -> Result<(), String> {
        let compression = Compression::sniff_reader(media_type, &mut layer)?;
        self.apply_tar(compression.decoder(layer)?, budget)
    }

    fn apply_tar<R: Read>(&mut self, tar: R, budget: &mut UnpackBudget) -> Result<(), String> {
        let state = CapState::default();
        let mut archive = tar::Archive::new(CappedReader::new(tar, budget.bytes_left(), &state));
        let result = apply_entries(self, &mut archive, budget, &state);
        drop(archive);
        budget.spend_bytes(state.bytes_read());
        if state.exceeded() {
            return Err(budget.exceeded());
        }
        result?;
        self.ensure_default_skeleton();
        Ok(())
    }
}

fn apply_entries<R: Read>(
    image: &mut BaseImage,
    archive: &mut tar::Archive<R>,
    budget: &mut UnpackBudget,
    state: &CapState,
) -> Result<(), String> {
    for entry_res in archive.entries().map_err(|e| e.to_string())? {
        let mut entry = entry_res.map_err(|e| e.to_string())?;
        budget.take_entry()?;
        budget.check_path("path", entry.path_bytes().len())?;
        let raw_path = entry.path().map_err(|e| e.to_string())?.into_owned();
        let norm = normalize_lexical(&format!("/{}", raw_path.to_string_lossy()));

        if let Some((parent, base)) = split_parent(&norm) {
            if base == ".wh..wh..opq" {
                image.clear_dir_children(parent);
                continue;
            } else if let Some(target_name) = base.strip_prefix(".wh.") {
                image.remove_subtree(&join_clean(parent, target_name));
                continue;
            }
        }

        let header = entry.header();
        let mode = header.mode().unwrap_or(0o644) & 0o7777;
        let uid = u32::try_from(header.uid().unwrap_or(0)).unwrap_or(0);
        let gid = u32::try_from(header.gid().unwrap_or(0)).unwrap_or(0);
        let mtime = i64::try_from(header.mtime().unwrap_or(1_700_000_000)).unwrap_or(1_700_000_000);
        let entry_type = header.entry_type();

        if entry_type.is_dir() {
            let mode = if mode == 0 { 0o755 } else { mode };
            image.put_entry(
                &norm,
                BaseEntry::Dir {
                    mode,
                    uid,
                    gid,
                    mtime,
                },
            );
        } else if entry_type.is_symlink() || entry_type.is_hard_link() {
            let Some(link) = entry.link_name_bytes() else {
                continue;
            };
            budget.check_path("link target", link.len())?;
            let link = String::from_utf8_lossy(&link).into_owned();
            if entry_type.is_symlink() {
                image.put_entry(
                    &norm,
                    BaseEntry::Symlink {
                        target: link,
                        mtime,
                    },
                );
            } else if let Some(existing) = image
                .entry(&normalize_lexical(&format!("/{link}")))
                .cloned()
            {
                image.put_entry(&norm, existing);
            }
        } else if entry_type.is_file() {
            let size = entry.size();
            let left = budget.bytes_left().saturating_sub(state.bytes_read());
            if size > left {
                return Err(budget.exceeded_at(&norm));
            }
            let mut buf = Vec::new();
            let cap = usize::try_from(size).map_err(|_| budget.exceeded_at(&norm))?;
            buf.try_reserve_exact(cap)
                .map_err(|_| format!("no memory for `{norm}` ({size} bytes) in a layer"))?;
            entry.read_to_end(&mut buf).map_err(|e| e.to_string())?;
            let mode = if mode == 0 { 0o644 } else { mode };
            image.put_entry(
                &norm,
                BaseEntry::File {
                    mode,
                    uid,
                    gid,
                    mtime,
                    data: Arc::from(buf),
                },
            );
        }
    }
    Ok(())
}

/// Walks a tar stream as [`BaseImageLayerExt::apply_tar`] would, to its end, and keeps
/// nothing: whether the store could unpack it within `budget`, which it spends.
pub(crate) fn check_tar<R: Read>(tar: R, budget: &mut UnpackBudget) -> Result<(), String> {
    let state = CapState::default();
    let mut archive = tar::Archive::new(CappedReader::new(tar, budget.bytes_left(), &state));
    let mut result = check_entries(&mut archive, budget);
    if result.is_ok() {
        // What follows the end of the archive is read too, under the same cap.
        let mut rest = archive.into_inner();
        result = std::io::copy(&mut rest, &mut std::io::sink())
            .map(|_| ())
            .map_err(|e| e.to_string());
    } else {
        drop(archive);
    }
    budget.spend_bytes(state.bytes_read());
    if state.exceeded() {
        return Err(budget.exceeded());
    }
    result
}

fn check_entries<R: Read>(
    archive: &mut tar::Archive<R>,
    budget: &mut UnpackBudget,
) -> Result<(), String> {
    for entry_res in archive.entries().map_err(|e| e.to_string())? {
        let mut entry = entry_res.map_err(|e| e.to_string())?;
        budget.take_entry()?;
        budget.check_path("path", entry.path_bytes().len())?;
        if let Some(link) = entry.link_name_bytes() {
            budget.check_path("link target", link.len())?;
        }
        std::io::copy(&mut entry, &mut std::io::sink()).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn split_parent(norm_path: &str) -> Option<(&str, &str)> {
    if norm_path == "/" {
        return None;
    }
    let idx = norm_path.rfind('/')?;
    let base = norm_path.get(idx.saturating_add(1)..)?;
    let parent = if idx == 0 { "/" } else { norm_path.get(..idx)? };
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
#[path = "layer_tests.rs"]
mod tests;
