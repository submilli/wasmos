//! Binary codec for verified, unpacked OCI base images (`<store>/unpacked/v1/`).
//!
//! File layout (all integers little-endian):
//! - Fixed 88-byte header:
//!   - `magic` (8 bytes): `"WMOSIMG\0"`
//!   - `format_version` (`u32`): [`UNPACKED_CACHE_FORMAT_VERSION`]
//!   - `flags` (`u32`): `0`
//!   - `key_sha256` (32 bytes): SHA-256 content + format-version key
//!   - `unpacked_tar_bytes` (`u64`): decompressed tar bytes spent during unpacking
//!   - `tar_entry_count` (`u64`): tar entries spent during unpacking
//!   - `max_seen_path_bytes` (`u32`): longest tar path or link target seen during unpacking
//!   - `entry_count` (`u32`): number of entries stored in `BaseImage`
//!   - `payload_len` (`u64`): exact byte length of the payload after the header
//!   - `payload_crc32` (`u32`): CRC-32 over the full payload
//!   - `header_crc32` (`u32`): CRC-32 over header bytes `[0..84]`
//! - Payload (`payload_len` bytes):
//!   - `config_json_len` (`u32`) + JSON-encoded [`OciRuntimeConfig`]
//!   - `entry_count` entries in strict ascending UTF-8 path order:
//!     - `kind` (`u8`: `0` = Dir, `1` = File, `2` = Symlink)
//!     - `path_len` (`u32`) + normalized UTF-8 path
//!     - Dir: `mode: u32`, `uid: u32`, `gid: u32`, `mtime: i64`
//!     - File: `mode: u32`, `uid: u32`, `gid: u32`, `mtime: i64`, `data_len: u64`, `data`
//!     - Symlink: `mtime: i64`, `target_len: u32`, `target`

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::sync::Arc;

use crc32fast::Hasher as Crc32;
use sha2::{Digest, Sha256};
use wasmos_kernel::vfs::{BaseEntry, BaseImage};

use crate::config::OciRuntimeConfig;
use crate::hex_lower;
use crate::limits::ImageLimits;
use crate::store::LayerDesc;

/// On-disk unpacked-image cache format version. Bump whenever the wire layout or unpack
/// semantics change so older cache entries are never misread.
pub const UNPACKED_CACHE_FORMAT_VERSION: u32 = 1;

const MAGIC: [u8; 8] = *b"WMOSIMG\0";
const HEADER_LEN: usize = 88;
const HEADER_CRC_OFFSET: usize = 84;
const IO_BUF_BYTES: usize = 1 << 20;
const MIN_ENTRY_WIRE_BYTES: u64 = 18;

const KIND_DIR: u8 = 0;
const KIND_FILE: u8 = 1;
const KIND_SYMLINK: u8 = 2;

/// Unpack accounting persisted in the cache header so cache hits enforce [`ImageLimits`]
/// identically to cold layer unpacking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UnpackedStats {
    pub(crate) unpacked_tar_bytes: u64,
    pub(crate) tar_entry_count: u64,
    pub(crate) max_seen_path_bytes: u32,
}

/// Failure modes when decoding a cached unpacked image file.
pub(crate) enum DecodeError {
    /// Entry is damaged, truncated, wrong version/key, or otherwise unusable; remove and refill.
    Corrupt,
    /// Entry is structurally valid but exceeds the caller's [`ImageLimits`]; keep file and fail.
    LimitExceeded(String),
}

struct Header {
    format_version: u32,
    flags: u32,
    key_sha256: [u8; 32],
    unpacked_tar_bytes: u64,
    tar_entry_count: u64,
    max_seen_path_bytes: u32,
    entry_count: u32,
    payload_len: u64,
    payload_crc32: u32,
}

/// Computes the content + format-version cache key for a resolved OCI manifest.
pub(crate) fn compute_cache_key(
    manifest_digest: &str,
    config_digest: &str,
    layers: &[LayerDesc],
) -> ([u8; 32], String) {
    let mut h = Sha256::new();
    h.update(b"wasmos-oci-unpacked\0");
    h.update(UNPACKED_CACHE_FORMAT_VERSION.to_le_bytes());
    h.update(b"\0manifest:");
    h.update(manifest_digest.as_bytes());
    h.update(b"\0config:");
    h.update(config_digest.as_bytes());
    h.update(b"\0layers:");
    for layer in layers {
        h.update(layer.digest.as_bytes());
        h.update(b"\0");
        h.update(layer.media_type.as_bytes());
        h.update(b"\0");
    }
    let digest = h.finalize();
    let mut key_bytes = [0_u8; 32];
    key_bytes.copy_from_slice(&digest);
    let key_hex = hex_lower(&key_bytes);
    (key_bytes, key_hex)
}

/// Serializes `base` and `runtime_cfg` into `writer`, returning total bytes written.
pub(crate) fn encode_to_writer<W: Write>(
    writer: W,
    key_bytes: [u8; 32],
    stats: UnpackedStats,
    base: &BaseImage,
    runtime_cfg: &OciRuntimeConfig,
) -> Result<u64, String> {
    let cfg_json = serde_json::to_vec(runtime_cfg).map_err(|e| format!("encode config: {e}"))?;
    let entry_count = u32::try_from(base.entry_count())
        .map_err(|_| "unpacked image has too many entries to cache".to_string())?;
    let (payload_len, payload_crc32) = measure_payload(&cfg_json, base)?;
    let header = encode_header(&Header {
        format_version: UNPACKED_CACHE_FORMAT_VERSION,
        flags: 0,
        key_sha256: key_bytes,
        unpacked_tar_bytes: stats.unpacked_tar_bytes,
        tar_entry_count: stats.tar_entry_count,
        max_seen_path_bytes: stats.max_seen_path_bytes,
        entry_count,
        payload_len,
        payload_crc32,
    });

    let mut out = BufWriter::with_capacity(IO_BUF_BYTES, writer);
    out.write_all(&header)
        .map_err(|e| format!("write cache header: {e}"))?;
    write_payload(&mut out, &cfg_json, base)
        .map_err(|e| format!("write cache payload: {e}"))?;
    out.flush()
        .map_err(|e| format!("flush cache file: {e}"))?;
    Ok((HEADER_LEN as u64).saturating_add(payload_len))
}

fn measure_payload(cfg_json: &[u8], base: &BaseImage) -> Result<(u64, u32), String> {
    let mut sink = HashCounter::default();
    write_payload(&mut sink, cfg_json, base).map_err(|e| format!("hash cache payload: {e}"))?;
    Ok((sink.len, sink.hasher.finalize()))
}

#[derive(Default)]
struct HashCounter {
    len: u64,
    hasher: Crc32,
}

impl Write for HashCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.hasher.update(buf);
        self.len = self
            .len
            .saturating_add(u64::try_from(buf.len()).unwrap_or(u64::MAX));
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn write_payload<W: Write>(out: &mut W, cfg_json: &[u8], base: &BaseImage) -> std::io::Result<()> {
    let cfg_len = u32::try_from(cfg_json.len())
        .map_err(|_| std::io::Error::other("config JSON exceeds u32"))?;
    out.write_all(&cfg_len.to_le_bytes())?;
    out.write_all(cfg_json)?;

    for (path, entry) in base.iter() {
        let path_bytes = path.as_bytes();
        let path_len = u32::try_from(path_bytes.len())
            .map_err(|_| std::io::Error::other("entry path exceeds u32"))?;
        match entry {
            BaseEntry::Dir {
                mode,
                uid,
                gid,
                mtime,
            } => {
                out.write_all(&[KIND_DIR])?;
                out.write_all(&path_len.to_le_bytes())?;
                out.write_all(path_bytes)?;
                out.write_all(&mode.to_le_bytes())?;
                out.write_all(&uid.to_le_bytes())?;
                out.write_all(&gid.to_le_bytes())?;
                out.write_all(&mtime.to_le_bytes())?;
            }
            BaseEntry::File {
                mode,
                uid,
                gid,
                mtime,
                data,
            } => {
                let data_len = u64::try_from(data.len()).unwrap_or(u64::MAX);
                out.write_all(&[KIND_FILE])?;
                out.write_all(&path_len.to_le_bytes())?;
                out.write_all(path_bytes)?;
                out.write_all(&mode.to_le_bytes())?;
                out.write_all(&uid.to_le_bytes())?;
                out.write_all(&gid.to_le_bytes())?;
                out.write_all(&mtime.to_le_bytes())?;
                out.write_all(&data_len.to_le_bytes())?;
                out.write_all(data)?;
            }
            BaseEntry::Symlink { target, mtime } => {
                let target_bytes = target.as_bytes();
                let target_len = u32::try_from(target_bytes.len())
                    .map_err(|_| std::io::Error::other("symlink target exceeds u32"))?;
                out.write_all(&[KIND_SYMLINK])?;
                out.write_all(&path_len.to_le_bytes())?;
                out.write_all(path_bytes)?;
                out.write_all(&mtime.to_le_bytes())?;
                out.write_all(&target_len.to_le_bytes())?;
                out.write_all(target_bytes)?;
            }
        }
    }
    Ok(())
}

fn encode_header(h: &Header) -> [u8; HEADER_LEN] {
    let mut buf = [0_u8; HEADER_LEN];
    {
        let mut pos = 0_usize;
        let mut put = |src: &[u8]| {
            if let Some(dst) = buf.get_mut(pos..pos.saturating_add(src.len())) {
                dst.copy_from_slice(src);
            }
            pos = pos.saturating_add(src.len());
        };
        put(&MAGIC);
        put(&h.format_version.to_le_bytes());
        put(&h.flags.to_le_bytes());
        put(&h.key_sha256);
        put(&h.unpacked_tar_bytes.to_le_bytes());
        put(&h.tar_entry_count.to_le_bytes());
        put(&h.max_seen_path_bytes.to_le_bytes());
        put(&h.entry_count.to_le_bytes());
        put(&h.payload_len.to_le_bytes());
        put(&h.payload_crc32.to_le_bytes());
    }
    let crc = crc32fast::hash(buf.get(..HEADER_CRC_OFFSET).unwrap_or_default());
    if let Some(dst) = buf.get_mut(HEADER_CRC_OFFSET..HEADER_LEN) {
        dst.copy_from_slice(&crc.to_le_bytes());
    }
    buf
}

fn decode_header(buf: &[u8; HEADER_LEN]) -> Result<Header, DecodeError> {
    if buf.get(..8) != Some(MAGIC.as_slice()) {
        return Err(DecodeError::Corrupt);
    }
    let stored_crc = read_u32_at(buf, HEADER_CRC_OFFSET)?;
    let actual_crc = crc32fast::hash(buf.get(..HEADER_CRC_OFFSET).unwrap_or_default());
    if stored_crc != actual_crc {
        return Err(DecodeError::Corrupt);
    }
    let mut key_sha256 = [0_u8; 32];
    let Some(key_slice) = buf.get(16..48) else {
        return Err(DecodeError::Corrupt);
    };
    key_sha256.copy_from_slice(key_slice);
    Ok(Header {
        format_version: read_u32_at(buf, 8)?,
        flags: read_u32_at(buf, 12)?,
        key_sha256,
        unpacked_tar_bytes: read_u64_at(buf, 48)?,
        tar_entry_count: read_u64_at(buf, 56)?,
        max_seen_path_bytes: read_u32_at(buf, 64)?,
        entry_count: read_u32_at(buf, 68)?,
        payload_len: read_u64_at(buf, 72)?,
        payload_crc32: read_u32_at(buf, 80)?,
    })
}

fn read_u32_at(buf: &[u8], off: usize) -> Result<u32, DecodeError> {
    let slice = buf
        .get(off..off.saturating_add(4))
        .ok_or(DecodeError::Corrupt)?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| DecodeError::Corrupt)?;
    Ok(u32::from_le_bytes(arr))
}

fn read_u64_at(buf: &[u8], off: usize) -> Result<u64, DecodeError> {
    let slice = buf
        .get(off..off.saturating_add(8))
        .ok_or(DecodeError::Corrupt)?;
    let arr: [u8; 8] = slice.try_into().map_err(|_| DecodeError::Corrupt)?;
    Ok(u64::from_le_bytes(arr))
}

/// Decodes and verifies a cached unpacked image file, honoring `limits`.
pub(crate) fn decode_from_file(
    file: File,
    expected_key: [u8; 32],
    expected_cfg: &OciRuntimeConfig,
    limits: &ImageLimits,
) -> Result<(BaseImage, u64), DecodeError> {
    let file_len = file
        .metadata()
        .map_err(|_| DecodeError::Corrupt)?
        .len();
    if file_len < HEADER_LEN as u64 {
        return Err(DecodeError::Corrupt);
    }

    let mut reader = BufReader::with_capacity(IO_BUF_BYTES, file);
    let mut header_buf = [0_u8; HEADER_LEN];
    reader
        .read_exact(&mut header_buf)
        .map_err(|_| DecodeError::Corrupt)?;
    let header = decode_header(&header_buf)?;

    if header.format_version != UNPACKED_CACHE_FORMAT_VERSION
        || header.flags != 0
        || header.key_sha256 != expected_key
    {
        return Err(DecodeError::Corrupt);
    }
    let expected_file_len = (HEADER_LEN as u64)
        .checked_add(header.payload_len)
        .ok_or(DecodeError::Corrupt)?;
    if file_len != expected_file_len {
        return Err(DecodeError::Corrupt);
    }

    check_header_limits(&header, limits)?;

    let mut payload = PayloadReader {
        reader,
        remaining: header.payload_len,
        hasher: Crc32::new(),
    };
    let cfg_len = payload.read_u32()?;
    if u64::from(cfg_len) > limits.max_document_bytes {
        return Err(DecodeError::Corrupt);
    }
    let cfg_bytes = payload.read_vec(u64::from(cfg_len))?;
    let cached_cfg: OciRuntimeConfig =
        serde_json::from_slice(&cfg_bytes).map_err(|_| DecodeError::Corrupt)?;
    if cached_cfg != *expected_cfg {
        return Err(DecodeError::Corrupt);
    }

    let entries = decode_entries(&mut payload, header.entry_count, limits)?;
    if payload.remaining != 0 {
        return Err(DecodeError::Corrupt);
    }
    let mut probe = [0_u8; 1];
    let trailing = payload
        .reader
        .read(&mut probe)
        .map_err(|_| DecodeError::Corrupt)?;
    if trailing != 0 || payload.hasher.finalize() != header.payload_crc32 {
        return Err(DecodeError::Corrupt);
    }

    let base = BaseImage::from_parts(
        entries,
        expected_cfg.env.clone(),
        expected_cfg.entrypoint.clone(),
        expected_cfg.cmd.clone(),
        expected_cfg.working_dir.clone(),
    );
    Ok((base, file_len))
}

fn check_header_limits(header: &Header, limits: &ImageLimits) -> Result<(), DecodeError> {
    if header.unpacked_tar_bytes > limits.max_unpacked_bytes {
        return Err(DecodeError::LimitExceeded(limits.unpack_budget().exceeded()));
    }
    if header.tar_entry_count > limits.max_entries {
        return Err(DecodeError::LimitExceeded(format!(
            "image has more than {} tar entries (ImageLimits::max_entries)",
            limits.max_entries
        )));
    }
    if usize::try_from(header.max_seen_path_bytes).unwrap_or(usize::MAX) > limits.max_path_bytes {
        return Err(DecodeError::LimitExceeded(format!(
            "path of {} bytes in a layer is longer than {} bytes (ImageLimits::max_path_bytes)",
            header.max_seen_path_bytes, limits.max_path_bytes
        )));
    }
    let max_possible_entries = header
        .payload_len
        .checked_div(MIN_ENTRY_WIRE_BYTES)
        .unwrap_or(0);
    if u64::from(header.entry_count) > max_possible_entries {
        return Err(DecodeError::Corrupt);
    }
    Ok(())
}

fn decode_entries(
    payload: &mut PayloadReader<File>,
    entry_count: u32,
    limits: &ImageLimits,
) -> Result<BTreeMap<String, BaseEntry>, DecodeError> {
    let mut entries = BTreeMap::new();
    let mut prev_path: Option<String> = None;
    let mut total_file_bytes = 0_u64;
    let max_norm_path = limits.max_path_bytes.saturating_add(1);

    for _ in 0..entry_count {
        let kind = payload.read_u8()?;
        let path_len = usize::try_from(payload.read_u32()?).map_err(|_| DecodeError::Corrupt)?;
        if path_len == 0 || path_len > max_norm_path {
            return Err(DecodeError::Corrupt);
        }
        let path_bytes = payload.read_vec(u64::try_from(path_len).unwrap_or(u64::MAX))?;
        let path = String::from_utf8(path_bytes).map_err(|_| DecodeError::Corrupt)?;
        if !is_normalized_path(&path) {
            return Err(DecodeError::Corrupt);
        }
        if let Some(prev) = &prev_path {
            if prev >= &path {
                return Err(DecodeError::Corrupt);
            }
        }

        let entry = match kind {
            KIND_DIR => BaseEntry::Dir {
                mode: payload.read_u32()? & 0o7777,
                uid: payload.read_u32()?,
                gid: payload.read_u32()?,
                mtime: payload.read_i64()?,
            },
            KIND_FILE => {
                let mode = payload.read_u32()? & 0o7777;
                let uid = payload.read_u32()?;
                let gid = payload.read_u32()?;
                let mtime = payload.read_i64()?;
                let data_len = payload.read_u64()?;
                total_file_bytes = total_file_bytes
                    .checked_add(data_len)
                    .ok_or(DecodeError::Corrupt)?;
                if total_file_bytes > limits.max_unpacked_bytes {
                    return Err(DecodeError::Corrupt);
                }
                let data = payload.read_vec(data_len)?;
                BaseEntry::File {
                    mode,
                    uid,
                    gid,
                    mtime,
                    data: Arc::from(data),
                }
            }
            KIND_SYMLINK => {
                let mtime = payload.read_i64()?;
                let target_len =
                    usize::try_from(payload.read_u32()?).map_err(|_| DecodeError::Corrupt)?;
                if target_len > limits.max_path_bytes {
                    return Err(DecodeError::Corrupt);
                }
                let target_bytes =
                    payload.read_vec(u64::try_from(target_len).unwrap_or(u64::MAX))?;
                let target = String::from_utf8(target_bytes).map_err(|_| DecodeError::Corrupt)?;
                BaseEntry::Symlink { target, mtime }
            }
            _ => return Err(DecodeError::Corrupt),
        };
        prev_path = Some(path.clone());
        entries.insert(path, entry);
    }
    Ok(entries)
}

fn is_normalized_path(path: &str) -> bool {
    if path == "/" {
        return true;
    }
    if !path.starts_with('/') || path.ends_with('/') {
        return false;
    }
    path.split('/')
        .skip(1)
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

struct PayloadReader<R: Read> {
    reader: BufReader<R>,
    remaining: u64,
    hasher: Crc32,
}

impl<R: Read> PayloadReader<R> {
    fn take_remaining(&mut self, n: u64) -> Result<(), DecodeError> {
        self.remaining = self.remaining.checked_sub(n).ok_or(DecodeError::Corrupt)?;
        Ok(())
    }

    fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        self.take_remaining(u64::try_from(N).unwrap_or(u64::MAX))?;
        let mut buf = [0_u8; N];
        self.reader
            .read_exact(&mut buf)
            .map_err(|_| DecodeError::Corrupt)?;
        self.hasher.update(&buf);
        Ok(buf)
    }

    fn read_u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.read_fixed::<1>()?[0])
    }

    fn read_u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_le_bytes(self.read_fixed::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_le_bytes(self.read_fixed::<8>()?))
    }

    fn read_i64(&mut self) -> Result<i64, DecodeError> {
        Ok(i64::from_le_bytes(self.read_fixed::<8>()?))
    }

    fn read_vec(&mut self, len: u64) -> Result<Vec<u8>, DecodeError> {
        self.take_remaining(len)?;
        let cap = usize::try_from(len).map_err(|_| DecodeError::Corrupt)?;
        let mut buf = Vec::new();
        buf.try_reserve_exact(cap)
            .map_err(|_| DecodeError::Corrupt)?;
        (&mut self.reader)
            .take(len)
            .read_to_end(&mut buf)
            .map_err(|_| DecodeError::Corrupt)?;
        if buf.len() != cap {
            return Err(DecodeError::Corrupt);
        }
        self.hasher.update(&buf);
        Ok(buf)
    }
}
