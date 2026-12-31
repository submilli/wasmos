//! Versioned, bounded, SHA-256-verified binary envelope codec and safe file I/O for
//! [`RuntimeSnapshot`] (`docs/arch.md` §13.8).

#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};

use super::{RuntimeCompatKey, RuntimeKind, RuntimeSnapshot, RuntimeSnapshotError};

/// Fixed 8-byte envelope magic (`"WMRTSNP\0"`).
pub const RUNTIME_SNAPSHOT_MAGIC: [u8; 8] = *b"WMRTSNP\0";

/// Current binary envelope format version.
pub const RUNTIME_SNAPSHOT_FORMAT_VERSION: u32 = 1;

/// Maximum serialized snapshot payload size accepted by the codec (256 MiB).
pub const MAX_RUNTIME_SNAPSHOT_BYTES: u64 = 256 << 20;

/// Maximum encoded header size accepted by the codec (64 KiB).
const MAX_HEADER_BYTES: usize = 64 << 10;

/// Maximum string field length in the header (4 KiB).
const MAX_STRING_BYTES: usize = 4096;

/// Maximum number of `DT_NEEDED` DSO hashes recorded in one compatibility key.
const MAX_DSO_HASHES: usize = 128;

/// Node.js `SnapshotMetadata::kMagic` (`src/node_snapshot_builder.h`).
const NODE_BLOB_MAGIC: u32 = 0x0143_da19;

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Parsed subset of Node.js's own `SnapshotMetadata` blob header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NodeBlobHeader {
    pub(crate) node_version: String,
    pub(crate) node_arch: String,
    pub(crate) node_platform: String,
}

/// Validates the structural header of a raw Node.js startup snapshot blob before accepting it
/// into a [`RuntimeSnapshot`].
pub(crate) fn parse_node_blob_header(payload: &[u8]) -> Result<NodeBlobHeader, RuntimeSnapshotError> {
    let mut cur = Cursor::new(payload);
    let magic = cur.read_u32()?;
    if magic != NODE_BLOB_MAGIC {
        return Err(RuntimeSnapshotError::InvalidPayload(format!(
            "unexpected Node snapshot blob magic {magic:#010x} (expected {NODE_BLOB_MAGIC:#010x})"
        )));
    }
    let snap_type = cur.read_u8()?;
    if snap_type > 1 {
        return Err(RuntimeSnapshotError::InvalidPayload(format!(
            "unsupported Node snapshot blob type {snap_type}"
        )));
    }
    let node_version = cur.read_u64_string(64)?;
    let node_arch = cur.read_u64_string(32)?;
    let node_platform = cur.read_u64_string(32)?;
    if node_version.is_empty() {
        return Err(RuntimeSnapshotError::InvalidPayload(
            "empty Node version in snapshot blob".to_string(),
        ));
    }
    if node_arch != "arm64" || node_platform != "linux" {
        return Err(RuntimeSnapshotError::InvalidPayload(format!(
            "unexpected Node snapshot target {node_platform}/{node_arch} (expected linux/arm64)"
        )));
    }
    Ok(NodeBlobHeader {
        node_version,
        node_arch,
        node_platform,
    })
}

pub(crate) fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let mut out = [0_u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

pub(super) fn encode(snap: &RuntimeSnapshot) -> Result<Vec<u8>, RuntimeSnapshotError> {
    let payload_len = u64::try_from(snap.payload_len()).unwrap_or(u64::MAX);
    if payload_len > MAX_RUNTIME_SNAPSHOT_BYTES {
        return Err(RuntimeSnapshotError::Oversized {
            len: payload_len,
            max: MAX_RUNTIME_SNAPSHOT_BYTES,
        });
    }
    let key = snap.key();
    if key.dso_hashes.len() > MAX_DSO_HASHES {
        return Err(RuntimeSnapshotError::InvalidPayload(format!(
            "too many DSO hashes ({} > {MAX_DSO_HASHES})",
            key.dso_hashes.len()
        )));
    }

    let mut header = Vec::with_capacity(512);
    header.extend_from_slice(&key.runtime_kind.as_u32().to_le_bytes());
    header.extend_from_slice(&key.abi_major.to_le_bytes());
    header.extend_from_slice(&key.abi_minor.to_le_bytes());
    write_u32_string(&mut header, &key.exe_path)?;
    header.extend_from_slice(&key.exe_sha256);
    let dso_count = u32::try_from(key.dso_hashes.len())
        .map_err(|_| RuntimeSnapshotError::InvalidPayload("DSO count overflow".to_string()))?;
    header.extend_from_slice(&dso_count.to_le_bytes());
    for (path, hash) in &key.dso_hashes {
        write_u32_string(&mut header, path)?;
        header.extend_from_slice(hash);
    }
    write_u32_string(&mut header, &key.guest_arch)?;
    write_u32_string(&mut header, &key.runtime_version)?;
    header.extend_from_slice(&key.builder_sha256);
    header.extend_from_slice(&snap.prep_duration_ms().to_le_bytes());
    header.extend_from_slice(&payload_len.to_le_bytes());
    header.extend_from_slice(&snap.payload_sha256());

    if header.len() > MAX_HEADER_BYTES {
        return Err(RuntimeSnapshotError::Oversized {
            len: u64::try_from(header.len()).unwrap_or(u64::MAX),
            max: u64::try_from(MAX_HEADER_BYTES).unwrap_or(u64::MAX),
        });
    }
    let header_len_u32 = u32::try_from(header.len())
        .map_err(|_| RuntimeSnapshotError::InvalidPayload("header length overflow".to_string()))?;

    let prefix_and_header_len = 8_usize
        .saturating_add(4)
        .saturating_add(4)
        .saturating_add(header.len());
    let total_len = prefix_and_header_len
        .saturating_add(32)
        .saturating_add(snap.payload_len());

    let mut out = Vec::new();
    out.try_reserve_exact(total_len)
        .map_err(|_| RuntimeSnapshotError::Io("out of host memory encoding snapshot".to_string()))?;
    out.extend_from_slice(&RUNTIME_SNAPSHOT_MAGIC);
    out.extend_from_slice(&RUNTIME_SNAPSHOT_FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&header_len_u32.to_le_bytes());
    out.extend_from_slice(&header);
    let header_digest = sha256_bytes(&out);
    out.extend_from_slice(&header_digest);
    out.extend_from_slice(snap.payload_bytes());
    Ok(out)
}

pub(super) fn decode(bytes: &[u8]) -> Result<RuntimeSnapshot, RuntimeSnapshotError> {
    let mut cur = Cursor::new(bytes);
    let magic = cur.read_array::<8>()?;
    if magic != RUNTIME_SNAPSHOT_MAGIC {
        return Err(RuntimeSnapshotError::InvalidMagic);
    }
    let version = cur.read_u32()?;
    if version != RUNTIME_SNAPSHOT_FORMAT_VERSION {
        return Err(RuntimeSnapshotError::UnsupportedVersion(version));
    }
    let header_len = usize::try_from(cur.read_u32()?).map_err(|_| RuntimeSnapshotError::Truncated)?;
    if header_len > MAX_HEADER_BYTES {
        return Err(RuntimeSnapshotError::Oversized {
            len: u64::try_from(header_len).unwrap_or(u64::MAX),
            max: u64::try_from(MAX_HEADER_BYTES).unwrap_or(u64::MAX),
        });
    }
    let header_start = cur.pos;
    let header_bytes = cur.read_slice(header_len)?;
    let header_end = cur.pos;
    let expected_header_digest = cur.read_array::<32>()?;
    let signed_prefix = bytes
        .get(..header_end)
        .ok_or(RuntimeSnapshotError::Truncated)?;
    let actual_header_digest = sha256_bytes(signed_prefix);
    if actual_header_digest != expected_header_digest {
        return Err(RuntimeSnapshotError::IntegrityMismatch);
    }
    let _ = header_start;

    let mut hcur = Cursor::new(header_bytes);
    let raw_kind = hcur.read_u32()?;
    let runtime_kind = RuntimeKind::from_u32(raw_kind)
        .ok_or(RuntimeSnapshotError::UnsupportedRuntimeKind(raw_kind))?;
    let abi_major = hcur.read_u16()?;
    let abi_minor = hcur.read_u16()?;
    let exe_path = hcur.read_u32_string()?;
    let exe_sha256 = hcur.read_array::<32>()?;
    let dso_count =
        usize::try_from(hcur.read_u32()?).map_err(|_| RuntimeSnapshotError::Truncated)?;
    if dso_count > MAX_DSO_HASHES {
        return Err(RuntimeSnapshotError::Oversized {
            len: u64::try_from(dso_count).unwrap_or(u64::MAX),
            max: u64::try_from(MAX_DSO_HASHES).unwrap_or(u64::MAX),
        });
    }
    let mut dso_hashes = Vec::with_capacity(dso_count);
    for _ in 0..dso_count {
        let path = hcur.read_u32_string()?;
        let hash = hcur.read_array::<32>()?;
        dso_hashes.push((path, hash));
    }
    let guest_arch = hcur.read_u32_string()?;
    let runtime_version = hcur.read_u32_string()?;
    let builder_sha256 = hcur.read_array::<32>()?;
    let prep_duration_ms = hcur.read_u64()?;
    let payload_len = hcur.read_u64()?;
    let payload_sha256 = hcur.read_array::<32>()?;
    if !hcur.is_at_end() {
        return Err(RuntimeSnapshotError::TrailingBytes);
    }
    if payload_len > MAX_RUNTIME_SNAPSHOT_BYTES {
        return Err(RuntimeSnapshotError::Oversized {
            len: payload_len,
            max: MAX_RUNTIME_SNAPSHOT_BYTES,
        });
    }
    let payload_len_usize =
        usize::try_from(payload_len).map_err(|_| RuntimeSnapshotError::Oversized {
            len: payload_len,
            max: MAX_RUNTIME_SNAPSHOT_BYTES,
        })?;
    let payload_slice = cur.read_slice(payload_len_usize)?;
    if !cur.is_at_end() {
        return Err(RuntimeSnapshotError::TrailingBytes);
    }
    let actual_payload_digest = sha256_bytes(payload_slice);
    if actual_payload_digest != payload_sha256 {
        return Err(RuntimeSnapshotError::IntegrityMismatch);
    }

    match runtime_kind {
        RuntimeKind::NodeV8StartupSnapshot => {
            let parsed = parse_node_blob_header(payload_slice)?;
            if !runtime_version.is_empty() && parsed.node_version != runtime_version {
                return Err(RuntimeSnapshotError::InvalidPayload(format!(
                    "envelope runtime_version `{runtime_version}` does not match Node blob header `{}`",
                    parsed.node_version
                )));
            }
        }
    }

    let payload: Arc<[u8]> = Arc::from(payload_slice);
    let key = RuntimeCompatKey {
        runtime_kind,
        abi_major,
        abi_minor,
        exe_path,
        exe_sha256,
        dso_hashes,
        guest_arch,
        runtime_version,
        builder_sha256,
    };
    Ok(RuntimeSnapshot::new_verified(
        key,
        payload,
        payload_sha256,
        prep_duration_ms,
    ))
}

pub(super) fn save_file(snap: &RuntimeSnapshot, path: &Path) -> Result<(), RuntimeSnapshotError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(RuntimeSnapshotError::Io(format!(
                "refusing to write snapshot through symlink `{}`",
                path.display()
            )));
        }
    }
    let encoded = encode(snap)?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| {
        RuntimeSnapshotError::Io(format!("create parent directory `{}`: {e}", parent.display()))
    })?;
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("runtime.snapshot");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp_path).map_err(|e| {
        RuntimeSnapshotError::Io(format!("create staged snapshot `{}`: {e}", tmp_path.display()))
    })?;
    if let Err(e) = file.write_all(&encoded).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(RuntimeSnapshotError::Io(format!(
            "write staged snapshot `{}`: {e}",
            tmp_path.display()
        )));
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(RuntimeSnapshotError::Io(format!(
            "commit snapshot `{}`: {e}",
            path.display()
        )));
    }
    Ok(())
}

pub(super) fn load_file(path: &Path) -> Result<RuntimeSnapshot, RuntimeSnapshotError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        RuntimeSnapshotError::Io(format!("stat snapshot `{}`: {e}", path.display()))
    })?;
    if meta.file_type().is_symlink() {
        return Err(RuntimeSnapshotError::Io(format!(
            "refusing to load snapshot from symlink `{}`",
            path.display()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(RuntimeSnapshotError::Io(format!(
            "snapshot path `{}` is not a regular file",
            path.display()
        )));
    }
    let max_envelope = MAX_RUNTIME_SNAPSHOT_BYTES
        .saturating_add(u64::try_from(MAX_HEADER_BYTES).unwrap_or(0))
        .saturating_add(64);
    if meta.len() > max_envelope {
        return Err(RuntimeSnapshotError::Oversized {
            len: meta.len(),
            max: max_envelope,
        });
    }
    let bytes = fs::read(path).map_err(|e| {
        RuntimeSnapshotError::Io(format!("read snapshot `{}`: {e}", path.display()))
    })?;
    decode(&bytes)
}

fn write_u32_string(out: &mut Vec<u8>, s: &str) -> Result<(), RuntimeSnapshotError> {
    if s.len() > MAX_STRING_BYTES {
        return Err(RuntimeSnapshotError::Oversized {
            len: u64::try_from(s.len()).unwrap_or(u64::MAX),
            max: u64::try_from(MAX_STRING_BYTES).unwrap_or(u64::MAX),
        });
    }
    let len = u32::try_from(s.len())
        .map_err(|_| RuntimeSnapshotError::InvalidPayload("string length overflow".to_string()))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    const fn is_at_end(&self) -> bool {
        self.pos == self.bytes.len()
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], RuntimeSnapshotError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(RuntimeSnapshotError::Truncated)?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(RuntimeSnapshotError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], RuntimeSnapshotError> {
        let slice = self.read_slice(N)?;
        let mut out = [0_u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_u8(&mut self) -> Result<u8, RuntimeSnapshotError> {
        Ok(self.read_array::<1>()?[0])
    }

    fn read_u16(&mut self) -> Result<u16, RuntimeSnapshotError> {
        Ok(u16::from_le_bytes(self.read_array::<2>()?))
    }

    fn read_u32(&mut self) -> Result<u32, RuntimeSnapshotError> {
        Ok(u32::from_le_bytes(self.read_array::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64, RuntimeSnapshotError> {
        Ok(u64::from_le_bytes(self.read_array::<8>()?))
    }

    fn read_u32_string(&mut self) -> Result<String, RuntimeSnapshotError> {
        let len = usize::try_from(self.read_u32()?).map_err(|_| RuntimeSnapshotError::Truncated)?;
        if len > MAX_STRING_BYTES {
            return Err(RuntimeSnapshotError::Oversized {
                len: u64::try_from(len).unwrap_or(u64::MAX),
                max: u64::try_from(MAX_STRING_BYTES).unwrap_or(u64::MAX),
            });
        }
        let raw = self.read_slice(len)?;
        std::str::from_utf8(raw)
            .map(str::to_string)
            .map_err(|_| RuntimeSnapshotError::InvalidPayload("non-UTF-8 header string".to_string()))
    }

    fn read_u64_string(&mut self, max_len: usize) -> Result<String, RuntimeSnapshotError> {
        let len_u64 = self.read_u64()?;
        let max_u64 = u64::try_from(max_len).unwrap_or(u64::MAX);
        if len_u64 > max_u64 {
            return Err(RuntimeSnapshotError::InvalidPayload(format!(
                "Node blob header string length {len_u64} exceeds {max_u64}"
            )));
        }
        let len = usize::try_from(len_u64).map_err(|_| RuntimeSnapshotError::Truncated)?;
        let raw = self.read_slice(len)?;
        std::str::from_utf8(raw)
            .map(str::to_string)
            .map_err(|_| {
                RuntimeSnapshotError::InvalidPayload(
                    "non-UTF-8 string in Node snapshot blob header".to_string(),
                )
            })
    }
}
