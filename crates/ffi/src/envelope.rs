//! Binary envelope codec (`[json_len: u32le][blob_count: u32le][json][blobs...]`) shared across
//! every FFI request and response so control metadata uses JSON while `files`, `stdin`, `stdout`,
//! and `stderr` pass as raw byte slices with zero base64 overhead.

#![forbid(unsafe_code)]

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::FfiError;

/// Maximum total envelope size accepted across FFI (256 MiB).
pub const MAX_ENVELOPE_BYTES: usize = 256 << 20;

/// Maximum number of binary blobs in a single envelope.
pub const MAX_ENVELOPE_BLOBS: usize = 4_096;

/// Decoded envelope holding borrowed UTF-8 JSON bytes and borrowed binary blob slices.
#[derive(Debug)]
pub struct DecodedEnvelope<'a> {
    pub json: &'a [u8],
    pub blobs: Vec<&'a [u8]>,
}

impl<'a> DecodedEnvelope<'a> {
    pub fn parse_json<T: DeserializeOwned>(&self) -> Result<T, FfiError> {
        serde_json::from_slice(self.json)
            .map_err(|e| FfiError::invalid_config(format!("invalid request JSON: {e}")))
    }

    pub fn blob(&self, idx: usize) -> Result<&'a [u8], FfiError> {
        self.blobs
            .get(idx)
            .copied()
            .ok_or_else(|| FfiError::invalid_config(format!("missing binary blob index {idx}")))
    }
}

fn read_u32_le(buf: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = buf.get(offset..end)?;
    let arr = <[u8; 4]>::try_from(slice).ok()?;
    Some(u32::from_le_bytes(arr))
}

/// Decodes an FFI binary envelope from `raw` without copying blob payloads.
pub fn decode_envelope(raw: &[u8]) -> Result<DecodedEnvelope<'_>, FfiError> {
    if raw.len() > MAX_ENVELOPE_BYTES {
        return Err(FfiError::invalid_config(format!(
            "FFI envelope size {} exceeds {MAX_ENVELOPE_BYTES}",
            raw.len()
        )));
    }
    let json_len = usize::try_from(
        read_u32_le(raw, 0)
            .ok_or_else(|| FfiError::invalid_config("FFI envelope shorter than 8-byte header"))?,
    )
    .unwrap_or(usize::MAX);
    let blob_count = usize::try_from(
        read_u32_le(raw, 4)
            .ok_or_else(|| FfiError::invalid_config("FFI envelope shorter than 8-byte header"))?,
    )
    .unwrap_or(usize::MAX);
    if blob_count > MAX_ENVELOPE_BLOBS {
        return Err(FfiError::invalid_config(format!(
            "FFI envelope blob count {blob_count} exceeds {MAX_ENVELOPE_BLOBS}"
        )));
    }

    let json_end = 8_usize
        .checked_add(json_len)
        .ok_or_else(|| FfiError::invalid_config("FFI JSON length overflow"))?;
    let json = raw
        .get(8..json_end)
        .ok_or_else(|| FfiError::invalid_config("FFI JSON payload truncated"))?;

    let mut cursor = json_end;
    let mut blobs = Vec::with_capacity(blob_count);
    for _ in 0..blob_count {
        let len = usize::try_from(
            read_u32_le(raw, cursor)
                .ok_or_else(|| FfiError::invalid_config("FFI blob length header truncated"))?,
        )
        .unwrap_or(usize::MAX);
        let data_start = cursor
            .checked_add(4)
            .ok_or_else(|| FfiError::invalid_config("FFI blob offset overflow"))?;
        let data_end = data_start
            .checked_add(len)
            .ok_or_else(|| FfiError::invalid_config("FFI blob length overflow"))?;
        let blob = raw
            .get(data_start..data_end)
            .ok_or_else(|| FfiError::invalid_config("FFI blob payload truncated"))?;
        blobs.push(blob);
        cursor = data_end;
    }
    if cursor != raw.len() {
        return Err(FfiError::invalid_config(format!(
            "FFI envelope has {} trailing bytes",
            raw.len().saturating_sub(cursor)
        )));
    }
    Ok(DecodedEnvelope { json, blobs })
}

/// Encodes `msg` as JSON together with `blobs` into a single FFI binary envelope.
pub fn encode_envelope<T: Serialize>(msg: &T, blobs: &[&[u8]]) -> Result<Vec<u8>, FfiError> {
    let json_bytes = serde_json::to_vec(msg)
        .map_err(|e| FfiError::host_fault(format!("failed to serialize FFI response JSON: {e}")))?;
    let json_len = u32::try_from(json_bytes.len())
        .map_err(|_| FfiError::host_fault("FFI response JSON exceeds u32"))?;
    let blob_count = u32::try_from(blobs.len())
        .map_err(|_| FfiError::host_fault("FFI response blob count exceeds u32"))?;

    let mut total = 8_usize.saturating_add(json_bytes.len());
    for b in blobs {
        total = total.saturating_add(4).saturating_add(b.len());
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&json_len.to_le_bytes());
    out.extend_from_slice(&blob_count.to_le_bytes());
    out.extend_from_slice(&json_bytes);
    for b in blobs {
        let len = u32::try_from(b.len())
            .map_err(|_| FfiError::host_fault("FFI response blob exceeds u32"))?;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(b);
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Sample {
        op: String,
        n: u64,
    }

    #[test]
    fn round_trips_json_and_multiple_blobs_and_rejects_truncation() {
        let msg = Sample {
            op: "run".into(),
            n: 42,
        };
        let blobs: [&[u8]; 3] = [b"hello", b"", &[0_u8, 255, 1, 2]];
        let encoded = encode_envelope(&msg, &blobs).unwrap_or_else(|e| panic!("encode: {e}"));
        let decoded = decode_envelope(&encoded).unwrap_or_else(|e| panic!("decode: {e}"));
        let parsed: Sample = decoded.parse_json().unwrap_or_else(|e| panic!("json: {e}"));
        assert_eq!(parsed, msg);
        assert_eq!(decoded.blobs.as_slice(), &blobs);

        let truncated = encoded.get(..encoded.len().saturating_sub(1)).unwrap_or(&[]);
        assert!(decode_envelope(truncated).is_err());
    }
}
