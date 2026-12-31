//! `wasmos-oci`: Spec-compliant multi-layer OCI v1.1 & Docker v2 Schema 2 image store,
//! `docker save` / `oci-archive` loader, streamed layer unpacker with whiteouts, and
//! dependency-inverted OCI Distribution v2 registry client (`docs/arch.md` §13.6). The kernel
//! knows only the unpacked [`wasmos_kernel::vfs::BaseImage`]; HTTP, tar and compression are
//! here.
//!
//! Store layout (`$WASMOS_HOME` or `.wasmos`):
//! - `oci-layout`: `{"imageLayoutVersion":"1.0.0"}`
//! - `blobs/sha256/<64-hex>`: content-addressed manifests, image configs, and layer tarballs
//! - `refs/<registry>/<repository>/<tag>`: manifest digest (`sha256:<64-hex>`)
//! - `ingest/`: files being written, each renamed into place when whole
//! - `locks/<name>`: advisory locks for in-flight blob downloads and unpacked cache fills
//! - `unpacked/v1/<aa>/<key>.img`: bounded on-disk cache of verified unpacked base images

pub mod archive;
pub mod config;
pub mod credentials;
mod ingest;
pub mod layer;
pub mod limits;
mod pull;
pub mod reference;
pub mod registry;
pub mod store;
pub mod transport;
mod unpacked_cache;
mod unpacked_codec;

#[cfg(test)]
mod test_support;

use sha2::{Digest, Sha256};

pub use config::{OciRuntimeConfig, StoredImageInfo};
pub use layer::{BaseImageLayerExt, Compression};
pub use limits::{ImageLimits, UnpackBudget};
pub use reference::ImageReference;
pub use registry::RegistryClient;
pub use store::ImageStore;
pub use transport::{
    HttpRequest, HttpResponse, MockReply, MockTransport, RegistryTransport, Timeouts, UreqTransport,
};
pub use unpacked_cache::{LoadReport, LoadSource, UnpackedCacheStats};
pub use unpacked_codec::UNPACKED_CACHE_FORMAT_VERSION;

/// Validates and strips the `sha256:` prefix from a 64-hex-character SHA-256 digest string.
pub fn parse_sha256_hex(digest: &str) -> Result<&str, String> {
    match digest.strip_prefix("sha256:") {
        Some(hex) if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) => Ok(hex),
        _ => Err(format!("invalid sha256 digest `{digest}`")),
    }
}

/// Verifies that `bytes` hashes to `expected_digest` (`sha256:<64-hex>`).
pub fn verify_digest(bytes: &[u8], expected_digest: &str) -> Result<(), String> {
    let expected_hex = parse_sha256_hex(expected_digest)?;
    let actual_hex = sha256_hex(bytes);
    if actual_hex != expected_hex {
        return Err(format!(
            "digest mismatch: expected {expected_digest}, computed sha256:{actual_hex}"
        ));
    }
    Ok(())
}

/// Computes the lowercase 64-hex-character SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_lower(&hasher.finalize())
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0f);
        if let Some(&c1) = HEX.get(hi) {
            out.push(char::from(c1));
        }
        if let Some(&c2) = HEX.get(lo) {
            out.push(char::from(c2));
        }
    }
    out
}
