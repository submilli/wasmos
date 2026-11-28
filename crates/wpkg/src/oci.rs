//! Pure-Rust OCI Distribution v2 client (`ureq` + `rustls` + `rustls-rustcrypto`).
//!
//! Works identically on host Linux/macOS and inside `wasm64-submilli-linux-musl`
//! with zero C/assembly crypto dependencies.

use std::env;
use std::io::{Cursor, Read};
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use flate2::read::GzDecoder;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tar::Archive;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

use crate::model::{OciManifest, PackageIndex, ABI_LABEL_KEY, LEGACY_ABI_MAJOR};

const MAX_MANIFEST_BYTES: u64 = 8 << 20;
const MAX_LAYER_BYTES: u64 = 512 << 20;

const ACCEPT_MANIFEST: &str = concat!(
    "application/vnd.oci.image.manifest.v1+json, ",
    "application/vnd.oci.image.index.v1+json, ",
    "application/vnd.docker.distribution.manifest.v2+json, ",
    "application/vnd.docker.distribution.manifest.list.v2+json"
);

/// Pulled OCI package artifact (verified against its manifest & layer SHA-256 digests).
pub struct PulledPackage {
    pub image_ref: String,
    pub manifest_digest: String,
    pub layer_digest: String,
    pub abi_major: Option<u32>,
    pub layer_tar_gz: Vec<u8>,
}

/// Client for pulling packages and the package index from an OCI registry.
pub struct OciClient {
    agent: ureq::Agent,
    registry: String,
    org: String,
    scheme: &'static str,
}

impl OciClient {
    pub fn new(registry: String, org: String) -> Self {
        let provider = Arc::new(rustls_rustcrypto::provider());
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(RootCerts::WebPki)
            .unversioned_rustls_crypto_provider(provider)
            .build();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .tls_config(tls)
            .build()
            .into();
        let scheme = if is_plain_http(&registry) {
            "http"
        } else {
            "https"
        };
        Self {
            agent,
            registry,
            org,
            scheme,
        }
    }

    pub fn registry(&self) -> &str {
        &self.registry
    }

    pub fn org(&self) -> &str {
        &self.org
    }

    /// Pulls `<registry>/<org>/index:v<abi_major>` and extracts & validates `index.json`.
    pub fn fetch_index(&self, abi_major: u32) -> Result<PackageIndex, String> {
        let tag = format!("v{abi_major}");
        let pulled = self.pull_package("index", &tag, Some(abi_major))?;
        let gz = GzDecoder::new(Cursor::new(&pulled.layer_tar_gz));
        let mut archive = Archive::new(gz);
        let entries = archive
            .entries()
            .map_err(|e| format!("failed to read index archive: {e}"))?;
        for entry_res in entries {
            let mut entry =
                entry_res.map_err(|e| format!("corrupt tar entry in index archive: {e}"))?;
            let path = entry
                .path()
                .map_err(|e| format!("invalid path in index archive: {e}"))?;
            let name = path.to_string_lossy();
            let clean = name.trim_start_matches("./").trim_start_matches('/');
            if clean == "index.json" {
                let mut raw = Vec::new();
                entry
                    .read_to_end(&mut raw)
                    .map_err(|e| format!("failed reading index.json: {e}"))?;
                let index: PackageIndex = serde_json::from_slice(&raw)
                    .map_err(|e| format!("failed parsing index.json: {e}"))?;
                if index.abi != abi_major {
                    return Err(format!(
                        "ABI mismatch: package index declares ABI v{}, expected ABI v{abi_major}",
                        index.abi
                    ));
                }
                return Ok(index);
            }
        }
        Err("index archive did not contain `index.json`".to_string())
    }

    /// Pulls `<registry>/<org>/<name>:<tag>` (or `@sha256:...` digest), enforces
    /// `org.wasmos.abi == expected_abi` when provided, and verifies manifest & layer digests.
    pub fn pull_package(
        &self,
        name: &str,
        tag_or_digest: &str,
        expected_abi: Option<u32>,
    ) -> Result<PulledPackage, String> {
        let repo = format!("{}/{}", self.org, name);
        let mut auth_header: Option<String> = None;

        let (mut manifest_bytes, mut manifest) =
            self.fetch_manifest(&repo, tag_or_digest, &mut auth_header)?;
        if tag_or_digest.starts_with("sha256:") {
            verify_digest(&manifest_bytes, tag_or_digest)?;
        }
        let mut manifest_digest = format!("sha256:{}", sha256_hex(&manifest_bytes));

        // If the registry returned a multi-arch OCI image index, pick `linux/wasm64`.
        if manifest.layers.is_empty() && !manifest.manifests.is_empty() {
            let wasm64_digest = manifest
                .manifests
                .iter()
                .find_map(|m| {
                    let plat = m.platform.as_ref()?;
                    if plat.os == "linux" && plat.architecture == "wasm64" {
                        Some(m.digest.clone())
                    } else {
                        None
                    }
                })
                .ok_or_else(|| {
                    format!(
                        "{}/{repo} ({tag_or_digest}) has no `linux/wasm64` manifest",
                        self.registry
                    )
                })?;
            let (sub_bytes, sub_manifest) =
                self.fetch_manifest(&repo, &wasm64_digest, &mut auth_header)?;
            verify_digest(&sub_bytes, &wasm64_digest)?;
            manifest_bytes = sub_bytes;
            manifest = sub_manifest;
            manifest_digest = wasm64_digest;
        }
        let _ = manifest_bytes;

        let abi_major = match manifest.annotations.get(ABI_LABEL_KEY) {
            Some(raw) => {
                let parsed = raw.trim().parse::<u32>().map_err(|_| {
                    format!(
                        "invalid `{ABI_LABEL_KEY}` annotation `{raw}` in manifest {repo} ({tag_or_digest})"
                    )
                })?;
                if parsed == 0 {
                    return Err(format!(
                        "invalid `{ABI_LABEL_KEY}` annotation `0` in manifest {repo} ({tag_or_digest})"
                    ));
                }
                Some(parsed)
            }
            None => None,
        };

        if let Some(want_abi) = expected_abi {
            match abi_major {
                Some(got) if got != want_abi => {
                    return Err(format!(
                        "ABI mismatch: package `{name}` ({tag_or_digest}) is ABI v{got}, cannot install into ABI v{want_abi} image"
                    ));
                }
                None if want_abi > LEGACY_ABI_MAJOR => {
                    return Err(format!(
                        "ABI mismatch: package `{name}` ({tag_or_digest}) has no `{ABI_LABEL_KEY}` annotation (legacy ABI v1), cannot install into ABI v{want_abi} image"
                    ));
                }
                _ => {}
            }
        }

        let layer = manifest
            .layers
            .first()
            .ok_or_else(|| format!("manifest {repo} ({tag_or_digest}) contains no layers"))?;
        if layer.media_type.contains("zstd") {
            return Err(format!(
                "unsupported zstd layer in package {repo} ({tag_or_digest}) (expected gzip tar)"
            ));
        }

        let blob = self.fetch_blob_verified(&repo, &layer.digest, &mut auth_header)?;
        let image_ref = if tag_or_digest.starts_with("sha256:") {
            format!("{}/{repo}@{tag_or_digest}", self.registry)
        } else {
            format!("{}/{repo}:{tag_or_digest}", self.registry)
        };
        Ok(PulledPackage {
            image_ref,
            manifest_digest,
            layer_digest: layer.digest.clone(),
            abi_major,
            layer_tar_gz: blob,
        })
    }

    fn fetch_manifest(
        &self,
        repo: &str,
        tag_or_digest: &str,
        auth_header: &mut Option<String>,
    ) -> Result<(Vec<u8>, OciManifest), String> {
        let resp = self.get_with_auth(
            repo,
            &format!("manifests/{tag_or_digest}"),
            ACCEPT_MANIFEST,
            auth_header,
        )?;
        let body = resp
            .into_body()
            .with_config()
            .limit(MAX_MANIFEST_BYTES)
            .read_to_vec()
            .map_err(|e| format!("failed reading manifest for {repo}:{tag_or_digest}: {e}"))?;
        let parsed: OciManifest = serde_json::from_slice(&body)
            .map_err(|e| format!("invalid OCI manifest for {repo}:{tag_or_digest}: {e}"))?;
        Ok((body, parsed))
    }

    fn fetch_blob_verified(
        &self,
        repo: &str,
        digest: &str,
        auth_header: &mut Option<String>,
    ) -> Result<Vec<u8>, String> {
        let resp = self.get_with_auth(repo, &format!("blobs/{digest}"), "*/*", auth_header)?;
        let mut reader = resp.into_body().into_reader();
        let mut out = Vec::new();
        let mut hasher = Sha256::new();
        let mut buf = [0_u8; 32_768];
        let mut total: u64 = 0;
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| format!("failed downloading blob {digest}: {e}"))?;
            if n == 0 {
                break;
            }
            let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
            total = total.saturating_add(n_u64);
            if total > MAX_LAYER_BYTES {
                return Err(format!(
                    "blob {digest} exceeds maximum allowed size ({MAX_LAYER_BYTES} bytes)"
                ));
            }
            let chunk = buf.get(..n).unwrap_or(&[]);
            hasher.update(chunk);
            out.extend_from_slice(chunk);
        }
        let actual = format!("sha256:{}", hex_lower(&hasher.finalize()));
        if actual != digest {
            return Err(format!(
                "SHA-256 mismatch for {repo} blob: expected {digest}, got {actual}"
            ));
        }
        Ok(out)
    }

    fn get_with_auth(
        &self,
        repo: &str,
        path: &str,
        accept: &str,
        auth_header: &mut Option<String>,
    ) -> Result<ureq::http::Response<ureq::Body>, String> {
        let url = format!("{}://{}/v2/{repo}/{path}", self.scheme, self.registry);
        for attempt in 0_u8..2_u8 {
            let mut req = self.agent.get(&url).header("Accept", accept);
            if let Some(auth) = auth_header.as_deref() {
                req = req.header("Authorization", auth);
            }
            let resp = req.call().map_err(|e| format!("HTTP GET {url}: {e}"))?;
            let status = resp.status().as_u16();
            if status == 401 && attempt == 0 {
                let challenge = resp
                    .headers()
                    .get("www-authenticate")
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        format!(
                            "registry {} returned 401 without WWW-Authenticate header",
                            self.registry
                        )
                    })?
                    .to_string();
                *auth_header = Some(self.solve_auth_challenge(&challenge)?);
                continue;
            }
            if !(200..300).contains(&status) {
                return Err(format!(
                    "registry {} returned HTTP {status} for {repo}/{path}",
                    self.registry
                ));
            }
            return Ok(resp);
        }
        Err(format!("registry {} denied access to {repo}", self.registry))
    }

    fn solve_auth_challenge(&self, challenge: &str) -> Result<String, String> {
        let basic_creds = lookup_env_basic_auth();
        if challenge.starts_with("Basic ") {
            return basic_creds.map(|b64| format!("Basic {b64}")).ok_or_else(|| {
                format!(
                    "registry {} requires Basic auth (set GHCR_TOKEN / WASMOS_REGISTRY_TOKEN)",
                    self.registry
                )
            });
        }
        let params = challenge
            .strip_prefix("Bearer ")
            .ok_or_else(|| format!("unsupported WWW-Authenticate scheme: {challenge}"))?;

        let mut realm = None;
        let mut query = Vec::new();
        for part in split_auth_params(params) {
            let Some((k, v)) = part.split_once('=') else {
                continue;
            };
            let val = v.trim_matches('"');
            match k.trim() {
                "realm" => realm = Some(val.to_string()),
                key @ ("service" | "scope") => query.push((key.to_string(), val.to_string())),
                _ => {}
            }
        }
        let realm_url = realm.ok_or_else(|| "Bearer challenge missing `realm`".to_string())?;

        for use_creds in [true, false] {
            if use_creds && basic_creds.is_none() {
                continue;
            }
            let mut req = self.agent.get(&realm_url);
            for (k, v) in &query {
                req = req.query(k, v);
            }
            if use_creds {
                if let Some(b64) = &basic_creds {
                    req = req.header("Authorization", &format!("Basic {b64}"));
                }
            }
            let resp = req
                .call()
                .map_err(|e| format!("token request {realm_url}: {e}"))?;
            if resp.status().as_u16() != 200 {
                if use_creds {
                    continue;
                }
                return Err(format!("token endpoint returned HTTP {}", resp.status()));
            }
            let raw = resp
                .into_body()
                .with_config()
                .limit(MAX_MANIFEST_BYTES)
                .read_to_vec()
                .map_err(|e| format!("failed reading token response: {e}"))?;
            let doc: Value = serde_json::from_slice(&raw)
                .map_err(|e| format!("invalid token JSON response: {e}"))?;
            if let Some(tok) = doc
                .get("token")
                .and_then(Value::as_str)
                .or_else(|| doc.get("access_token").and_then(Value::as_str))
            {
                return Ok(format!("Bearer {tok}"));
            }
        }
        Err("registry token endpoint did not return a token".to_string())
    }
}

fn is_plain_http(host: &str) -> bool {
    host == "localhost"
        || host.starts_with("localhost:")
        || host.starts_with("127.0.0.1")
        || host.starts_with("[::1]")
}

fn lookup_env_basic_auth() -> Option<String> {
    let tok = env::var("WASMOS_REGISTRY_TOKEN")
        .or_else(|_| env::var("GHCR_TOKEN"))
        .or_else(|_| env::var("GITHUB_TOKEN"))
        .ok()
        .filter(|s| !s.is_empty())?;
    let user = env::var("WASMOS_REGISTRY_USER")
        .or_else(|_| env::var("GHCR_USER"))
        .or_else(|_| env::var("GITHUB_ACTOR"))
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "token".to_string());
    Some(BASE64_STD.encode(format!("{user}:{tok}")))
}

fn split_auth_params(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_quotes = false;
    let mut start = 0;
    for (idx, ch) in input.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                if let Some(seg) = input.get(start..idx) {
                    parts.push(seg.trim());
                }
                start = idx.saturating_add(1);
            }
            _ => {}
        }
    }
    if let Some(tail) = input.get(start..) {
        let trimmed = tail.trim();
        if !trimmed.is_empty() {
            parts.push(trimmed);
        }
    }
    parts
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex_lower(&digest)
}

fn verify_digest(data: &[u8], expected: &str) -> Result<(), String> {
    let actual = format!("sha256:{}", sha256_hex(data));
    if actual != expected {
        return Err(format!("digest mismatch: expected {expected}, got {actual}"));
    }
    Ok(())
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0f);
        if let (Some(&c1), Some(&c2)) = (HEX.get(hi), HEX.get(lo)) {
            s.push(char::from(c1));
            s.push(char::from(c2));
        }
    }
    s
}
