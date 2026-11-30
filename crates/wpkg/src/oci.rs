//! Pure-Rust OCI Distribution v2 client backed by [`RegistryTransport`].
//!
//! Handles Bearer/Basic authentication, multi-arch `linux/wasm64` manifest
//! selection, `org.wasmos.abi` enforcement, and SHA-256 digest verification.

use std::env;
use std::io::Read;

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use flate2::read::GzDecoder;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tar::Archive;

use crate::model::{OciManifest, PackageIndex, ABI_LABEL_KEY, LEGACY_ABI_MAJOR};
use crate::transport::{
    hex_lower, HashingLimitReader, RegistryTransport, TransportResponse, UreqTransport,
};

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

/// Streaming OCI package layer handle (manifest & ABI already verified; call
/// `reader.finish_and_verify(&layer_digest, ...)` after consuming the stream).
pub struct PulledPackageStream {
    pub image_ref: String,
    pub manifest_digest: String,
    pub layer_digest: String,
    pub abi_major: Option<u32>,
    pub reader: HashingLimitReader,
}

/// Client for pulling packages and the package index from an OCI registry.
pub struct OciClient {
    transport: Box<dyn RegistryTransport>,
    registry: String,
    org: String,
    scheme: &'static str,
}

impl OciClient {
    /// Creates an OCI client using the default pure-Rust [`UreqTransport`].
    pub fn new(registry: String, org: String) -> Self {
        Self::with_transport(registry, org, Box::new(UreqTransport::new()))
    }

    /// Creates an OCI client backed by a custom [`RegistryTransport`].
    pub fn with_transport(
        registry: String,
        org: String,
        transport: Box<dyn RegistryTransport>,
    ) -> Self {
        let scheme = if is_plain_http(&registry) {
            "http"
        } else {
            "https"
        };
        Self {
            transport,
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

    /// Pulls `<registry>/<org>/index:v<abi_major>` and streams & validates `index.json`.
    pub fn fetch_index(&self, abi_major: u32) -> Result<PackageIndex, String> {
        let tag = format!("v{abi_major}");
        let pulled = self.open_package_stream("index", &tag, Some(abi_major), None)?;
        let gz = GzDecoder::new(pulled.reader);
        let mut archive = Archive::new(gz);
        let mut found: Option<PackageIndex> = None;
        {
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
                    found = Some(index);
                    break;
                }
            }
        }
        let reader = archive.into_inner().into_inner();
        reader.finish_and_verify(&pulled.layer_digest, "index blob")?;
        found.ok_or_else(|| "index archive did not contain `index.json`".to_string())
    }

    /// Opens a streaming `<registry>/<org>/<name>:<tag>` (or `@sha256:...` digest) layer,
    /// enforcing manifest digest, `org.wasmos.abi == expected_abi`, and optional
    /// `expected_layer_digest` before reading the compressed blob.
    pub fn open_package_stream(
        &self,
        name: &str,
        tag_or_digest: &str,
        expected_abi: Option<u32>,
        expected_layer_digest: Option<&str>,
    ) -> Result<PulledPackageStream, String> {
        let repo = format!("{}/{}", self.org, name);
        let mut auth_header: Option<String> = None;

        let (manifest_bytes, mut manifest) =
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
            manifest = sub_manifest;
            manifest_digest = wasm64_digest;
        }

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
        if let Some(want_layer) = expected_layer_digest {
            if !want_layer.is_empty() && layer.digest != want_layer {
                return Err(format!(
                    "layer digest mismatch for `{name}`: index expects {want_layer}, got {}",
                    layer.digest
                ));
            }
        }

        let resp = self.get_with_auth(
            &repo,
            &format!("blobs/{}", layer.digest),
            "*/*",
            &mut auth_header,
        )?;
        let image_ref = if tag_or_digest.starts_with("sha256:") {
            format!("{}/{repo}@{tag_or_digest}", self.registry)
        } else {
            format!("{}/{repo}:{tag_or_digest}", self.registry)
        };
        Ok(PulledPackageStream {
            image_ref,
            manifest_digest,
            layer_digest: layer.digest.clone(),
            abi_major,
            reader: HashingLimitReader::new(resp.body, MAX_LAYER_BYTES),
        })
    }

    /// Pulls `<registry>/<org>/<name>:<tag>` (or `@sha256:...` digest) into memory,
    /// verifying manifest & layer digests. Prefer [`Self::open_package_stream`] for
    /// large packages to avoid buffering the compressed tarball in RAM.
    pub fn pull_package(
        &self,
        name: &str,
        tag_or_digest: &str,
        expected_abi: Option<u32>,
    ) -> Result<PulledPackage, String> {
        let mut pulled = self.open_package_stream(name, tag_or_digest, expected_abi, None)?;
        let mut blob = Vec::new();
        pulled
            .reader
            .read_to_end(&mut blob)
            .map_err(|e| format!("failed downloading blob {}: {e}", pulled.layer_digest))?;
        pulled
            .reader
            .finish_and_verify(&pulled.layer_digest, &format!("{}/{name} blob", self.org))?;
        Ok(PulledPackage {
            image_ref: pulled.image_ref,
            manifest_digest: pulled.manifest_digest,
            layer_digest: pulled.layer_digest,
            abi_major: pulled.abi_major,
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
            .read_to_vec(MAX_MANIFEST_BYTES)
            .map_err(|e| format!("failed reading manifest for {repo}:{tag_or_digest}: {e}"))?;
        let parsed: OciManifest = serde_json::from_slice(&body)
            .map_err(|e| format!("invalid OCI manifest for {repo}:{tag_or_digest}: {e}"))?;
        Ok((body, parsed))
    }

    fn get_with_auth(
        &self,
        repo: &str,
        path: &str,
        accept: &str,
        auth_header: &mut Option<String>,
    ) -> Result<TransportResponse, String> {
        let url = format!("{}://{}/v2/{repo}/{path}", self.scheme, self.registry);
        for attempt in 0_u8..2_u8 {
            let mut headers = Vec::with_capacity(2);
            headers.push(("Accept", accept));
            if let Some(auth) = auth_header.as_deref() {
                headers.push(("Authorization", auth));
            }
            let resp = self
                .transport
                .get(&url, &[], &headers)
                .map_err(|e| format!("HTTP GET {url}: {e}"))?;
            let status = resp.status;
            if status == 401 && attempt == 0 {
                let challenge = resp
                    .header("www-authenticate")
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
        Err(format!(
            "registry {} denied access to {repo}",
            self.registry
        ))
    }

    fn solve_auth_challenge(&self, challenge: &str) -> Result<String, String> {
        let basic_creds = lookup_env_basic_auth();
        if challenge.starts_with("Basic ") {
            return basic_creds
                .map(|b64| format!("Basic {b64}"))
                .ok_or_else(|| {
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
        let basic_hdr = basic_creds.as_ref().map(|b64| format!("Basic {b64}"));

        for use_creds in [true, false] {
            if use_creds && basic_hdr.is_none() {
                continue;
            }
            let mut headers = Vec::new();
            if use_creds {
                if let Some(auth) = basic_hdr.as_deref() {
                    headers.push(("Authorization", auth));
                }
            }
            let resp = self
                .transport
                .get(&realm_url, &query, &headers)
                .map_err(|e| format!("token request {realm_url}: {e}"))?;
            if resp.status != 200 {
                if use_creds {
                    continue;
                }
                return Err(format!("token endpoint returned HTTP {}", resp.status));
            }
            let raw = resp
                .read_to_vec(MAX_MANIFEST_BYTES)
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
        return Err(format!(
            "digest mismatch: expected {expected}, got {actual}"
        ));
    }
    Ok(())
}
