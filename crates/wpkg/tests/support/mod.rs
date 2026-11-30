//! In-memory [`RegistryTransport`] mock and fixture builders for `wpkg` tests.

use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use flate2::write::GzEncoder;
use flate2::Compression;
use serde_json::{json, Value};

use wpkg::oci::{sha256_hex, OciClient};
use wpkg::transport::{RegistryTransport, TransportResponse};

type RouteMap = Arc<Mutex<BTreeMap<String, (String, Vec<u8>)>>>;

#[derive(Clone)]
pub struct MockRegistry {
    pub host: &'static str,
    routes: RouteMap,
    bearer_token: Option<String>,
}

impl MockRegistry {
    pub fn new() -> Self {
        Self {
            host: "registry.wasmos.test",
            routes: Arc::new(Mutex::new(BTreeMap::new())),
            bearer_token: None,
        }
    }

    pub fn with_bearer_token(token: &str) -> Self {
        Self {
            host: "registry.wasmos.test",
            routes: Arc::new(Mutex::new(BTreeMap::new())),
            bearer_token: Some(token.to_string()),
        }
    }

    pub fn client(&self, org: &str) -> OciClient {
        OciClient::with_transport(
            self.host.to_string(),
            org.to_string(),
            Box::new(self.clone()),
        )
    }

    pub fn insert_route(
        &self,
        path: String,
        content_type: &str,
        body: Vec<u8>,
    ) -> Result<(), String> {
        let mut guard = self.routes.lock().map_err(|e| e.to_string())?;
        guard.insert(path, (content_type.to_string(), body));
        Ok(())
    }

    pub fn publish_tgz_with_abi(
        &self,
        repo: &str,
        tag: &str,
        abi: Option<u32>,
        tgz: Vec<u8>,
    ) -> Result<(String, String), String> {
        let layer_digest = format!("sha256:{}", sha256_hex(&tgz));
        let mut annotations = serde_json::Map::new();
        if let Some(a) = abi {
            annotations.insert("org.wasmos.abi".to_string(), json!(a.to_string()));
        }
        let manifest = json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "annotations": annotations,
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": layer_digest,
                "size": tgz.len(),
            }]
        });
        let manifest_bytes = serde_json::to_vec(&manifest).map_err(|e| e.to_string())?;
        let manifest_digest = format!("sha256:{}", sha256_hex(&manifest_bytes));
        self.insert_route(
            format!("/v2/{repo}/blobs/{layer_digest}"),
            "application/octet-stream",
            tgz,
        )?;
        self.insert_route(
            format!("/v2/{repo}/manifests/{tag}"),
            "application/vnd.oci.image.manifest.v1+json",
            manifest_bytes.clone(),
        )?;
        self.insert_route(
            format!("/v2/{repo}/manifests/{manifest_digest}"),
            "application/vnd.oci.image.manifest.v1+json",
            manifest_bytes,
        )?;
        Ok((manifest_digest, layer_digest))
    }

    pub fn publish_index(
        &self,
        abi: u32,
        generated_at: &str,
        packages: Value,
    ) -> Result<(), String> {
        let index_bytes = serde_json::to_vec(&json!({
            "schema": 2,
            "abi": abi,
            "arch": "wasm64",
            "os": "linux",
            "triple": "wasm64-submilli-linux-musl",
            "generated_at": generated_at,
            "packages": packages
        }))
        .map_err(|e| e.to_string())?;
        let idx_tgz = build_tgz(&[("index.json", &index_bytes, 0o644)], &[])?;
        let _ =
            self.publish_tgz_with_abi("wasmos-pkgs/index", &format!("v{abi}"), Some(abi), idx_tgz)?;
        Ok(())
    }
}

impl RegistryTransport for MockRegistry {
    fn get(
        &self,
        url: &str,
        query: &[(String, String)],
        headers: &[(&str, &str)],
    ) -> Result<TransportResponse, String> {
        let path = url_path(url);

        if let Some(expected_token) = &self.bearer_token {
            if path == "/token" {
                let has_service = query.iter().any(|(k, _)| k == "service");
                let has_scope = query.iter().any(|(k, _)| k == "scope");
                if !has_service || !has_scope {
                    return Ok(TransportResponse {
                        status: 400,
                        headers: BTreeMap::new(),
                        body: Box::new(Cursor::new(b"missing query params".to_vec())),
                    });
                }
                let body = serde_json::to_vec(&json!({ "token": expected_token }))
                    .map_err(|e| e.to_string())?;
                return Ok(TransportResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: Box::new(Cursor::new(body)),
                });
            }

            let want_auth = format!("Bearer {expected_token}");
            let authorized = headers
                .iter()
                .any(|&(k, v)| k.eq_ignore_ascii_case("authorization") && v == want_auth);
            if !authorized {
                let mut hdrs = BTreeMap::new();
                hdrs.insert(
                    "www-authenticate".to_string(),
                    format!(
                        "Bearer realm=\"https://{}/token\",service=\"{}\",scope=\"repository:wasmos-pkgs/pkg:pull\"",
                        self.host, self.host
                    ),
                );
                return Ok(TransportResponse {
                    status: 401,
                    headers: hdrs,
                    body: Box::new(Cursor::new(Vec::new())),
                });
            }
        }

        let resp_opt = self
            .routes
            .lock()
            .ok()
            .and_then(|map| map.get(path).cloned());
        match resp_opt {
            Some((ctype, body)) => {
                let mut hdrs = BTreeMap::new();
                hdrs.insert("content-type".to_string(), ctype);
                Ok(TransportResponse {
                    status: 200,
                    headers: hdrs,
                    body: Box::new(Cursor::new(body)),
                })
            }
            None => Ok(TransportResponse {
                status: 404,
                headers: BTreeMap::new(),
                body: Box::new(Cursor::new(b"not found".to_vec())),
            }),
        }
    }
}

fn url_path(url: &str) -> &str {
    let without_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    match without_scheme.find('/') {
        Some(idx) => without_scheme.get(idx..).unwrap_or("/"),
        None => "/",
    }
}

pub fn minimal_wasm_with_abi(major: u16) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(b"smli");
    payload.extend_from_slice(&major.to_le_bytes());
    payload.extend_from_slice(&0_u16.to_le_bytes());
    payload.push(0);
    payload.extend_from_slice(&[0, 0, 0]);
    payload.extend_from_slice(&0_u32.to_le_bytes());

    let name = b"submilli.target";
    let mut sec = Vec::new();
    sec.push(u8::try_from(name.len()).unwrap_or(0));
    sec.extend_from_slice(name);
    sec.extend_from_slice(&payload);

    let mut wasm = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
    wasm.push(0x00);
    wasm.push(u8::try_from(sec.len()).unwrap_or(0));
    wasm.extend_from_slice(&sec);
    wasm
}

pub fn write_rootfs_abi(root: &Path, abi: u32) -> Result<(), String> {
    let etc = root.join("etc");
    fs::create_dir_all(&etc).map_err(|e| e.to_string())?;
    fs::write(etc.join("wasmos-abi"), format!("{abi}\n")).map_err(|e| e.to_string())?;
    fs::write(
        etc.join("os-release"),
        format!("ID=wasmos\nWASMOS_ABI_MAJOR={abi}\n"),
    )
    .map_err(|e| e.to_string())
}

pub fn build_tgz(
    files: &[(&str, &[u8], u32)],
    symlinks: &[(&str, &str)],
) -> Result<Vec<u8>, String> {
    build_tgz_with_links(files, symlinks, &[])
}

pub fn build_tgz_with_links(
    files: &[(&str, &[u8], u32)],
    symlinks: &[(&str, &str)],
    hardlinks: &[(&str, &str)],
) -> Result<Vec<u8>, String> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    {
        let mut tar = tar::Builder::new(&mut enc);
        for (path, content, mode) in files {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(u64::try_from(content.len()).unwrap_or(0));
            hdr.set_mode(*mode);
            hdr.set_cksum();
            tar.append_data(&mut hdr, path, *content)
                .map_err(|e| e.to_string())?;
        }
        for (path, target) in symlinks {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Symlink);
            hdr.set_size(0);
            hdr.set_mode(0o777);
            tar.append_link(&mut hdr, path, target)
                .map_err(|e| e.to_string())?;
        }
        for (path, target) in hardlinks {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Link);
            hdr.set_size(0);
            hdr.set_mode(0o755);
            tar.append_link(&mut hdr, path, target)
                .map_err(|e| e.to_string())?;
        }
        tar.finish().map_err(|e| e.to_string())?;
    }
    enc.finish().map_err(|e| e.to_string())
}

pub fn temp_root(tag: &str) -> Result<PathBuf, String> {
    let dir = std::env::temp_dir().join(format!("wpkg-test-{tag}-{}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir).map_err(|e| e.to_string())?;
    }
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}
