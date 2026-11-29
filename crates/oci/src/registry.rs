//! OCI Distribution v2 registry client, Bearer/Basic challenge solver,
//! and host-scoped Docker credential lookup (`X-04`).

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::config::{INDEX_TYPES, MANIFEST_TYPES};
use crate::reference::{is_docker_hub_registry, registry_key_matches, ImageReference};
pub use crate::reference::validate_token_realm_url;
use crate::transport::{HttpRequest, HttpResponse, RegistryTransport, MAX_DOCUMENT_BYTES};
use crate::{hex_lower, parse_sha256_hex};

/// OCI Distribution v2 client parameterized over a [`RegistryTransport`].
pub struct RegistryClient<'a> {
    transport: &'a dyn RegistryTransport,
    scheme: &'static str,
    host: String,
    registry_key: String,
    repository: String,
    auth_header: Option<String>,
    docker_config_override: Option<Value>,
}

impl<'a> RegistryClient<'a> {
    #[must_use]
    pub fn new(reference: &ImageReference, transport: &'a dyn RegistryTransport) -> Self {
        let scheme = if reference.is_plain_http() { "http" } else { "https" };
        Self {
            transport,
            scheme,
            host: reference.registry_host().to_string(),
            registry_key: reference.registry.clone(),
            repository: reference.repository.clone(),
            auth_header: None,
            docker_config_override: None,
        }
    }

    #[must_use]
    pub fn with_docker_config(mut self, config: Value) -> Self {
        self.docker_config_override = Some(config);
        self
    }

    fn lookup_basic_auth(&self) -> Option<String> {
        if let Some(doc) = &self.docker_config_override {
            return lookup_docker_basic_auth_from_doc(
                doc,
                &self.registry_key,
                &self.host,
                |_, _| None,
            );
        }
        lookup_docker_basic_auth(&self.registry_key, &self.host)
    }

    pub fn fetch_manifest(&mut self, tag_or_digest: &str) -> Result<(String, Vec<u8>), String> {
        let accept = INDEX_TYPES
            .iter()
            .chain(MANIFEST_TYPES.iter())
            .copied()
            .collect::<Vec<_>>()
            .join(", ");
        let resp = self.get(&format!("manifests/{tag_or_digest}"), &accept)?;
        let media_type = resp
            .content_type
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_string();
        let body = resp.read_body_bounded(MAX_DOCUMENT_BYTES)?;
        Ok((media_type, body))
    }

    pub fn fetch_document(&mut self, path: &str, accept: &str) -> Result<Vec<u8>, String> {
        let resp = self.get(path, accept)?;
        resp.read_body_bounded(MAX_DOCUMENT_BYTES)
    }

    pub fn download_blob_verified(&mut self, digest: &str, dst: &Path) -> Result<(), String> {
        let expected_hex = parse_sha256_hex(digest)?;
        let mut resp = self.get(&format!("blobs/{digest}"), "*/*")?;
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let partial = dst.with_extension("partial");
        let mut file = fs::File::create(&partial).map_err(|e| e.to_string())?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0_u8; 65_536];
        loop {
            let n = resp.body.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            let chunk = buf.get(..n).unwrap_or(&[]);
            hasher.update(chunk);
            file.write_all(chunk).map_err(|e| e.to_string())?;
        }
        file.flush().map_err(|e| e.to_string())?;
        let actual_hex = hex_lower(&hasher.finalize());
        if actual_hex != expected_hex {
            let _ = fs::remove_file(&partial);
            return Err(format!(
                "SHA-256 mismatch for blob {digest}: got sha256:{actual_hex}"
            ));
        }
        fs::rename(&partial, dst).map_err(|e| e.to_string())
    }

    fn get(&mut self, path: &str, accept: &str) -> Result<HttpResponse, String> {
        let url = format!("{}://{}/v2/{}/{}", self.scheme, self.host, self.repository, path);
        for attempt in 0..2_u8 {
            let req = HttpRequest {
                url: url.clone(),
                query: Vec::new(),
                accept: Some(accept.to_string()),
                authorization: self.auth_header.clone(),
            };
            let resp = self.transport.get(&req)?;
            if resp.status == 401 && attempt == 0 {
                let challenge = resp.www_authenticate.ok_or_else(|| {
                    format!("registry {} returned 401 without WWW-Authenticate", self.host)
                })?;
                self.auth_header = Some(self.solve_auth_challenge(&challenge)?);
                continue;
            }
            if !(200..300).contains(&resp.status) {
                return Err(format!("registry {} returned HTTP {} for {path}", self.host, resp.status));
            }
            return Ok(resp);
        }
        Err(format!("registry {} denied access to {}", self.host, self.repository))
    }

    pub(crate) fn solve_auth_challenge(&self, challenge: &str) -> Result<String, String> {
        let basic_creds = self.lookup_basic_auth();
        if challenge.starts_with("Basic ") {
            if let Some(b64) = basic_creds {
                return Ok(format!("Basic {b64}"));
            }
            return Err(format!(
                "registry {} requires Basic authentication (`docker login {}`)",
                self.host, self.registry_key
            ));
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
        validate_token_realm_url(&realm_url)?;

        for use_creds in [true, false] {
            if use_creds && basic_creds.is_none() {
                continue;
            }
            let authorization = if use_creds {
                basic_creds.as_ref().map(|b64| format!("Basic {b64}"))
            } else {
                None
            };
            let req = HttpRequest {
                url: realm_url.clone(),
                query: query.clone(),
                accept: None,
                authorization,
            };
            let resp = self
                .transport
                .get(&req)
                .map_err(|e| format!("token request {realm_url}: {e}"))?;
            if resp.status != 200 {
                if use_creds {
                    continue;
                }
                return Err(format!("token endpoint answered HTTP {}", resp.status));
            }
            let raw = resp.read_body_bounded(MAX_DOCUMENT_BYTES)?;
            let doc: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
            if let Some(tok) = doc
                .get("token")
                .and_then(Value::as_str)
                .or_else(|| doc.get("access_token").and_then(Value::as_str))
            {
                return Ok(format!("Bearer {tok}"));
            }
        }
        Err("token service returned no token".to_string())
    }
}

/// Reads optional Base64 `username:secret` credentials from env or `~/.docker/config.json`,
/// strictly scoped to `registry_key` / `host`.
fn lookup_docker_basic_auth(registry_key: &str, host: &str) -> Option<String> {
    if let Ok(tok) = env::var("WASMOS_REGISTRY_TOKEN") {
        let host_allowed = match env::var("WASMOS_REGISTRY_HOST") {
            Ok(scoped) if !scoped.is_empty() => registry_key_matches(&scoped, registry_key, host),
            _ => true,
        };
        if host_allowed {
            let user = env::var("WASMOS_REGISTRY_USER").unwrap_or_else(|_| "token".to_string());
            return Some(BASE64_STD.encode(format!("{user}:{tok}")));
        }
    }
    let home = env::var("HOME").ok()?;
    let cfg_path = PathBuf::from(home).join(".docker/config.json");
    let bytes = fs::read(cfg_path).ok()?;
    let doc: Value = serde_json::from_slice(&bytes).ok()?;
    lookup_docker_basic_auth_from_doc(&doc, registry_key, host, invoke_docker_cred_helper)
}

pub fn lookup_docker_basic_auth_from_doc(
    doc: &Value,
    registry_key: &str,
    host: &str,
    mut run_helper: impl FnMut(&str, &str) -> Option<String>,
) -> Option<String> {
    let is_hub = is_docker_hub_registry(registry_key, host);
    let mut exact_candidates: Vec<String> = Vec::new();
    let mut push_unique = |cand: String| {
        if !exact_candidates.iter().any(|existing| existing == &cand) {
            exact_candidates.push(cand);
        }
    };
    push_unique(registry_key.to_string());
    push_unique(host.to_string());
    push_unique(format!("https://{registry_key}"));
    push_unique(format!("https://{host}"));
    if is_hub {
        push_unique("https://index.docker.io/v1/".to_string());
        push_unique("index.docker.io".to_string());
    }

    if let Some(helpers) = doc.get("credHelpers").and_then(Value::as_object) {
        for cand in &exact_candidates {
            if let Some(helper) = helpers.get(cand).and_then(Value::as_str) {
                if let Some(b64) = run_helper(helper, cand) {
                    return Some(b64);
                }
            }
        }
        for (key, val) in helpers {
            if registry_key_matches(key, registry_key, host) {
                if let Some(b64) = val.as_str().and_then(|helper| run_helper(helper, key)) {
                    return Some(b64);
                }
            }
        }
    }

    if let Some(auths) = doc.get("auths").and_then(Value::as_object) {
        let extract_auth = |entry: &Value| {
            entry
                .get("auth")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        for cand in &exact_candidates {
            if let Some(b64) = auths.get(cand).and_then(extract_auth) {
                return Some(b64);
            }
        }
        for (key, entry) in auths {
            if registry_key_matches(key, registry_key, host) {
                if let Some(b64) = extract_auth(entry) {
                    return Some(b64);
                }
            }
        }
    }

    if let Some(store_helper) = doc
        .get("credsStore")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let mut store_targets: Vec<&str> = vec![registry_key];
        if host != registry_key {
            store_targets.push(host);
        }
        if is_hub {
            store_targets.push("https://index.docker.io/v1/");
        }
        for cand in store_targets {
            if let Some(b64) = run_helper(store_helper, cand) {
                return Some(b64);
            }
        }
    }
    None
}

fn invoke_docker_cred_helper(helper: &str, server: &str) -> Option<String> {
    let bin = format!("docker-credential-{helper}");
    let mut child = Command::new(bin)
        .arg("get")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = writeln!(stdin, "{server}");
    }
    let out = child.wait_with_output().ok()?;
    if !out.status.success() {
        return None;
    }
    let doc: Value = serde_json::from_slice(&out.stdout).ok()?;
    let user = doc.get("Username")?.as_str()?;
    let secret = doc.get("Secret")?.as_str()?;
    if secret.is_empty() {
        return None;
    }
    Some(BASE64_STD.encode(format!("{user}:{secret}")))
}

fn split_auth_params(text: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for ch in text.chars() {
        match ch {
            '"' => {
                quoted = !quoted;
                cur.push(ch);
            }
            ',' if !quoted => parts.push(std::mem::take(&mut cur)),
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    parts
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::config::OCI_MANIFEST_MEDIA_TYPE;
    use crate::reference::ImageReference;
    use crate::transport::MockTransport;

    use super::{lookup_docker_basic_auth_from_doc, validate_token_realm_url, RegistryClient};

    #[test]
    fn credentials_are_scoped_to_matching_registry_and_realms_require_https() {
        let docker_cfg = json!({
            "auths": {
                "https://index.docker.io/v1/": { "auth": "ZG9ja2VyOmh1Yg==" },
                "ghcr.io": { "auth": "Z2hjcjp0b2tlbg==" }
            },
            "credHelpers": { "private.registry.internal": "myhelper" }
        });

        assert_eq!(
            lookup_docker_basic_auth_from_doc(&docker_cfg, "docker.io", "registry-1.docker.io", |_, _| None),
            Some("ZG9ja2VyOmh1Yg==".to_string())
        );
        assert_eq!(
            lookup_docker_basic_auth_from_doc(&docker_cfg, "ghcr.io", "ghcr.io", |_, _| None),
            Some("Z2hjcjp0b2tlbg==".to_string())
        );
        assert_eq!(
            lookup_docker_basic_auth_from_doc(
                &docker_cfg,
                "private.registry.internal",
                "private.registry.internal",
                |helper, server| {
                    assert_eq!((helper, server), ("myhelper", "private.registry.internal"));
                    Some("cHJpdjpzZWNyZXQ=".to_string())
                }
            ),
            Some("cHJpdjpzZWNyZXQ=".to_string())
        );
        assert_eq!(
            lookup_docker_basic_auth_from_doc(&docker_cfg, "other.example.com", "other.example.com", |_, _| {
                Some("SHOULD_NOT_BE_CALLED".to_string())
            }),
            None
        );
        assert_eq!(
            lookup_docker_basic_auth_from_doc(&docker_cfg, "127.0.0.1:5000", "127.0.0.1:5000", |_, _| {
                Some("SHOULD_NOT_BE_CALLED".to_string())
            }),
            None
        );

        let mock = MockTransport::new();
        if let Ok(r) = ImageReference::parse("other.example.com/team/app:v1") {
            let client = RegistryClient::new(&r, &mock).with_docker_config(docker_cfg.clone());
            assert!(client.solve_auth_challenge(r#"Basic realm="other""#).is_err());
        }

        assert!(validate_token_realm_url("https://auth.docker.io/token").is_ok());
        assert!(validate_token_realm_url("http://auth.docker.io/token").is_err());
        assert!(validate_token_realm_url("http://127.0.0.1:5000/token").is_err());
        assert!(validate_token_realm_url("file:///etc/passwd").is_err());
        assert!(validate_token_realm_url("https://").is_err());
        assert!(validate_token_realm_url("https://user:pass@evil.example/token").is_err());

        if let Ok(r) = ImageReference::parse("ghcr.io/submilli/app:v1") {
            let client = RegistryClient::new(&r, &mock).with_docker_config(docker_cfg);
            let bad = r#"Bearer realm="http://evil.example.com/token",service="ghcr.io""#;
            assert!(client.solve_auth_challenge(bad).is_err());
        }
    }

    #[test]
    fn basic_challenge_on_other_host_receives_no_credentials() {
        let mock = MockTransport::new();
        mock.add_unauthorized(
            "http://127.0.0.1:5000/v2/submilli/test/manifests/v1",
            "Basic realm=\"other\"",
        );
        let docker_cfg = json!({
            "auths": {
                "https://index.docker.io/v1/": { "auth": "ZG9ja2VyOmh1Yg==" },
                "ghcr.io": { "auth": "Z2hjcjp0b2tlbg==" }
            }
        });
        if let Ok(r) = ImageReference::parse("127.0.0.1:5000/submilli/test:v1") {
            let mut client = RegistryClient::new(&r, &mock).with_docker_config(docker_cfg);
            assert!(client.fetch_manifest("v1").is_err());
        }
        let recorded = mock.recorded_requests();
        assert_eq!(recorded.len(), 1);
        assert!(recorded.iter().all(|req| req.authorization.is_none()));
    }

    #[test]
    fn bearer_challenge_exchanges_https_token_and_retries() {
        let mock = MockTransport::new();
        mock.add_unauthorized(
            "https://ghcr.io/v2/submilli/app/manifests/v1",
            r#"Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:submilli/app:pull""#,
        );
        mock.add_ok("https://ghcr.io/token", "application/json", br#"{"token":"jwt-xyz"}"#.to_vec());
        mock.add_ok(
            "https://ghcr.io/v2/submilli/app/manifests/v1",
            OCI_MANIFEST_MEDIA_TYPE,
            br#"{"schemaVersion":2}"#.to_vec(),
        );

        let Ok(r) = ImageReference::parse("ghcr.io/submilli/app:v1") else { return };
        let mut client = RegistryClient::new(&r, &mock).with_docker_config(json!({}));
        assert_eq!(
            client.fetch_manifest("v1"),
            Ok((OCI_MANIFEST_MEDIA_TYPE.to_string(), br#"{"schemaVersion":2}"#.to_vec()))
        );
        let reqs = mock.recorded_requests();
        assert_eq!(reqs.len(), 3);
        assert_eq!(reqs.get(2).and_then(|q| q.authorization.as_deref()), Some("Bearer jwt-xyz"));
    }
}
