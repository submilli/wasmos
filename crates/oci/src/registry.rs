//! OCI Distribution v2 registry client and Bearer/Basic challenge solver. Credentials are
//! looked up per registry (`credentials.rs`, `X-04`). The client is shared by the threads of
//! one pull, which download layers at once (`docs/arch.md` §13.6).

use std::sync::{Mutex, PoisonError};

use serde_json::Value;

use crate::config::{INDEX_TYPES, MANIFEST_TYPES};
use crate::credentials::{lookup_docker_basic_auth, lookup_docker_basic_auth_from_doc};
use crate::limits::ImageLimits;
pub use crate::reference::validate_token_realm_url;
use crate::reference::ImageReference;
use crate::transport::{HttpRequest, HttpResponse, RegistryTransport};

/// OCI Distribution v2 client parameterized over a [`RegistryTransport`].
pub struct RegistryClient<'a> {
    transport: &'a dyn RegistryTransport,
    scheme: &'static str,
    host: String,
    registry_key: String,
    repository: String,
    auth_header: Mutex<Option<String>>,
    docker_config_override: Option<Value>,
    max_document_bytes: u64,
}

impl<'a> RegistryClient<'a> {
    #[must_use]
    pub fn new(reference: &ImageReference, transport: &'a dyn RegistryTransport) -> Self {
        let scheme = if reference.is_plain_http() {
            "http"
        } else {
            "https"
        };
        Self {
            transport,
            scheme,
            host: reference.registry_host().to_string(),
            registry_key: reference.registry.clone(),
            repository: reference.repository.clone(),
            auth_header: Mutex::new(None),
            docker_config_override: None,
            max_document_bytes: ImageLimits::default().max_document_bytes,
        }
    }

    #[must_use]
    pub fn with_docker_config(mut self, config: Value) -> Self {
        self.docker_config_override = Some(config);
        self
    }

    /// Reads no manifest, configuration or token answer longer than `limits` allows.
    #[must_use]
    pub fn with_limits(mut self, limits: &ImageLimits) -> Self {
        self.max_document_bytes = limits.max_document_bytes;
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

    /// The manifest or index `tag_or_digest`, with its media type.
    pub fn fetch_manifest(&self, tag_or_digest: &str) -> Result<(String, Vec<u8>), String> {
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
        let body = self.read_document(resp, "manifest")?;
        Ok((media_type, body))
    }

    /// A small blob (an image configuration), read whole.
    pub fn fetch_document(&self, path: &str, accept: &str) -> Result<Vec<u8>, String> {
        let resp = self.get(path, accept)?;
        self.read_document(resp, path)
    }

    /// The response for the blob `digest`, whose body the caller streams.
    pub fn open_blob(&self, digest: &str) -> Result<HttpResponse, String> {
        crate::parse_sha256_hex(digest)?;
        self.get(&format!("blobs/{digest}"), "*/*")
    }

    fn read_document(&self, resp: HttpResponse, what: &str) -> Result<Vec<u8>, String> {
        resp.read_body_bounded(self.max_document_bytes)
            .map_err(|e| {
                format!(
                    "registry {}: {what}: {e} (ImageLimits::max_document_bytes)",
                    self.host
                )
            })
    }

    fn get(&self, path: &str, accept: &str) -> Result<HttpResponse, String> {
        let url = format!(
            "{}://{}/v2/{}/{}",
            self.scheme, self.host, self.repository, path
        );
        for attempt in 0..2_u8 {
            let authorization = self
                .auth_header
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            let req = HttpRequest {
                url: url.clone(),
                query: Vec::new(),
                accept: Some(accept.to_string()),
                authorization,
            };
            let resp = self.transport.get(&req)?;
            if resp.status == 401 && attempt == 0 {
                let challenge = resp.www_authenticate.ok_or_else(|| {
                    format!(
                        "registry {} returned 401 without WWW-Authenticate",
                        self.host
                    )
                })?;
                let solved = self.solve_auth_challenge(&challenge)?;
                *self
                    .auth_header
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(solved);
                continue;
            }
            if !(200..300).contains(&resp.status) {
                return Err(format!(
                    "registry {} returned HTTP {} for {path}",
                    self.host, resp.status
                ));
            }
            return Ok(resp);
        }
        Err(format!(
            "registry {} denied access to {}",
            self.host, self.repository
        ))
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
            let raw = self.read_document(resp, "token")?;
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

    use super::{validate_token_realm_url, RegistryClient};
    use crate::credentials::lookup_docker_basic_auth_from_doc;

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
            lookup_docker_basic_auth_from_doc(
                &docker_cfg,
                "docker.io",
                "registry-1.docker.io",
                |_, _| None
            ),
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
            lookup_docker_basic_auth_from_doc(
                &docker_cfg,
                "other.example.com",
                "other.example.com",
                |_, _| { Some("SHOULD_NOT_BE_CALLED".to_string()) }
            ),
            None
        );
        assert_eq!(
            lookup_docker_basic_auth_from_doc(
                &docker_cfg,
                "127.0.0.1:5000",
                "127.0.0.1:5000",
                |_, _| { Some("SHOULD_NOT_BE_CALLED".to_string()) }
            ),
            None
        );

        let mock = MockTransport::new();
        if let Ok(r) = ImageReference::parse("other.example.com/team/app:v1") {
            let client = RegistryClient::new(&r, &mock).with_docker_config(docker_cfg.clone());
            assert!(client
                .solve_auth_challenge(r#"Basic realm="other""#)
                .is_err());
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
            let client = RegistryClient::new(&r, &mock).with_docker_config(docker_cfg);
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
        mock.add_ok(
            "https://ghcr.io/token",
            "application/json",
            br#"{"token":"jwt-xyz"}"#.to_vec(),
        );
        mock.add_ok(
            "https://ghcr.io/v2/submilli/app/manifests/v1",
            OCI_MANIFEST_MEDIA_TYPE,
            br#"{"schemaVersion":2}"#.to_vec(),
        );

        let Ok(r) = ImageReference::parse("ghcr.io/submilli/app:v1") else {
            return;
        };
        let client = RegistryClient::new(&r, &mock).with_docker_config(json!({}));
        assert_eq!(
            client.fetch_manifest("v1"),
            Ok((
                OCI_MANIFEST_MEDIA_TYPE.to_string(),
                br#"{"schemaVersion":2}"#.to_vec()
            ))
        );
        let reqs = mock.recorded_requests();
        assert_eq!(reqs.len(), 3);
        assert_eq!(
            reqs.get(2).and_then(|q| q.authorization.as_deref()),
            Some("Bearer jwt-xyz")
        );
    }
}
