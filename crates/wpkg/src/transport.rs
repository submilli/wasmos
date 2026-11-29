//! Pluggable HTTP transport abstraction for OCI Distribution v2 registries.
//!
//! Decouples `OciClient` protocol, authentication, and digest verification logic
//! from socket I/O (`ureq` + `rustls` + `rustls-rustcrypto`), enabling 100%
//! deterministic, socket-free in-memory testing in sandboxed CI environments.

use std::collections::BTreeMap;
use std::io::Read;
use std::sync::Arc;

use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

/// Raw HTTP response returned by a [`RegistryTransport`].
pub struct TransportResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Box<dyn Read>,
}

impl TransportResponse {
    /// Looks up a response header case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers.get(&lower).map(String::as_str)
    }

    /// Reads the entire response body into memory while enforcing a hard byte limit.
    pub fn read_to_vec(self, limit: u64) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        let cap = limit.saturating_add(1);
        self.body
            .take(cap)
            .read_to_end(&mut out)
            .map_err(|e| e.to_string())?;
        if u64::try_from(out.len()).unwrap_or(u64::MAX) > limit {
            return Err(format!("response body exceeds limit of {limit} bytes"));
        }
        Ok(out)
    }
}

/// Abstract HTTP GET transport for OCI registry and token endpoints.
pub trait RegistryTransport: Send + Sync {
    fn get(
        &self,
        url: &str,
        query: &[(String, String)],
        headers: &[(&str, &str)],
    ) -> Result<TransportResponse, String>;
}

impl<T: RegistryTransport + ?Sized> RegistryTransport for Arc<T> {
    fn get(
        &self,
        url: &str,
        query: &[(String, String)],
        headers: &[(&str, &str)],
    ) -> Result<TransportResponse, String> {
        (**self).get(url, query, headers)
    }
}

/// Production pure-Rust HTTP/TLS transport (`ureq` + `rustls` + `rustls-rustcrypto`).
///
/// Works identically on host Linux/macOS and inside `wasm64-submilli-linux-musl`
/// with zero C/assembly crypto dependencies.
pub struct UreqTransport {
    agent: ureq::Agent,
}

impl UreqTransport {
    pub fn new() -> Self {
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
        Self { agent }
    }
}

impl Default for UreqTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl RegistryTransport for UreqTransport {
    fn get(
        &self,
        url: &str,
        query: &[(String, String)],
        headers: &[(&str, &str)],
    ) -> Result<TransportResponse, String> {
        let mut req = self.agent.get(url);
        for (k, v) in query {
            req = req.query(k, v);
        }
        for &(k, v) in headers {
            req = req.header(k, v);
        }
        let resp = req.call().map_err(|e| e.to_string())?;
        let status = resp.status().as_u16();
        let mut resp_headers = BTreeMap::new();
        for (name, val) in resp.headers() {
            if let Ok(s) = val.to_str() {
                resp_headers.insert(name.as_str().to_ascii_lowercase(), s.to_string());
            }
        }
        let reader = resp.into_body().into_reader();
        Ok(TransportResponse {
            status,
            headers: resp_headers,
            body: Box::new(reader),
        })
    }
}
