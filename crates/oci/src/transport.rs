//! HTTP transport trait (`RegistryTransport`) for OCI Distribution clients,
//! with production `UreqTransport` and deterministic in-memory `MockTransport`.

use std::collections::{BTreeMap, VecDeque};
use std::io::{Cursor, Read};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

/// Outgoing HTTP GET request issued by [`crate::RegistryClient`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRequest {
    pub url: String,
    pub query: Vec<(String, String)>,
    pub accept: Option<String>,
    pub authorization: Option<String>,
}

/// Streaming HTTP response returned by a [`RegistryTransport`].
pub struct HttpResponse {
    pub status: u16,
    pub content_type: String,
    pub www_authenticate: Option<String>,
    pub body: Box<dyn Read + Send>,
}

impl HttpResponse {
    #[must_use]
    pub fn from_bytes(
        status: u16,
        content_type: impl Into<String>,
        www_authenticate: Option<String>,
        bytes: Vec<u8>,
    ) -> Self {
        Self {
            status,
            content_type: content_type.into(),
            www_authenticate,
            body: Box::new(Cursor::new(bytes)),
        }
    }

    /// Reads the response body up to `max_bytes`, failing if the body exceeds `max_bytes`.
    pub fn read_body_bounded(self, max_bytes: u64) -> Result<Vec<u8>, String> {
        let cap_limit = max_bytes.saturating_add(1);
        let mut limited = self.body.take(cap_limit);
        let mut out = Vec::new();
        limited.read_to_end(&mut out).map_err(|e| e.to_string())?;
        if u64::try_from(out.len()).unwrap_or(u64::MAX) > max_bytes {
            return Err(format!(
                "HTTP response body exceeds maximum size ({max_bytes} bytes)"
            ));
        }
        Ok(out)
    }
}

/// Dependency-inverted HTTP transport for OCI registry & token endpoints.
pub trait RegistryTransport: Send + Sync {
    fn get(&self, req: &HttpRequest) -> Result<HttpResponse, String>;
}

/// How long [`UreqTransport`] waits on a registry (`docs/arch.md` §13.6). A registry that
/// does not answer, or stops sending, fails the pull instead of holding it for good.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeouts {
    /// Resolving the registry's name, and connecting to it. Default 30 s.
    pub connect: Duration,
    /// Sending a request and receiving the response's headers. Default 60 s.
    pub response: Duration,
    /// One read or write while a request or response is under way, a TLS handshake's
    /// included: a body that stalls fails after this, one that keeps arriving does not.
    /// Default 60 s.
    pub idle: Duration,
    /// One request with its whole response, the body of a layer included. Default 1 h.
    pub exchange: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(30),
            response: Duration::from_secs(60),
            idle: Duration::from_secs(60),
            exchange: Duration::from_secs(3600),
        }
    }
}

/// Production HTTP/HTTPS transport backed by `ureq`.
pub struct UreqTransport {
    agent: ureq::Agent,
}

impl Default for UreqTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl UreqTransport {
    /// A transport with the default [`Timeouts`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_timeouts(Timeouts::default())
    }

    #[must_use]
    pub fn with_timeouts(timeouts: Timeouts) -> Self {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_resolve(Some(timeouts.connect))
            .timeout_connect(Some(timeouts.connect))
            .timeout_send_request(Some(timeouts.response))
            .timeout_recv_response(Some(timeouts.response))
            .timeout_per_read(Some(timeouts.idle))
            .timeout_per_write(Some(timeouts.idle))
            .timeout_per_call(Some(timeouts.exchange))
            .build()
            .into();
        Self { agent }
    }
}

impl RegistryTransport for UreqTransport {
    fn get(&self, req: &HttpRequest) -> Result<HttpResponse, String> {
        let mut builder = self.agent.get(&req.url);
        for (k, v) in &req.query {
            builder = builder.query(k, v);
        }
        if let Some(accept) = &req.accept {
            builder = builder.header("Accept", accept);
        }
        if let Some(auth) = &req.authorization {
            builder = builder.header("Authorization", auth);
        }
        let resp = builder
            .call()
            .map_err(|e| format!("HTTP GET {}: {e}", req.url))?;
        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let www_authenticate = resp
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let reader = resp.into_body().into_reader();
        Ok(HttpResponse {
            status,
            content_type,
            www_authenticate,
            body: Box::new(reader),
        })
    }
}

/// Canned HTTP reply stored in [`MockTransport`].
#[derive(Clone, Debug)]
pub struct MockReply {
    pub status: u16,
    pub content_type: String,
    pub www_authenticate: Option<String>,
    pub body: Vec<u8>,
}

#[derive(Default)]
struct MockState {
    routes: BTreeMap<String, VecDeque<MockReply>>,
    recorded: Vec<HttpRequest>,
}

/// Deterministic in-memory [`RegistryTransport`] for offline/sandboxed testing.
#[derive(Default)]
pub struct MockTransport {
    state: Mutex<MockState>,
}

impl MockTransport {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a response for `url`. If multiple responses are registered for the same URL,
    /// earlier ones are popped first and the final response is repeated for subsequent calls.
    pub fn add_response(&self, url: impl Into<String>, reply: MockReply) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.routes.entry(url.into()).or_default().push_back(reply);
    }

    pub fn add_ok(&self, url: impl Into<String>, content_type: impl Into<String>, body: Vec<u8>) {
        self.add_response(
            url,
            MockReply {
                status: 200,
                content_type: content_type.into(),
                www_authenticate: None,
                body,
            },
        );
    }

    pub fn add_unauthorized(&self, url: impl Into<String>, www_authenticate: impl Into<String>) {
        self.add_response(
            url,
            MockReply {
                status: 401,
                content_type: "application/json".to_string(),
                www_authenticate: Some(www_authenticate.into()),
                body: Vec::new(),
            },
        );
    }

    #[must_use]
    pub fn recorded_requests(&self) -> Vec<HttpRequest> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.recorded.clone()
    }
}

impl RegistryTransport for MockTransport {
    fn get(&self, req: &HttpRequest) -> Result<HttpResponse, String> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.recorded.push(req.clone());
        let reply = guard.routes.get_mut(&req.url).and_then(|queue| {
            if queue.len() > 1 {
                queue.pop_front()
            } else {
                queue.front().cloned()
            }
        });
        match reply {
            Some(r) => Ok(HttpResponse::from_bytes(
                r.status,
                r.content_type,
                r.www_authenticate,
                r.body,
            )),
            None => Ok(HttpResponse::from_bytes(
                404,
                "text/plain",
                None,
                b"not found".to_vec(),
            )),
        }
    }
}

#[cfg(test)]
#[path = "transport_tests.rs"]
mod timeout_tests;

#[cfg(test)]
mod tests {
    use super::{HttpRequest, HttpResponse, MockTransport, RegistryTransport};

    #[test]
    fn mock_transport_queues_replies_and_enforces_body_bounds() {
        let mock = MockTransport::new();
        mock.add_unauthorized(
            "https://reg.example/v2/app/manifests/v1",
            "Basic realm=\"x\"",
        );
        mock.add_ok(
            "https://reg.example/v2/app/manifests/v1",
            "application/json",
            b"{\"ok\":true}".to_vec(),
        );

        let req = HttpRequest {
            url: "https://reg.example/v2/app/manifests/v1".to_string(),
            query: Vec::new(),
            accept: None,
            authorization: None,
        };
        let first = mock.get(&req);
        assert!(first.is_ok());
        if let Ok(r1) = first {
            assert_eq!(r1.status, 401);
        }
        let second = mock.get(&req);
        assert!(second.is_ok());
        if let Ok(r2) = second {
            assert_eq!(r2.status, 200);
            assert_eq!(r2.read_body_bounded(64), Ok(b"{\"ok\":true}".to_vec()));
        }
        assert_eq!(mock.recorded_requests().len(), 2);

        let big = HttpResponse::from_bytes(200, "application/octet-stream", None, vec![0_u8; 10]);
        assert!(big.read_body_bounded(5).is_err());
    }
}
