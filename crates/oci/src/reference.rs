//! Docker and OCI image reference parsing, registry host matching, and URL validation.

pub const DOCKER_HUB: &str = "docker.io";
pub const DOCKER_HUB_REGISTRY: &str = "registry-1.docker.io";

/// Parsed Docker/OCI image reference (e.g. `ghcr.io/submilli/wasm-os:latest` or `wasmos-base`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageReference {
    pub registry: String,
    pub repository: String,
    pub tag: String,
}

impl ImageReference {
    /// Parses a Docker or OCI image reference into `(registry, repository, tag_or_digest)`.
    pub fn parse(text: &str) -> Result<Self, String> {
        if text.is_empty() || text.chars().any(char::is_whitespace) {
            return Err(format!("invalid image reference `{text}`"));
        }
        let (name, tag) = match text.split_once('@') {
            Some((n, digest)) => (n, digest.to_string()),
            None => match text.rsplit_once(':') {
                Some((n, t)) if !t.contains('/') => (n, t.to_string()),
                _ => (text, "latest".to_string()),
            },
        };
        let (registry, raw_repo) = match name.split_once('/') {
            Some((first, rest))
                if first.contains('.') || first.contains(':') || first == "localhost" =>
            {
                (first.to_string(), rest.to_string())
            }
            _ => (DOCKER_HUB.to_string(), name.to_string()),
        };
        let repository = if registry == DOCKER_HUB && !raw_repo.contains('/') {
            format!("library/{raw_repo}")
        } else {
            raw_repo
        };
        let valid_part = |part: &str| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._-/:".contains(c))
                && !part
                    .split('/')
                    .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        };
        if !valid_part(&registry) || !valid_part(&repository) || !valid_part(&tag) {
            return Err(format!("invalid image reference `{text}`"));
        }
        Ok(Self {
            registry,
            repository,
            tag,
        })
    }

    /// Reconstructs an [`ImageReference`] from a slash-separated path relative to `refs/`.
    #[must_use]
    pub fn from_refs_rel_path(rel_str: &str) -> Option<Self> {
        let mut parts: Vec<&str> = rel_str.split('/').collect();
        if parts.len() < 3 {
            return None;
        }
        let tag = parts
            .pop()
            .unwrap_or("latest")
            .replacen("sha256_", "sha256:", 1);
        let registry = parts.first().copied().unwrap_or(DOCKER_HUB).to_string();
        let repository = parts.get(1..).unwrap_or(&[]).join("/");
        Some(Self {
            registry,
            repository,
            tag,
        })
    }

    #[must_use]
    pub fn registry_host(&self) -> &str {
        if self.registry == DOCKER_HUB {
            DOCKER_HUB_REGISTRY
        } else {
            &self.registry
        }
    }

    #[must_use]
    pub fn is_plain_http(&self) -> bool {
        is_loopback_host(self.registry_host())
    }

    #[must_use]
    pub fn display_short(&self) -> (String, String) {
        let repo = if self.registry == DOCKER_HUB {
            self.repository
                .strip_prefix("library/")
                .unwrap_or(&self.repository)
                .to_string()
        } else {
            format!("{}/{}", self.registry, self.repository)
        };
        (repo, self.tag.clone())
    }

    #[must_use]
    pub fn display(&self) -> String {
        let (repo, tag) = self.display_short();
        if tag.starts_with("sha256:") {
            format!("{repo}@{tag}")
        } else {
            format!("{repo}:{tag}")
        }
    }
}

/// Returns `true` strictly for exact loopback hosts (`localhost`, `127.0.0.1`, `[::1]`, `::1`)
/// with an optional numeric port.
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    let (hostname, port_opt) = if let Some(rest) = host.strip_prefix('[') {
        let Some((inner, tail)) = rest.split_once(']') else {
            return false;
        };
        if tail.is_empty() {
            (inner, None)
        } else if let Some(port) = tail.strip_prefix(':') {
            (inner, Some(port))
        } else {
            return false;
        }
    } else if let Some((h, port)) = host.split_once(':') {
        (h, Some(port))
    } else {
        (host, None)
    };
    if let Some(port) = port_opt {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    matches!(hostname, "localhost" | "127.0.0.1" | "::1")
}

/// Enforces that OAuth/Bearer token realm URLs strictly use `https://` without userinfo (`@`).
pub fn validate_token_realm_url(realm_url: &str) -> Result<(), String> {
    let Some(rest) = realm_url
        .get(..8)
        .filter(|prefix| prefix.eq_ignore_ascii_case("https://"))
        .and_then(|_| realm_url.get(8..))
    else {
        return Err(format!("refusing non-HTTPS token realm `{realm_url}`"));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("invalid token realm URL `{realm_url}`"));
    }
    Ok(())
}

#[must_use]
pub(crate) fn is_docker_hub_registry(registry_key: &str, host: &str) -> bool {
    registry_key.eq_ignore_ascii_case(DOCKER_HUB)
        || host.eq_ignore_ascii_case(DOCKER_HUB_REGISTRY)
        || registry_key.eq_ignore_ascii_case("index.docker.io")
}

fn normalize_registry_key(raw: &str) -> &str {
    let without_scheme = if raw
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        raw.get(8..).unwrap_or("")
    } else if raw
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        raw.get(7..).unwrap_or("")
    } else {
        raw
    };
    without_scheme.split('/').next().unwrap_or("")
}

#[must_use]
pub(crate) fn registry_key_matches(stored_key: &str, registry_key: &str, host: &str) -> bool {
    let norm = normalize_registry_key(stored_key);
    if norm.is_empty() {
        return false;
    }
    if is_docker_hub_registry(registry_key, host) {
        norm.eq_ignore_ascii_case(DOCKER_HUB)
            || norm.eq_ignore_ascii_case(DOCKER_HUB_REGISTRY)
            || norm.eq_ignore_ascii_case("index.docker.io")
    } else {
        norm.eq_ignore_ascii_case(registry_key) || norm.eq_ignore_ascii_case(host)
    }
}

#[cfg(test)]
mod tests {
    use super::{is_loopback_host, validate_token_realm_url, ImageReference};

    #[test]
    fn parses_docker_and_ghcr_references() {
        let r1 = ImageReference::parse("alpine");
        assert!(r1.is_ok());
        if let Ok(r) = r1 {
            assert_eq!(r.registry, "docker.io");
            assert_eq!(r.repository, "library/alpine");
            assert_eq!(r.tag, "latest");
            assert_eq!(r.display(), "alpine:latest");
        }

        let r2 = ImageReference::parse("ghcr.io/submilli/wasm-os:base");
        assert!(r2.is_ok());
        if let Ok(r) = r2 {
            assert_eq!(r.registry, "ghcr.io");
            assert_eq!(r.repository, "submilli/wasm-os");
            assert_eq!(r.tag, "base");
            assert_eq!(r.display(), "ghcr.io/submilli/wasm-os:base");
        }

        assert!(ImageReference::parse("").is_err());
        assert!(ImageReference::parse("ghcr.io/../evil:v1").is_err());
    }

    #[test]
    fn plain_http_only_matches_exact_loopback_hosts() {
        for (raw, expected) in [
            ("localhost/repo:v1", true),
            ("localhost:5000/repo:v1", true),
            ("127.0.0.1/repo:v1", true),
            ("127.0.0.1:5000/repo:v1", true),
            ("127.0.0.1.evil.com/repo:v1", false),
            ("127.0.0.10/repo:v1", false),
            ("localhost.evil.com/repo:v1", false),
            ("ghcr.io/submilli/test:v1", false),
            ("alpine:latest", false),
        ] {
            let parsed = ImageReference::parse(raw);
            assert!(parsed.is_ok(), "failed to parse {raw}: {parsed:?}");
            if let Ok(r) = parsed {
                assert_eq!(r.is_plain_http(), expected, "mismatch for `{raw}`");
            }
        }
        assert!(is_loopback_host("[::1]"));
        assert!(is_loopback_host("[::1]:5000"));
        assert!(!is_loopback_host("[::1].evil.com"));
        assert!(!is_loopback_host("127.0.0.1:notaport"));

        assert!(validate_token_realm_url("https://auth.docker.io/token").is_ok());
        assert!(validate_token_realm_url("http://auth.docker.io/token").is_err());
        assert!(validate_token_realm_url("http://127.0.0.1:5000/token").is_err());
        assert!(validate_token_realm_url("https://user:pass@evil.example/token").is_err());
    }
}
