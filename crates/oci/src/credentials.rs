//! Registry credentials (`X-04`): from the environment or `~/.docker/config.json`, and only
//! for the registry they were given for.

use std::env;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use serde_json::Value;

use crate::reference::{is_docker_hub_registry, registry_key_matches};

/// Reads optional Base64 `username:secret` credentials from env or `~/.docker/config.json`,
/// strictly scoped to `registry_key` / `host`.
pub(crate) fn lookup_docker_basic_auth(registry_key: &str, host: &str) -> Option<String> {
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
