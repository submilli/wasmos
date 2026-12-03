#!/usr/bin/env python3
"""Digest-verified OCI package overlay fetcher for the WasmOS conformance runner.

Supports pulling immutable `@sha256:`-pinned OCI v1.1 package archives from GHCR
(with local disk caching) or reading local `.tar.gz` archives for offline/local
development, and merging their contents into a deterministic conformance rootfs.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import pathlib
import subprocess
import urllib.error
import urllib.parse
import urllib.request

OCI_MANIFEST_ACCEPT = (
    "application/vnd.oci.image.manifest.v1+json, "
    "application/vnd.docker.distribution.manifest.v2+json"
)


def _sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return f"sha256:{h.hexdigest()}"


def _parse_oci_ref(ref: str, allow_tag: bool = False) -> tuple[str, str, str]:
    """Parse `registry/org/name@sha256:...` into `(registry, repo, digest)`.

    With `allow_tag`, `registry/org/name:tag` is accepted too, and the third value is the tag.
    """
    if "@sha256:" in ref:
        repo_part, digest = ref.split("@", 1)
    elif allow_tag and ":" in ref.rsplit("/", 1)[-1]:
        repo_part, digest = ref.rsplit(":", 1)
    else:
        raise SystemExit(
            f"OCI overlay reference `{ref}` must be pinned by digest (`@sha256:...`)"
        )
    parts = repo_part.split("/", 1)
    if len(parts) != 2:
        raise SystemExit(f"Invalid OCI overlay reference: `{ref}`")
    return parts[0], parts[1], digest


def _bearer_token(registry: str, repo: str) -> str:
    token_env = os.environ.get("GHCR_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    user_env = os.environ.get("GHCR_USER") or os.environ.get("GITHUB_ACTOR") or "wasmos-pkgs"
    query = urllib.parse.urlencode({"service": registry, "scope": f"repository:{repo}:pull"})
    url = f"https://{registry}/token?{query}"

    attempts: list[str | None] = []
    if token_env:
        basic = base64.b64encode(f"{user_env}:{token_env}".encode("utf-8")).decode("ascii")
        attempts.append(basic)
    attempts.append(None)

    last_err: Exception | None = None
    for basic in attempts:
        req = urllib.request.Request(url)
        if basic is not None:
            req.add_header("Authorization", f"Basic {basic}")
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            tok = data.get("token") or data.get("access_token")
            if tok:
                return str(tok)
        except Exception as exc:
            last_err = exc
    raise RuntimeError(f"Failed acquiring pull token for {registry}/{repo}: {last_err}")


def fetch_oci_overlay(
    ref: str,
    cache_dir: pathlib.Path,
    expected_abi: int = 2,
) -> tuple[pathlib.Path, str]:
    """Pull a digest-pinned OCI package layer `.tar.gz` into `cache_dir`, verifying SHA-256 and ABI."""
    registry, repo, manifest_digest = _parse_oci_ref(ref)
    cache_dir.mkdir(parents=True, exist_ok=True)
    digest_hex = manifest_digest.split(":", 1)[1]
    cached_tgz = cache_dir / f"{repo.replace('/', '_')}-{digest_hex[:16]}.tar.gz"
    cached_meta = cache_dir / f"{repo.replace('/', '_')}-{digest_hex[:16]}.json"

    if cached_tgz.is_file() and cached_meta.is_file():
        meta = json.loads(cached_meta.read_text(encoding="utf-8"))
        if (
            meta.get("manifest_digest") == manifest_digest
            and _sha256_file(cached_tgz) == meta.get("layer_digest")
        ):
            return cached_tgz, manifest_digest

    token = _bearer_token(registry, repo)
    req = urllib.request.Request(f"https://{registry}/v2/{repo}/manifests/{manifest_digest}")
    req.add_header("Authorization", f"Bearer {token}")
    req.add_header("Accept", OCI_MANIFEST_ACCEPT)
    with urllib.request.urlopen(req, timeout=60) as resp:
        raw_manifest = resp.read()

    actual_manifest_digest = f"sha256:{hashlib.sha256(raw_manifest).hexdigest()}"
    if actual_manifest_digest != manifest_digest:
        raise RuntimeError(
            f"Manifest digest mismatch for {ref}: expected {manifest_digest}, got {actual_manifest_digest}"
        )

    manifest = json.loads(raw_manifest.decode("utf-8"))
    annotations = manifest.get("annotations") or {}
    abi_str = annotations.get("org.wasmos.abi")
    if expected_abi is not None and str(abi_str) != str(expected_abi):
        raise RuntimeError(
            f"ABI mismatch for {ref}: manifest org.wasmos.abi={abi_str!r}, expected {expected_abi}"
        )

    layers = manifest.get("layers") or []
    if len(layers) != 1:
        raise RuntimeError(f"Expected 1 layer in OCI package {ref}, found {len(layers)}")
    layer_digest = str(layers[0]["digest"])

    tmp_tgz = cached_tgz.with_suffix(".part")
    blob_url = f"https://{registry}/v2/{repo}/blobs/{layer_digest}"
    res = subprocess.run(
        ["curl", "-fsSL", "-H", f"Authorization: Bearer {token}", "-o", str(tmp_tgz), blob_url],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        tmp_tgz.unlink(missing_ok=True)
        raise RuntimeError(f"Failed downloading layer {layer_digest} for {ref}: {res.stderr}")

    actual_layer_digest = _sha256_file(tmp_tgz)
    if actual_layer_digest != layer_digest:
        tmp_tgz.unlink(missing_ok=True)
        raise RuntimeError(
            f"Layer digest mismatch for {ref}: expected {layer_digest}, got {actual_layer_digest}"
        )

    tmp_tgz.replace(cached_tgz)
    cached_meta.write_text(
        json.dumps(
            {
                "ref": ref,
                "manifest_digest": manifest_digest,
                "layer_digest": layer_digest,
                "abi": expected_abi,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return cached_tgz, manifest_digest


def resolve_tag(ref: str) -> str:
    """The digest-pinned form of `registry/org/name:tag`, as the registry answers now.

    For a package version the suite names before it is published: once it is, put the digest
    the runner prints in the suite instead.
    """
    registry, repo, tag = _parse_oci_ref(ref, allow_tag=True)
    if tag.startswith("sha256:"):
        return ref
    try:
        token = _bearer_token(registry, repo)
    except RuntimeError as exc:
        # The registry refuses a token for a repository that does not exist yet.
        raise SystemExit(f"OCI overlay `{ref}` is not published, or not public ({exc})") from exc
    req = urllib.request.Request(f"https://{registry}/v2/{repo}/manifests/{tag}")
    req.add_header("Authorization", f"Bearer {token}")
    req.add_header("Accept", OCI_MANIFEST_ACCEPT)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw_manifest = resp.read()
    except urllib.error.HTTPError as exc:
        why = "is not published" if exc.code == 404 else "could not be resolved"
        raise SystemExit(f"OCI overlay `{ref}` {why} (HTTP {exc.code})") from exc
    return f"{registry}/{repo}@sha256:{hashlib.sha256(raw_manifest).hexdigest()}"


def fetch_url_archive(
    name: str,
    urls: list[str],
    expected_sha256: str,
    cache_dir: pathlib.Path,
) -> tuple[pathlib.Path, str]:
    """Download a digest-pinned `.tar.gz` archive into `cache_dir`, verifying exact SHA-256."""
    if not expected_sha256.startswith("sha256:"):
        raise SystemExit(f"Archive `{name}` must pin `sha256:<hex>`, got `{expected_sha256}`")
    cache_dir.mkdir(parents=True, exist_ok=True)
    digest_hex = expected_sha256.split(":", 1)[1]
    cached_tgz = cache_dir / f"archive_{name}-{digest_hex[:16]}.tar.gz"

    if cached_tgz.is_file() and _sha256_file(cached_tgz) == expected_sha256:
        return cached_tgz, expected_sha256

    last_err = "no URLs provided"
    tmp_tgz = cached_tgz.with_suffix(".part")
    for url in urls:
        res = subprocess.run(
            ["curl", "-fsSL", "--retry", "3", "-o", str(tmp_tgz), url],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            tmp_tgz.unlink(missing_ok=True)
            last_err = f"{url}: {res.stderr.strip()}"
            continue
        actual = _sha256_file(tmp_tgz)
        if actual != expected_sha256:
            tmp_tgz.unlink(missing_ok=True)
            raise RuntimeError(
                f"Digest mismatch for `{name}` from {url}: expected {expected_sha256}, got {actual}"
            )
        tmp_tgz.replace(cached_tgz)
        return cached_tgz, expected_sha256
    raise RuntimeError(f"Failed downloading archive `{name}`: {last_err}")


def resolve_overlay(
    overlay_spec: dict,
    local_overrides: dict[str, pathlib.Path],
    cache_dir: pathlib.Path,
) -> tuple[pathlib.Path, str]:
    """Resolve an overlay entry from a local override path, digest-pinned OCI ref, or pinned URL."""
    name = str(overlay_spec["name"])
    if name in local_overrides:
        p = local_overrides[name].resolve()
        if not p.is_file():
            raise SystemExit(f"Local overlay `{name}` not found at {p}")
        return p, f"local:{_sha256_file(p)}"
    if "urls" in overlay_spec:
        urls = [str(u) for u in overlay_spec["urls"]]
        sha = str(overlay_spec["sha256"])
        return fetch_url_archive(name, urls, sha, cache_dir)
    ref = str(overlay_spec["reference"])
    if overlay_spec.get("allow_tag"):
        ref = resolve_tag(ref)
    expected_abi = int(overlay_spec.get("abi", 2))
    return fetch_oci_overlay(ref, cache_dir, expected_abi=expected_abi)
