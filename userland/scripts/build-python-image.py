#!/usr/bin/env python3
"""Assemble the `linux/wasm64` Python 3.13 + `pip` base image (`wasmos-python:latest`)
purely from prebuilt `ghcr.io/wasmos-pkgs/*` OCI packages (`python`, `pip`, `wpkg`, `openssl`, ...).

`/etc/pip.conf` (`extra-index-url = https://wasmos-pkgs.github.io/wheels/simple/`, `prefer-binary = true`),
`pip`, `setuptools`, `wheel`, `packaging`, and the `ctypes` compatibility shim all come directly from
`ghcr.io/wasmos-pkgs/pip:latest`, so `wasmos-python:latest` and `wpkg install pip` on any other base
image share the exact same single source of truth.

Outputs both:
  - Raw rootfs tarball (`userland/images/wasmos-python.tar.gz`)
  - OCI Image Layout v1.1 / `docker load` archive (`userland/images/wasmos-python-image.tar`)
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tarfile
import urllib.parse
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[2]
CACHE_DIR = ROOT / "userland/build/pkgs-cache"
STAGE_DIR = ROOT / "userland/build/python-image-stage"
CACERT_PEM = ROOT / "userland/build/cacert.pem"
HELLO_WASM = ROOT / "userland/bin/hello.wasm"
OUT_ROOTFS_TGZ = ROOT / "userland/images/wasmos-python.tar.gz"
OUT_OCI_ARCHIVE = ROOT / "userland/images/wasmos-python-image.tar"

REGISTRY = os.environ.get("WASMOS_OCI_REGISTRY", "ghcr.io")
PKG_ORG = os.environ.get("WASMOS_OCI_ORG", "wasmos-pkgs")
WHEELS_INDEX_URL = os.environ.get(
    "WASMOS_WHEELS_INDEX_URL", "https://wasmos-pkgs.github.io/wheels/simple/"
)
CACERT_URL = "https://curl.se/ca/cacert.pem"

REPO_TAGS = [
    "ghcr.io/submilli/wasm-os:python",
    "ghcr.io/submilli/wasm-os:python-3.13",
    "wasmos-python:latest",
]

BASE_PACKAGES = [
    "musl",
    "busybox",
    "zlib",
    "bzip2",
    "xz",
    "ncurses",
    "sqlite",
    "openssl",
    "bash",
    "curl",
    "wpkg",
    "python",
    "pip",
]

BIN_APPLETS = [
    "ash", "base64", "cat", "chmod", "chown", "cp", "date", "dd", "df",
    "dmesg", "echo", "ed", "egrep", "env", "false", "fgrep", "grep", "gunzip",
    "gzip", "hostname", "kill", "ln", "ls", "mkdir", "mknod", "mktemp", "more",
    "mv", "netstat", "pidof", "printenv", "ps", "pwd", "rm", "rmdir", "sed",
    "sh", "sleep", "stat", "stty", "sync", "tar", "touch", "true", "uname",
    "usleep", "vi", "watch", "zcat",
]

SBIN_APPLETS = ["ifconfig", "ip"]

USR_BIN_APPLETS = [
    "[", "[[", "awk", "basename", "cksum", "clear", "cmp", "comm", "cut",
    "diff", "dirname", "dos2unix", "du", "expand", "expr", "factor", "find",
    "fold", "free", "head", "hexdump", "id", "install", "join", "killall",
    "less", "md5sum", "mkfifo", "nc", "nl", "nohup", "nproc", "nslookup",
    "od", "paste", "patch", "pgrep", "pkill", "printf", "pstree", "pwdx",
    "readlink", "realpath", "reset", "seq", "sha1sum", "sha256sum", "sha512sum",
    "shred", "shuf", "sort", "split", "strings", "tac", "tail", "tee", "telnet",
    "test", "time", "timeout", "tr", "truncate", "tty", "unexpand", "uniq",
    "unlink", "unzip", "uptime", "uudecode", "uuencode", "wc", "wget", "which",
    "whoami", "whois", "xargs", "xxd", "yes",
]

USR_SBIN_APPLETS = ["httpd"]


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ghcr_bearer_token(repo: str) -> str:
    token_env = os.environ.get("GHCR_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    user_env = os.environ.get("GHCR_USER") or os.environ.get("GITHUB_ACTOR") or PKG_ORG
    if not token_env and shutil.which("gh"):
        res = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, check=False)
        if res.returncode == 0 and res.stdout.strip():
            token_env = res.stdout.strip()
            u_res = subprocess.run(["gh", "api", "user", "-q", ".login"], capture_output=True, text=True, check=False)
            if u_res.returncode == 0 and u_res.stdout.strip():
                user_env = u_res.stdout.strip()
    query = urllib.parse.urlencode({"service": REGISTRY, "scope": f"repository:{repo}:pull"})
    req = urllib.request.Request(f"https://{REGISTRY}/token?{query}")
    if token_env:
        basic = base64.b64encode(f"{user_env}:{token_env}".encode("utf-8")).decode("ascii")
        req.add_header("Authorization", f"Basic {basic}")
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    tok = data.get("token") or data.get("access_token")
    if not tok:
        raise RuntimeError(f"Missing token in {REGISTRY} auth response")
    return str(tok)


def fetch_pkg_tarball(pkg_name: str, tag: str = "latest") -> pathlib.Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    if os.environ.get("WASMOS_OFFLINE") == "1":
        matches = sorted(CACHE_DIR.glob(f"{pkg_name}-*.tar.gz"), key=lambda p: p.stat().st_mtime, reverse=True)
        if matches:
            return matches[0]
    repo = f"{PKG_ORG}/{pkg_name}"
    token = ghcr_bearer_token(repo)
    base = f"https://{REGISTRY}"
    req = urllib.request.Request(
        f"{base}/v2/{repo}/manifests/{tag}",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json",
        },
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        manifest = json.loads(resp.read().decode("utf-8"))
    layer = manifest["layers"][0]
    digest = str(layer["digest"])
    hex_digest = digest.split(":", 1)[1]
    cached_blob = CACHE_DIR / f"{pkg_name}-{hex_digest[:16]}.tar.gz"
    if not cached_blob.is_file() or f"sha256:{sha256_hex(cached_blob.read_bytes())}" != digest:
        print(f"Pulling {REGISTRY}/{repo}:{tag} ({digest[:19]}...)", flush=True)
        blob_req = urllib.request.Request(
            f"{base}/v2/{repo}/blobs/{digest}",
            headers={"Authorization": f"Bearer {token}"},
        )
        with urllib.request.urlopen(blob_req, timeout=300) as b_resp:
            blob_bytes = b_resp.read()
        if f"sha256:{sha256_hex(blob_bytes)}" != digest:
            raise RuntimeError(f"Digest mismatch for {repo}@{digest}")
        cached_blob.write_bytes(blob_bytes)
    return cached_blob


def ensure_cacert() -> bytes:
    if CACERT_PEM.is_file() and CACERT_PEM.stat().st_size > 100_000:
        return CACERT_PEM.read_bytes()
    CACERT_PEM.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(CACERT_URL, timeout=60) as resp:
        pem = resp.read()
    CACERT_PEM.write_bytes(pem)
    return pem


def add_dir(tf: tarfile.TarFile, path: str, mode: int = 0o755) -> None:
    ti = tarfile.TarInfo(name=path.rstrip("/") + "/")
    ti.type = tarfile.DIRTYPE
    ti.mode = mode
    ti.uid = 0
    ti.gid = 0
    ti.mtime = 1_700_000_000
    tf.addfile(ti)


def add_file(tf: tarfile.TarFile, path: str, data: bytes, mode: int = 0o644) -> None:
    ti = tarfile.TarInfo(name=path.lstrip("/"))
    ti.type = tarfile.REGTYPE
    ti.size = len(data)
    ti.mode = mode
    ti.uid = 0
    ti.gid = 0
    ti.mtime = 1_700_000_000
    tf.addfile(ti, io.BytesIO(data))


def build_rootfs_tar() -> bytes:
    if STAGE_DIR.exists():
        shutil.rmtree(STAGE_DIR)
    for d in (
        "bin", "sbin", "lib", "etc/ssl/certs", "root", "tmp", "var/lib/wpkg", "var/tmp",
        "usr/bin", "usr/sbin", "usr/lib", "usr/share/wasmos-pkg", "usr/local/bin", "work",
    ):
        (STAGE_DIR / d).mkdir(parents=True, exist_ok=True)
    (STAGE_DIR / "root").chmod(0o700)
    (STAGE_DIR / "tmp").chmod(0o1777)
    (STAGE_DIR / "var/tmp").chmod(0o1777)

    for pkg in BASE_PACKAGES:
        tar_path = fetch_pkg_tarball(pkg)
        with tarfile.open(tar_path, "r:gz") as tf:
            if sys.version_info >= (3, 12):
                tf.extractall(STAGE_DIR, filter="fully_trusted")
            else:
                tf.extractall(STAGE_DIR)

    if not (STAGE_DIR / "etc/pip.conf").is_file():
        raise RuntimeError("Expected /etc/pip.conf from ghcr.io/wasmos-pkgs/pip package")

    # Prune static `.a` archives, C headers, and man/doc pages to keep runtime image compact
    for prune_rel in ("usr/include", "usr/share/man", "usr/share/doc", "usr/share/info"):
        p = STAGE_DIR / prune_rel
        if p.exists():
            shutil.rmtree(p)
    for static_lib in (STAGE_DIR / "usr/lib").rglob("*.a"):
        if not static_lib.is_symlink():
            static_lib.unlink()
    for static_sym in (STAGE_DIR / "usr/lib").glob("*.a"):
        if static_sym.is_symlink():
            static_sym.unlink()

    for applet in BIN_APPLETS:
        dst = STAGE_DIR / "bin" / applet
        if not dst.exists() and not dst.is_symlink():
            dst.symlink_to("/bin/busybox")
    for applet in SBIN_APPLETS:
        dst = STAGE_DIR / "sbin" / applet
        if not dst.exists() and not dst.is_symlink():
            dst.symlink_to("/bin/busybox")
    for applet in USR_BIN_APPLETS:
        dst = STAGE_DIR / "usr/bin" / applet
        if not dst.exists() and not dst.is_symlink():
            dst.symlink_to("/bin/busybox")
    for applet in USR_SBIN_APPLETS:
        dst = STAGE_DIR / "usr/sbin" / applet
        if not dst.exists() and not dst.is_symlink():
            dst.symlink_to("/bin/busybox")

    if HELLO_WASM.is_file():
        shutil.copy2(HELLO_WASM, STAGE_DIR / "usr/local/bin/hello")
        (STAGE_DIR / "usr/local/bin/hello").chmod(0o755)

    cacert = ensure_cacert()
    (STAGE_DIR / "etc/ssl/certs/ca-certificates.crt").write_bytes(cacert)
    cert_sym = STAGE_DIR / "etc/ssl/cert.pem"
    if not cert_sym.exists() and not cert_sym.is_symlink():
        cert_sym.symlink_to("/etc/ssl/certs/ca-certificates.crt")

    (STAGE_DIR / "etc/os-release").write_text(
        'NAME="WasmOS Linux"\nID=wasmos\nVERSION_ID="0.2.0"\n'
        'PRETTY_NAME="WasmOS 0.2.0 Python 3.13 (wasm64-submilli-linux-musl)"\n',
        encoding="utf-8",
    )
    (STAGE_DIR / "etc/hostname").write_text("wasmos\n", encoding="utf-8")
    (STAGE_DIR / "etc/hosts").write_text("127.0.0.1\tlocalhost wasmos\n::1\t\tlocalhost\n", encoding="utf-8")
    (STAGE_DIR / "etc/resolv.conf").write_text("nameserver 1.1.1.1\n", encoding="utf-8")
    (STAGE_DIR / "etc/nsswitch.conf").write_text(
        "passwd: files\ngroup: files\nhosts: files dns\nnetworks: files\nservices: files\nprotocols: files\n",
        encoding="utf-8",
    )
    (STAGE_DIR / "etc/passwd").write_text(
        "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/:/sbin/nologin\n",
        encoding="utf-8",
    )
    (STAGE_DIR / "etc/group").write_text("root:x:0:\nnogroup:x:65534:\n", encoding="utf-8")
    (STAGE_DIR / "etc/shells").write_text("/bin/bash\n/usr/bin/bash\n/bin/sh\n/bin/ash\n", encoding="utf-8")

    def _root_tar_filter(ti: tarfile.TarInfo) -> tarfile.TarInfo:
        ti.uid = 0
        ti.gid = 0
        ti.uname = "root"
        ti.gname = "root"
        ti.mtime = 1_700_000_000
        return ti

    raw_tar = io.BytesIO()
    with tarfile.open(fileobj=raw_tar, mode="w") as tf:
        for child in sorted(STAGE_DIR.iterdir()):
            tf.add(child, arcname=child.name, recursive=True, filter=_root_tar_filter)
    return raw_tar.getvalue()


def main() -> None:
    OUT_ROOTFS_TGZ.parent.mkdir(parents=True, exist_ok=True)
    uncompressed_layer = build_rootfs_tar()
    compressed_layer = gzip.compress(uncompressed_layer, compresslevel=6, mtime=1_700_000_000)
    OUT_ROOTFS_TGZ.write_bytes(compressed_layer)

    diff_id_hex = sha256_hex(uncompressed_layer)
    gz_layer_hex = sha256_hex(compressed_layer)

    oci_config_obj = {
        "created": "2026-01-01T00:00:00Z",
        "architecture": "wasm64",
        "os": "linux",
        "config": {
            "Env": [
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "HOME=/root",
                "TERM=xterm-256color",
                "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt",
                f"PIP_EXTRA_INDEX_URL={WHEELS_INDEX_URL}",
                "PIP_PREFER_BINARY=1",
                "PS1=\\w # ",
            ],
            "Entrypoint": [],
            "Cmd": ["/usr/bin/python3"],
            "WorkingDir": "/root",
            "Labels": {
                "org.opencontainers.image.source": "https://github.com/submilli/wasm-os",
                "org.opencontainers.image.description": (
                    "WasmOS Linux/wasm64 Python 3.13 base image with pip and wasmos-pkgs/wheels index"
                ),
                "org.opencontainers.image.licenses": "Apache-2.0",
            },
        },
        "rootfs": {"type": "layers", "diff_ids": [f"sha256:{diff_id_hex}"]},
        "history": [{"created": "2026-01-01T00:00:00Z", "created_by": "wasmos build-python-image.py"}],
    }
    config_bytes = json.dumps(oci_config_obj, indent=2).encode("utf-8")
    config_hex = sha256_hex(config_bytes)

    oci_manifest_obj = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": f"sha256:{config_hex}",
            "size": len(config_bytes),
        },
        "layers": [
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": f"sha256:{gz_layer_hex}",
                "size": len(compressed_layer),
            }
        ],
    }
    manifest_bytes = json.dumps(oci_manifest_obj, indent=2).encode("utf-8")
    manifest_hex = sha256_hex(manifest_bytes)

    oci_index_obj = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": f"sha256:{manifest_hex}",
                "size": len(manifest_bytes),
                "platform": {"os": "linux", "architecture": "wasm64"},
                "annotations": {
                    "io.containerd.image.name": REPO_TAGS[0],
                    "org.opencontainers.image.ref.name": "python",
                },
            }
        ],
    }
    index_bytes = json.dumps(oci_index_obj, indent=2).encode("utf-8")

    docker_manifest_bytes = json.dumps(
        [
            {
                "Config": f"blobs/sha256/{config_hex}",
                "RepoTags": REPO_TAGS,
                "Layers": [f"blobs/sha256/{diff_id_hex}"],
            }
        ],
        indent=2,
    ).encode("utf-8")

    oci_tar = io.BytesIO()
    with tarfile.open(fileobj=oci_tar, mode="w") as tf:
        add_file(tf, "oci-layout", b'{"imageLayoutVersion":"1.0.0"}\n')
        add_file(tf, "index.json", index_bytes)
        add_file(tf, "manifest.json", docker_manifest_bytes)
        add_dir(tf, "blobs")
        add_dir(tf, "blobs/sha256")
        add_file(tf, f"blobs/sha256/{config_hex}", config_bytes)
        add_file(tf, f"blobs/sha256/{manifest_hex}", manifest_bytes)
        add_file(tf, f"blobs/sha256/{gz_layer_hex}", compressed_layer)
        if diff_id_hex != gz_layer_hex:
            add_file(tf, f"blobs/sha256/{diff_id_hex}", uncompressed_layer)
    OUT_OCI_ARCHIVE.write_bytes(oci_tar.getvalue())

    print(f"Built raw rootfs   -> {OUT_ROOTFS_TGZ} ({len(compressed_layer):,} bytes)", flush=True)
    print(f"Built OCI/Docker   -> {OUT_OCI_ARCHIVE} ({OUT_OCI_ARCHIVE.stat().st_size:,} bytes)", flush=True)
    print(f"Tags baked in      -> {', '.join(REPO_TAGS)}", flush=True)


if __name__ == "__main__":
    main()
