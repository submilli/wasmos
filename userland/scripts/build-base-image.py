#!/usr/bin/env python3
"""Assemble the `linux/wasm64` base image from prebuilt `ghcr.io/wasmos-pkgs/*` OCI packages.

Outputs both:
  - Raw rootfs tarball (`userland/images/wasmos-base.tar.gz`)
  - OCI Image Layout v1.1 / `docker load` archive (`userland/images/wasmos-base-image.tar`)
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
import tarfile
import urllib.parse
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[2]
CACHE_DIR = ROOT / "userland/build/pkgs-cache"
CACERT_PEM = ROOT / "userland/build/cacert.pem"
HELLO_WASM = ROOT / "userland/bin/hello.wasm"
OUT_ROOTFS_TGZ = ROOT / "userland/images/wasmos-base.tar.gz"
OUT_OCI_ARCHIVE = ROOT / "userland/images/wasmos-base-image.tar"

REGISTRY = os.environ.get("WASMOS_OCI_REGISTRY", "ghcr.io")
PKG_ORG = os.environ.get("WASMOS_OCI_ORG", "wasmos-pkgs")
CACERT_URL = "https://curl.se/ca/cacert.pem"

REPO_TAGS = [
    "ghcr.io/submilli/wasm-os:latest",
    "ghcr.io/submilli/wasm-os:base",
    "wasmos-base:latest",
]

BIN_APPLETS = [
    "ash", "base64", "cat", "chmod", "chown", "cp", "date", "dd", "df",
    "dmesg", "echo", "ed", "egrep", "env", "false", "fgrep", "grep", "gunzip",
    "gzip", "hostname", "kill", "ln", "ls", "mkdir", "mknod", "mktemp", "more",
    "mv", "netstat", "pidof", "printenv", "ps", "pwd", "rm", "rmdir", "sed",
    "sh", "sleep", "stat", "stty", "sync", "tar", "touch", "true", "uname",
    "usleep", "vi", "watch", "zcat",
]

SBIN_APPLETS = [
    "ifconfig", "ip",
]

USR_BIN_APPLETS = [
    "[", "[[", "awk", "basename", "bunzip2", "bzcat", "bzip2", "cksum", "clear",
    "cmp", "comm", "cut", "diff", "dirname", "dos2unix", "du", "expand", "expr",
    "factor", "find", "fold", "free", "head", "hexdump", "id", "install", "join",
    "killall", "less", "md5sum", "mkfifo", "nc", "nl", "nohup", "nproc",
    "nslookup", "od", "paste", "patch", "pgrep", "pkill", "printf", "pstree",
    "pwdx", "readlink", "realpath", "reset", "seq", "sha1sum", "sha256sum",
    "sha512sum", "shred", "shuf", "sort", "split", "strings", "tac", "tail",
    "tee", "telnet", "test", "time", "timeout", "tr", "truncate", "tty",
    "unexpand", "uniq", "unlink", "unxz", "unzip", "uptime", "uudecode",
    "uuencode", "wc", "wget", "which", "whoami", "whois", "xargs", "xxd", "xz",
    "yes",
]

USR_SBIN_APPLETS = [
    "httpd",
]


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


def fetch_pkg_member(pkg_name: str, tag: str, member_path: str) -> bytes:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    repo = f"{PKG_ORG}/{pkg_name}"
    token = ghcr_bearer_token(repo)
    base = f"https://{REGISTRY}"

    manifest_req = urllib.request.Request(
        f"{base}/v2/{repo}/manifests/{tag}",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json",
        },
    )
    with urllib.request.urlopen(manifest_req, timeout=60) as resp:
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
        with urllib.request.urlopen(blob_req, timeout=300) as resp:
            payload = resp.read()
        if f"sha256:{sha256_hex(payload)}" != digest:
            raise RuntimeError(f"Digest mismatch pulling {repo}:{tag}")
        cached_blob.write_bytes(payload)

    target = member_path.lstrip("/")
    with tarfile.open(cached_blob, mode="r:gz") as tf:
        extracted = tf.extractfile(target)
        if extracted is None:
            raise RuntimeError(f"Member '{target}' not found in {repo}:{tag}")
        return extracted.read()


def ensure_cacert() -> bytes:
    if not CACERT_PEM.is_file():
        CACERT_PEM.parent.mkdir(parents=True, exist_ok=True)
        print(f"Downloading Mozilla CA bundle -> {CACERT_PEM}", flush=True)
        urllib.request.urlretrieve(CACERT_URL, CACERT_PEM)
    return CACERT_PEM.read_bytes()


def add_dir(tf: tarfile.TarFile, path: str, mode: int = 0o755) -> None:
    ti = tarfile.TarInfo(name=path.lstrip("/"))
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


def add_symlink(tf: tarfile.TarFile, path: str, target: str) -> None:
    ti = tarfile.TarInfo(name=path.lstrip("/"))
    ti.type = tarfile.SYMTYPE
    ti.linkname = target
    ti.mode = 0o777
    ti.uid = 0
    ti.gid = 0
    ti.mtime = 1_700_000_000
    tf.addfile(ti)


def build_rootfs_tar() -> bytes:
    bb_bytes = fetch_pkg_member("busybox", "latest", "bin/busybox")
    musl_libc_bytes = fetch_pkg_member("musl", "latest", "lib/libc.so")
    ncurses_so_bytes = fetch_pkg_member("ncurses", "latest", "usr/lib/libncursesw.so.6.5")
    zlib_so_bytes = fetch_pkg_member("zlib", "latest", "usr/lib/libz.so.1.3.1")
    libcrypto_so_bytes = fetch_pkg_member("openssl", "latest", "usr/lib/libcrypto.so.3")
    libssl_so_bytes = fetch_pkg_member("openssl", "latest", "usr/lib/libssl.so.3")
    bash_bytes = fetch_pkg_member("bash", "latest", "bin/bash")
    curl_bytes = fetch_pkg_member("curl", "latest", "usr/bin/curl")
    libcurl_so_bytes = fetch_pkg_member("curl", "latest", "usr/lib/libcurl.so.4.8.0")
    wpkg_bytes = fetch_pkg_member("wpkg", "latest", "usr/bin/wpkg")
    pkg_metas = {
        pkg: fetch_pkg_member(pkg, "latest", f"usr/share/wasmos-pkg/{pkg}.json")
        for pkg in ("busybox", "musl", "ncurses", "zlib", "openssl", "bash", "curl", "wpkg")
    }
    cacert_bytes = ensure_cacert()

    raw_tar = io.BytesIO()
    with tarfile.open(fileobj=raw_tar, mode="w") as tf:
        for d, m in [
            ("bin", 0o755),
            ("sbin", 0o755),
            ("lib", 0o755),
            ("etc", 0o755),
            ("etc/ssl", 0o755),
            ("etc/ssl/certs", 0o755),
            ("root", 0o700),
            ("tmp", 0o1777),
            ("var", 0o755),
            ("var/lib", 0o755),
            ("var/lib/wpkg", 0o755),
            ("var/tmp", 0o1777),
            ("usr", 0o755),
            ("usr/bin", 0o755),
            ("usr/sbin", 0o755),
            ("usr/lib", 0o755),
            ("usr/share", 0o755),
            ("usr/share/wasmos-pkg", 0o755),
            ("usr/local", 0o755),
            ("usr/local/bin", 0o755),
            ("work", 0o755),
        ]:
            add_dir(tf, d, m)

        add_file(tf, "lib/libc.so", musl_libc_bytes, mode=0o755)
        add_symlink(tf, "lib/ld-musl-wasm64.so.1", "libc.so")
        add_symlink(tf, "usr/lib/libc.so", "/lib/libc.so")

        add_file(tf, "usr/lib/libncursesw.so.6.5", ncurses_so_bytes, mode=0o755)
        add_symlink(tf, "usr/lib/libncursesw.so.6", "libncursesw.so.6.5")
        add_symlink(tf, "usr/lib/libncursesw.so", "libncursesw.so.6")
        add_symlink(tf, "usr/lib/libncurses.so.6", "libncursesw.so.6")
        add_symlink(tf, "usr/lib/libncurses.so", "libncursesw.so.6")
        add_symlink(tf, "usr/lib/libcurses.so", "libncursesw.so.6")
        add_symlink(tf, "usr/lib/libtinfo.so.6", "libncursesw.so.6")
        add_symlink(tf, "usr/lib/libtinfo.so", "libncursesw.so.6")
        add_symlink(tf, "usr/lib/libtinfow.so.6", "libncursesw.so.6")
        add_symlink(tf, "usr/lib/libtinfow.so", "libncursesw.so.6")
        add_symlink(tf, "usr/lib/libtermcap.so", "libncursesw.so.6")
        add_file(tf, "usr/lib/libz.so.1.3.1", zlib_so_bytes, mode=0o755)
        add_symlink(tf, "usr/lib/libz.so.1", "libz.so.1.3.1")
        add_symlink(tf, "usr/lib/libz.so", "libz.so.1.3.1")
        add_file(tf, "usr/lib/libcrypto.so.3", libcrypto_so_bytes, mode=0o755)
        add_symlink(tf, "usr/lib/libcrypto.so", "libcrypto.so.3")
        add_file(tf, "usr/lib/libssl.so.3", libssl_so_bytes, mode=0o755)
        add_symlink(tf, "usr/lib/libssl.so", "libssl.so.3")
        add_file(tf, "usr/lib/libcurl.so.4.8.0", libcurl_so_bytes, mode=0o755)
        add_symlink(tf, "usr/lib/libcurl.so.4", "libcurl.so.4.8.0")
        add_symlink(tf, "usr/lib/libcurl.so", "libcurl.so.4.8.0")

        add_file(tf, "bin/busybox", bb_bytes, mode=0o755)
        add_file(tf, "bin/bash", bash_bytes, mode=0o755)
        add_symlink(tf, "usr/bin/bash", "/bin/bash")
        add_file(tf, "usr/bin/curl", curl_bytes, mode=0o755)
        add_file(tf, "usr/bin/wpkg", wpkg_bytes, mode=0o755)
        for pkg_name, meta_bytes in pkg_metas.items():
            add_file(tf, f"usr/share/wasmos-pkg/{pkg_name}.json", meta_bytes, mode=0o644)
        if HELLO_WASM.is_file():
            add_file(tf, "usr/local/bin/hello", HELLO_WASM.read_bytes(), mode=0o755)

        for applet in BIN_APPLETS:
            add_symlink(tf, f"bin/{applet}", "/bin/busybox")
        for applet in SBIN_APPLETS:
            add_symlink(tf, f"sbin/{applet}", "/bin/busybox")
        for applet in USR_BIN_APPLETS:
            add_symlink(tf, f"usr/bin/{applet}", "/bin/busybox")
        for applet in USR_SBIN_APPLETS:
            add_symlink(tf, f"usr/sbin/{applet}", "/bin/busybox")

        add_file(tf, "etc/ssl/certs/ca-certificates.crt", cacert_bytes, mode=0o644)
        add_symlink(tf, "etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt")

        add_file(
            tf,
            "etc/os-release",
            (
                b'NAME="WasmOS Linux"\n'
                b'ID=wasmos\n'
                b'VERSION_ID="0.1.0"\n'
                b'PRETTY_NAME="WasmOS 0.1.0 (wasm64-submilli-linux-musl)"\n'
            ),
        )
        add_file(tf, "etc/hostname", b"wasmos\n")
        add_file(tf, "etc/hosts", b"127.0.0.1\tlocalhost wasmos\n::1\t\tlocalhost\n")
        add_file(
            tf,
            "etc/nsswitch.conf",
            b"passwd: files\ngroup: files\nhosts: files dns\nnetworks: files\nservices: files\nprotocols: files\n",
        )
        add_file(
            tf,
            "etc/protocols",
            (
                b"ip\t0\tIP\n"
                b"icmp\t1\tICMP\n"
                b"tcp\t6\tTCP\n"
                b"udp\t17\tUDP\n"
                b"ipv6\t41\tIPv6\n"
                b"ipv6-icmp\t58\tIPv6-ICMP\n"
            ),
        )
        add_file(
            tf,
            "etc/services",
            (
                b"ftp-data\t20/tcp\n"
                b"ftp\t\t21/tcp\n"
                b"ssh\t\t22/tcp\n"
                b"telnet\t\t23/tcp\n"
                b"smtp\t\t25/tcp\n"
                b"domain\t\t53/tcp\n"
                b"domain\t\t53/udp\n"
                b"http\t\t80/tcp\twww\n"
                b"http\t\t80/udp\n"
                b"ntp\t\t123/udp\n"
                b"https\t\t443/tcp\n"
                b"https\t\t443/udp\n"
            ),
        )
        add_file(
            tf,
            "etc/passwd",
            b"root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/:/sbin/nologin\n",
        )
        add_file(tf, "etc/group", b"root:x:0:\nnogroup:x:65534:\n")
        add_file(tf, "etc/shells", b"/bin/bash\n/usr/bin/bash\n/bin/sh\n/bin/ash\n")
        add_file(
            tf,
            "etc/inputrc",
            (
                b"set input-meta on\n"
                b"set output-meta on\n"
                b"set convert-meta off\n"
                b"set bell-style none\n"
                b"set colored-stats on\n"
                b'"\\e[1~": beginning-of-line\n'
                b'"\\e[4~": end-of-line\n'
                b'"\\e[H": beginning-of-line\n'
                b'"\\e[F": end-of-line\n'
                b'"\\eOH": beginning-of-line\n'
                b'"\\eOF": end-of-line\n'
                b'"\\e[3~": delete-char\n'
                b'"\\e[1;5C": forward-word\n'
                b'"\\e[1;5D": backward-word\n'
            ),
        )
        bashrc = (
            b'export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"\n'
            b'export HISTSIZE=2000\n'
            b'export HISTFILESIZE=4000\n'
            b'shopt -s checkwinsize histappend 2>/dev/null || true\n'
            b'PS1="\\[\\e[1;32m\\]\\u@wasmos\\[\\e[0m\\]:\\[\\e[1;34m\\]\\w\\[\\e[0m\\]\\$ "\n'
            b"alias ll='ls -la --color=auto'\n"
            b"alias ls='ls --color=auto'\n"
        )
        add_file(tf, "etc/bash.bashrc", bashrc)
        add_file(tf, "root/.bashrc", bashrc)
        add_file(
            tf,
            "etc/profile",
            (
                b'export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"\n'
                b'if [ -n "$BASH_VERSION" ] && [ -f /etc/bash.bashrc ]; then\n'
                b'    . /etc/bash.bashrc\n'
                b'else\n'
                b'    export PS1="\\u@wasmos:\\w# "\n'
                b'fi\n'
            ),
        )
        add_file(tf, "root/.profile", b"[ -f /etc/profile ] && . /etc/profile\n")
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
                "PS1=\\w # ",
            ],
            "Entrypoint": [],
            "Cmd": ["/bin/bash"],
            "WorkingDir": "/root",
            "Labels": {
                "org.opencontainers.image.source": "https://github.com/submilli/wasm-os",
                "org.opencontainers.image.description": "WasmOS Linux/wasm64 base image (musl + GNU Bash 5.3 + curl/OpenSSL + BusyBox)",
                "org.opencontainers.image.licenses": "Apache-2.0",
            },
        },
        "rootfs": {
            "type": "layers",
            "diff_ids": [f"sha256:{diff_id_hex}"],
        },
        "history": [
            {
                "created": "2026-01-01T00:00:00Z",
                "created_by": "wasmos build-base-image.py (ghcr.io/wasmos-pkgs/*)",
            }
        ],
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
                    "org.opencontainers.image.ref.name": "latest",
                },
            }
        ],
    }
    index_bytes = json.dumps(oci_index_obj, indent=2).encode("utf-8")

    docker_manifest_obj = [
        {
            "Config": f"blobs/sha256/{config_hex}",
            "RepoTags": REPO_TAGS,
            "Layers": [f"blobs/sha256/{diff_id_hex}"],
        }
    ]
    docker_manifest_bytes = json.dumps(docker_manifest_obj, indent=2).encode("utf-8")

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
    print(f"Built raw rootfs   -> {OUT_ROOTFS_TGZ} ({len(compressed_layer)} bytes)")
    print(f"Built OCI/Docker   -> {OUT_OCI_ARCHIVE} ({OUT_OCI_ARCHIVE.stat().st_size} bytes)")
    print(f"Tags baked in      -> {', '.join(REPO_TAGS)}")


if __name__ == "__main__":
    main()
