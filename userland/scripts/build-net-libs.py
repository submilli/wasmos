#!/usr/bin/env python3
"""Cross-compile `zlib-1.3.1`, `openssl-3.4.1`, and `curl-8.12.1` (with TLS 1.3 +
CA bundle support) for `wasm64-submilli-linux-musl`.

Installs `libz.a`, `libcrypto.a`, `libssl.a`, and headers into `toolchain/sysroot`
(also reused by CPython!), and writes `userland/bin/curl.wasm`.
"""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import tarfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
SOURCES = ROOT / "userland/sources"
BUILD = ROOT / "userland/build"
SYSROOT = ROOT / "toolchain/sysroot"
CROSS_BIN = ROOT / "toolchain/bin"
TRIPLE = "wasm64-submilli-linux-musl"
OUT_CURL = ROOT / "userland/bin/curl.wasm"


def ensure_extracted(tar_name: str, dir_name: str) -> pathlib.Path:
    dst = SOURCES / dir_name
    if not dst.is_dir():
        tar_path = SOURCES / tar_name
        if not tar_path.is_file():
            raise SystemExit(f"Missing {tar_path}")
        with tarfile.open(tar_path, "r:gz") as tf:
            tf.extractall(SOURCES)
    return dst


def base_cross_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PATH"] = f"{CROSS_BIN}:{env.get('PATH', '')}"
    env["CC"] = str(CROSS_BIN / f"{TRIPLE}-clang")
    env["CXX"] = str(CROSS_BIN / f"{TRIPLE}-clang++")
    env["AR"] = str(CROSS_BIN / f"{TRIPLE}-ar")
    env["RANLIB"] = str(CROSS_BIN / f"{TRIPLE}-ranlib")
    env["NM"] = str(CROSS_BIN / f"{TRIPLE}-nm")
    env["STRIP"] = str(CROSS_BIN / f"{TRIPLE}-strip")
    env["PKG_CONFIG_LIBDIR"] = str(SYSROOT / "lib/pkgconfig")
    env["PKG_CONFIG_PATH"] = str(SYSROOT / "lib/pkgconfig")
    return env


def build_zlib() -> None:
    if (SYSROOT / "lib/libz.a").is_file() and (SYSROOT / "include/zlib.h").is_file():
        print("zlib-1.3.1 already installed in sysroot; skipping")
        return
    src = ensure_extracted("zlib-1.3.1.tar.gz", "zlib-1.3.1")
    bdir = BUILD / "zlib"
    if bdir.exists():
        shutil.rmtree(bdir)
    shutil.copytree(src, bdir)

    env = base_cross_env()
    env["CFLAGS"] = "-O2"
    # Tell zlib's `configure` the target OS is Linux so it uses `$AR rc` instead of macOS `libtool`.
    env["uname"] = "Linux"
    subprocess.run(
        ["sh", "./configure", "--static", f"--prefix={SYSROOT}"],
        cwd=bdir,
        env=env,
        check=True,
    )
    subprocess.run(["make", "-j14", "libz.a"], cwd=bdir, env=env, check=True)
    subprocess.run(["make", "install"], cwd=bdir, env=env, check=True)
    print(f"Installed zlib -> {SYSROOT / 'lib/libz.a'}")


def build_openssl() -> None:
    if (SYSROOT / "lib/libssl.a").is_file() and (SYSROOT / "lib/libcrypto.a").is_file():
        print("openssl-3.4.1 already installed in sysroot; skipping")
        return
    src = ensure_extracted("openssl-3.4.1.tar.gz", "openssl-3.4.1")
    bdir = BUILD / "openssl"
    if bdir.exists():
        shutil.rmtree(bdir)
    bdir.mkdir(parents=True, exist_ok=True)

    env = base_cross_env()
    # Clear CROSS_COMPILE because CC/AR/RANLIB already carry full cross-tool paths.
    env.pop("CROSS_COMPILE", None)

    configure_cmd = [
        "perl",
        str(src / "Configure"),
        "linux-generic64",
        "no-asm",
        "no-shared",
        "no-dso",
        "no-engine",
        "no-async",
        "no-afalgeng",
        "no-tests",
        "no-ui-console",
        "zlib",
        f"--with-zlib-include={SYSROOT / 'include'}",
        f"--with-zlib-lib={SYSROOT / 'lib'}",
        f"--prefix={SYSROOT}",
        "--libdir=lib",
        "--openssldir=/etc/ssl",
        "-O2",
    ]
    subprocess.run(configure_cmd, cwd=bdir, env=env, check=True)
    subprocess.run(["make", "-j14", "build_libs"], cwd=bdir, env=env, check=True)
    subprocess.run(["make", "install_dev"], cwd=bdir, env=env, check=True)
    print(f"Installed OpenSSL 3.4.1 -> {SYSROOT / 'lib/libssl.a'}")


def build_curl() -> None:
    src = ensure_extracted("curl-8.12.1.tar.gz", "curl-8.12.1")
    # Ensure config.sub knows `wasm64-submilli-linux-musl`
    ncurses_config_sub = SOURCES / "ncurses-6.5/config.sub"
    if ncurses_config_sub.is_file():
        shutil.copy2(ncurses_config_sub, src / "config.sub")

    bdir = BUILD / "curl"
    if bdir.exists():
        shutil.rmtree(bdir)
    bdir.mkdir(parents=True, exist_ok=True)

    env = base_cross_env()
    env["CFLAGS"] = "-O2"
    env["CPPFLAGS"] = f"-I{SYSROOT / 'include'}"
    env["LDFLAGS"] = f"-static -L{SYSROOT / 'lib'}"
    env["LIBS"] = "-lssl -lcrypto -lz"

    configure_cmd = [
        "sh",
        str(src / "configure"),
        "--build=aarch64-apple-darwin",
        f"--host={TRIPLE}",
        "--prefix=/usr",
        "--disable-shared",
        "--enable-static",
        "--disable-threaded-resolver",
        "--disable-pthreads",
        f"--with-openssl={SYSROOT}",
        f"--with-zlib={SYSROOT}",
        "--with-ca-bundle=/etc/ssl/certs/ca-certificates.crt",
        "--without-libpsl",
        "--without-brotli",
        "--without-zstd",
        "--without-nghttp2",
        "--without-libidn2",
        "--without-librtmp",
        "--without-libssh2",
        "--disable-ldap",
        "--disable-ldaps",
        "--disable-manual",
        "--disable-docs",
        "--disable-ntlm",
    ]
    subprocess.run(configure_cmd, cwd=bdir, env=env, check=True)
    subprocess.run(["make", "-j14"], cwd=bdir, env=env, check=True)

    curl_bin = bdir / "src/curl"
    OUT_CURL.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(curl_bin, OUT_CURL)
    subprocess.run(
        [
            str(CROSS_BIN / f"{TRIPLE}-strip"),
            "--strip-debug",
            "--keep-section=submilli.target",
            str(OUT_CURL),
        ],
        check=True,
    )
    print(f"Built curl 8.12.1 -> {OUT_CURL} ({OUT_CURL.stat().st_size} bytes)")


def main() -> None:
    build_zlib()
    build_openssl()
    build_curl()


if __name__ == "__main__":
    main()
