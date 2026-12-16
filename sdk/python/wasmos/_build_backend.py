"""Zero-dependency PEP 517 / PEP 427 / PEP 660 build backend for `wasmos`, embedding `libwasmos`
directly into `wasmos/_lib/` inside universal platform wheels (`py3-none-<platform>`)."""

from __future__ import annotations

import base64
import hashlib
import io
import os
import platform
import re
import sys
import sysconfig
import tarfile
import zipfile
from pathlib import Path
from typing import Any, Mapping, Sequence

NAME = "wasmos"
DIST = "wasmos"
DEFAULT_VERSION = "0.2.14"
VERSION = DEFAULT_VERSION
SUMMARY = "Embed WasmOS in Python applications (in-process via libwasmos FFI or via wasmosd)"
REQUIRES_PYTHON = ">=3.9"

HERE = Path(__file__).resolve().parent
SRC = HERE / "src"


def normalize_pep440(raw: str) -> str:
    v = raw.strip().lstrip("v")
    v = re.sub(r"-alpha\.?(\d+)$", r"a\1", v)
    v = re.sub(r"-beta\.?(\d+)$", r"b\1", v)
    v = re.sub(r"-rc\.?(\d+)$", r"rc\1", v)
    v = re.sub(r"-dev\.?(\d+)$", r".dev\1", v)
    return v


def active_version() -> str:
    if env_ver := os.environ.get("WASMOS_PY_VERSION"):
        return normalize_pep440(env_ver)
    pkg_info = HERE / "PKG-INFO"
    if pkg_info.is_file():
        for line in pkg_info.read_text(encoding="utf-8").splitlines():
            if line.startswith("Version:"):
                return normalize_pep440(line.split(":", 1)[1])
    return normalize_pep440(DEFAULT_VERSION)


def _native_lib_filename() -> str:
    if sys.platform == "darwin":
        return "libwasmos.dylib"
    if sys.platform == "win32":
        return "wasmos.dll"
    return "libwasmos.so"


def _wheel_platform_tag() -> str:
    if override := os.environ.get("WASMOS_WHEEL_PLAT_TAG"):
        return override
    machine = platform.machine().lower()
    if sys.platform == "darwin":
        arch = "arm64" if machine in ("arm64", "aarch64") else "x86_64"
        return f"macosx_11_0_{arch}"
    if sys.platform == "win32":
        return "win_amd64" if machine in ("amd64", "x86_64") else "win_arm64"
    if sys.platform.startswith("linux"):
        arch = "aarch64" if machine in ("arm64", "aarch64") else "x86_64"
        return f"manylinux_2_28_{arch}"
    raw = sysconfig.get_platform().replace("-", "_").replace(".", "_")
    return raw


def _locate_native_lib() -> Path:
    lib_name = _native_lib_filename()
    candidates: list[Path] = []
    for env_key in ("WASMOS_STAGE_FFI_LIB", "WASMOS_FFI_LIB", "WASMOS_LIB_PATH"):
        if val := os.environ.get(env_key):
            candidates.append(Path(val))
    candidates.append(SRC / "wasmos" / "_lib" / lib_name)
    repo_root = HERE.parent.parent.parent
    candidates.append(repo_root / "target" / "release" / lib_name)
    candidates.append(repo_root / "target" / "debug" / lib_name)
    for c in candidates:
        if c.is_file():
            return c
    searched = ", ".join(str(p) for p in candidates)
    raise FileNotFoundError(
        f"Cannot build `wasmos` wheel without `{lib_name}` (searched: {searched}). "
        "Run `cargo build --release -p wasmos-ffi` first."
    )


def _sha256_record(data: bytes) -> tuple[str, int]:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
    return f"sha256={digest}", len(data)


def _metadata_bytes(ver: str) -> bytes:
    readme = (HERE / "README.md").read_text(encoding="utf-8") if (HERE / "README.md").is_file() else ""
    requires_dist: Sequence[str] = (f"wasmos-client=={ver}",)
    lines = [
        "Metadata-Version: 2.1",
        f"Name: {NAME}",
        f"Version: {ver}",
        f"Summary: {SUMMARY}",
        "License: Apache-2.0",
        "Project-URL: Repository, https://github.com/submilli/wasmos",
        f"Requires-Python: {REQUIRES_PYTHON}",
        "Description-Content-Type: text/markdown",
    ]
    for dep in requires_dist:
        lines.append(f"Requires-Dist: {dep}")
    return ("\n".join(lines) + "\n\n" + readme).encode("utf-8")


def _write_wheel(wheel_dir: str, *, editable: bool) -> str:
    ver = active_version()
    plat = "any" if editable else _wheel_platform_tag()
    tag = f"py3-none-{plat}"
    whl_name = f"{DIST}-{ver}-{tag}.whl"
    whl_path = Path(wheel_dir) / whl_name
    dist_info = f"{DIST}-{ver}.dist-info"
    records: list[str] = []

    with zipfile.ZipFile(whl_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        def add_bytes(arcname: str, payload: bytes, *, executable: bool = False) -> None:
            info = zipfile.ZipInfo(arcname)
            info.compress_type = zipfile.ZIP_DEFLATED
            mode = 0o755 if executable else 0o644
            info.external_attr = (0o100000 | mode) << 16
            zf.writestr(info, payload)
            h, sz = _sha256_record(payload)
            records.append(f"{arcname},{h},{sz}")

        if editable:
            add_bytes(f"{DIST}.pth", (str(SRC) + "\n").encode("utf-8"))
        else:
            for file in sorted(SRC.rglob("*")):
                if file.is_file() and "__pycache__" not in file.parts:
                    rel = file.relative_to(SRC).as_posix()
                    add_bytes(rel, file.read_bytes())
            lib_src = _locate_native_lib()
            lib_arc = f"wasmos/_lib/{_native_lib_filename()}"
            if not any(r.startswith(f"{lib_arc},") for r in records):
                add_bytes(lib_arc, lib_src.read_bytes(), executable=True)

        add_bytes(f"{dist_info}/METADATA", _metadata_bytes(ver))
        pure = "true" if editable else "false"
        wheel_meta = (
            "Wheel-Version: 1.0\n"
            "Generator: wasmos-pep517\n"
            f"Root-Is-Purelib: {pure}\n"
            f"Tag: {tag}\n"
        ).encode("utf-8")
        add_bytes(f"{dist_info}/WHEEL", wheel_meta)
        records.append(f"{dist_info}/RECORD,,")
        zf.writestr(f"{dist_info}/RECORD", ("\n".join(records) + "\n").encode("utf-8"))

    return whl_name


def build_wheel(
    wheel_directory: str,
    config_settings: Mapping[str, Any] | None = None,
    metadata_directory: str | None = None,
) -> str:
    _ = (config_settings, metadata_directory)
    return _write_wheel(wheel_directory, editable=False)


def build_editable(
    wheel_directory: str,
    config_settings: Mapping[str, Any] | None = None,
    metadata_directory: str | None = None,
) -> str:
    _ = (config_settings, metadata_directory)
    return _write_wheel(wheel_directory, editable=True)


def _add_tar_bytes(tf: tarfile.TarFile, arcname: str, payload: bytes) -> None:
    info = tarfile.TarInfo(arcname)
    info.size = len(payload)
    info.mode = 0o644
    tf.addfile(info, io.BytesIO(payload))


def build_sdist(
    sdist_directory: str,
    config_settings: Mapping[str, Any] | None = None,
) -> str:
    _ = config_settings
    ver = active_version()
    sdist_name = f"{DIST}-{ver}.tar.gz"
    sdist_path = Path(sdist_directory) / sdist_name
    prefix = f"{DIST}-{ver}"
    with tarfile.open(sdist_path, "w:gz") as tf:
        _add_tar_bytes(tf, f"{prefix}/PKG-INFO", _metadata_bytes(ver))
        for rel in ("pyproject.toml", "README.md", "_build_backend.py"):
            p = HERE / rel
            if p.is_file():
                _add_tar_bytes(tf, f"{prefix}/{rel}", p.read_bytes())
        for file in sorted(SRC.rglob("*")):
            if file.is_file() and "__pycache__" not in file.parts:
                _add_tar_bytes(tf, f"{prefix}/{file.relative_to(HERE).as_posix()}", file.read_bytes())
    return sdist_name
