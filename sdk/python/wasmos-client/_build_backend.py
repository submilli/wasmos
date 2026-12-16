"""Zero-dependency PEP 517 / PEP 427 / PEP 660 build backend for `wasmos-client` (`py3-none-any`)."""

from __future__ import annotations

import base64
import hashlib
import io
import os
import re
import tarfile
import zipfile
from pathlib import Path
from typing import Any, Mapping, Sequence

NAME = "wasmos-client"
DIST = "wasmos_client"
DEFAULT_VERSION = "0.2.14"
SUMMARY = "Pure-Python async daemon client and shared types for WasmOS"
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


VERSION = DEFAULT_VERSION


def _sha256_record(data: bytes) -> tuple[str, int]:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
    return f"sha256={digest}", len(data)


def _metadata_bytes(ver: str, requires_dist: Sequence[str] = ()) -> bytes:
    readme = (HERE / "README.md").read_text(encoding="utf-8") if (HERE / "README.md").is_file() else ""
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
    tag = "py3-none-any"
    whl_name = f"{DIST}-{ver}-{tag}.whl"
    whl_path = Path(wheel_dir) / whl_name
    dist_info = f"{DIST}-{ver}.dist-info"
    records: list[str] = []

    with zipfile.ZipFile(whl_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        def add_bytes(arcname: str, payload: bytes) -> None:
            zf.writestr(arcname, payload)
            h, sz = _sha256_record(payload)
            records.append(f"{arcname},{h},{sz}")

        if editable:
            add_bytes(f"{DIST}.pth", (str(SRC) + "\n").encode("utf-8"))
        else:
            for file in sorted(SRC.rglob("*")):
                if file.is_file() and "__pycache__" not in file.parts:
                    rel = file.relative_to(SRC).as_posix()
                    add_bytes(rel, file.read_bytes())

        add_bytes(f"{dist_info}/METADATA", _metadata_bytes(ver))
        wheel_meta = (
            "Wheel-Version: 1.0\n"
            "Generator: wasmos-pep517\n"
            "Root-Is-Purelib: true\n"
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
