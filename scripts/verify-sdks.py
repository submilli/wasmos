#!/usr/bin/env python3
"""Clean-install verification and release packaging for the Python (`wasmos-client`, `wasmos`) and
TypeScript (`@submilli/wasmos-client`, `@submilli/wasmos-<platform>-<arch>`, `@submilli/wasmos`)
SDK packages.

Builds redistributable wheels (and optional sdists) and npm `.tgz` tarballs from a compiled
`libwasmos`, installs them offline into isolated directories outside the repository (with
`WASMOS_FFI_LIB` unset so each SDK must load its packaged native library), type-checks TypeScript
strict consumers, runs both end-to-end test suites, and optionally copies verified packages to
`--artifacts-dir` for release publishing.
"""

from __future__ import annotations

import argparse
import email.parser
import importlib.util
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import venv
import zipfile
from pathlib import Path
from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parent.parent


def native_lib_filename() -> str:
    if sys.platform == "darwin":
        return "libwasmos.dylib"
    if sys.platform == "win32":
        return "wasmos.dll"
    return "libwasmos.so"


def workspace_cargo_version() -> str:
    cargo_toml = (REPO_ROOT / "Cargo.toml").read_text(encoding="utf-8")
    m = re.search(r'\[workspace\.package\][\s\S]*?^version\s*=\s*"([^"]+)"', cargo_toml, re.MULTILINE)
    if not m:
        raise RuntimeError("Could not parse [workspace.package] version from Cargo.toml")
    return m.group(1)


def assert_repo_sdk_versions_in_sync(expected_Override: str | None) -> str:
    ws_ver = workspace_cargo_version()
    ts_client_ver = json.loads(
        (REPO_ROOT / "sdk" / "typescript" / "client" / "package.json").read_text(encoding="utf-8")
    )["version"]
    ts_wasmos_ver = json.loads(
        (REPO_ROOT / "sdk" / "typescript" / "wasmos" / "package.json").read_text(encoding="utf-8")
    )["version"]
    for label, got in (
        ("@submilli/wasmos-client", ts_client_ver),
        ("@submilli/wasmos", ts_wasmos_ver),
    ):
        if got != ws_ver:
            raise RuntimeError(f"{label} version {got} != Cargo.toml workspace version {ws_ver}")

    for pyproj in (
        REPO_ROOT / "sdk" / "python" / "wasmos-client" / "pyproject.toml",
        REPO_ROOT / "sdk" / "python" / "wasmos" / "pyproject.toml",
    ):
        txt = pyproj.read_text(encoding="utf-8")
        if f'version = "{ws_ver}"' not in txt:
            raise RuntimeError(f"{pyproj} version does not match Cargo.toml workspace version {ws_ver}")

    if expected_Override is not None:
        clean = expected_Override.strip().lstrip("v")
        base = clean.split("-", 1)[0]
        if base != ws_ver:
            raise RuntimeError(
                f"--version {clean} (base {base}) != Cargo.toml workspace version {ws_ver}"
            )
        return clean
    return ws_ver


def locate_artifact(explicit: Path | None, filename: str) -> Path:
    if explicit is not None:
        resolved = explicit.resolve()
        if not resolved.is_file():
            raise FileNotFoundError(f"Artifact not found: {resolved}")
        return resolved
    for profile in ("release", "debug"):
        cand = REPO_ROOT / "target" / profile / filename
        if cand.is_file():
            return cand.resolve()
    raise FileNotFoundError(
        f"Could not find {filename} under target/{{release,debug}} "
        "(build with `cargo build --release -p wasmos-ffi -p wasmos-cli`)."
    )


def load_pep517_backend(pkg_dir: Path) -> ModuleType:
    backend_path = pkg_dir / "_build_backend.py"
    spec = importlib.util.spec_from_file_location(f"_backend_{pkg_dir.name}", backend_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Failed to load PEP 517 backend at {backend_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    if getattr(mod, "DEFAULT_VERSION", None) != workspace_cargo_version():
        raise RuntimeError(
            f"{backend_path} DEFAULT_VERSION != Cargo.toml version {workspace_cargo_version()}"
        )
    return mod


def run_pep517_hook(
    pkg_dir: Path,
    hook_name: str,
    out_dir: Path,
    extra_env: dict[str, str],
) -> Path:
    mod = load_pep517_backend(pkg_dir)
    old_cwd = Path.cwd()
    saved_env = {k: os.environ.get(k) for k in extra_env}
    try:
        os.chdir(pkg_dir)
        os.environ.update(extra_env)
        filename: str = getattr(mod, hook_name)(str(out_dir))
        return out_dir / filename
    finally:
        os.chdir(old_cwd)
        for k, prev in saved_env.items():
            if prev is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = prev


def install_wheels_into_venv(venv_dir: Path, wheel_dir: Path) -> Path:
    vpy = venv_dir / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
    has_pip = (
        subprocess.run([str(vpy), "-m", "pip", "--version"], capture_output=True, check=False).returncode
        == 0
    )
    if has_pip:
        subprocess.run(
            [str(vpy), "-m", "pip", "install", "--pre", "--no-index", "--find-links", str(wheel_dir), "wasmos"],
            check=True,
        )
        return vpy

    uv_bin = shutil.which("uv")
    if uv_bin:
        subprocess.run(
            [
                uv_bin,
                "pip",
                "install",
                "--prerelease=allow",
                "--python",
                str(vpy),
                "--no-index",
                "--find-links",
                str(wheel_dir),
                "wasmos",
            ],
            check=True,
        )
        return vpy

    subprocess.run([str(vpy), "-m", "ensurepip", "--upgrade"], check=True)
    subprocess.run(
        [str(vpy), "-m", "pip", "install", "--pre", "--no-index", "--find-links", str(wheel_dir), "wasmos"],
        check=True,
    )
    return vpy


def clean_test_env(busybox_wasm: Path, wasmos_bin: Path | None) -> dict[str, str]:
    env = dict(os.environ)
    env.pop("WASMOS_FFI_LIB", None)
    env.pop("WASMOS_STAGE_FFI_LIB", None)
    env.pop("PYTHONPATH", None)
    env["WASMOS_TEST_BUSYBOX_WASM"] = str(busybox_wasm)
    if wasmos_bin is not None:
        env["WASMOS_TEST_BIN"] = str(wasmos_bin)
    return env


def assert_core_metadata(raw: bytes, source: Path) -> None:
    msg = email.parser.Parser().parsestr(raw.decode("utf-8"))
    for key in ("Metadata-Version", "Name", "Version", "Summary", "Description-Content-Type"):
        val = msg.get(key)
        if not val or not val.strip():
            raise RuntimeError(f"{source}: missing required Core Metadata field {key!r}")
    body = msg.get_payload()
    if not isinstance(body, str) or not body.strip():
        raise RuntimeError(f"{source}: missing long description payload in metadata")


def validate_python_distributions(wheels: list[Path], sdists: list[Path]) -> None:
    for whl in wheels:
        with zipfile.ZipFile(whl, "r") as zf:
            names = set(zf.namelist())
            meta_files = [n for n in names if n.endswith(".dist-info/METADATA")]
            wheel_files = [n for n in names if n.endswith(".dist-info/WHEEL")]
            record_files = [n for n in names if n.endswith(".dist-info/RECORD")]
            if len(meta_files) != 1 or len(wheel_files) != 1 or len(record_files) != 1:
                raise RuntimeError(f"{whl}: malformed .dist-info layout ({sorted(names)})")
            assert_core_metadata(zf.read(meta_files[0]), whl)
    for sdist in sdists:
        prefix = sdist.name[: -len(".tar.gz")]
        with tarfile.open(sdist, "r:gz") as tf:
            members = tf.getnames()
            pkg_info_member = f"{prefix}/PKG-INFO"
            if pkg_info_member not in members:
                raise RuntimeError(f"{sdist}: missing PEP 517/643 {pkg_info_member}")
            extracted = tf.extractfile(pkg_info_member)
            if extracted is None:
                raise RuntimeError(f"{sdist}: unreadable {pkg_info_member}")
            assert_core_metadata(extracted.read(), sdist)


def verify_python_sdk(
    ffi_lib: Path,
    busybox_wasm: Path,
    wasmos_bin: Path | None,
    semver: str,
    artifacts_dir: Path | None,
    include_universal: bool,
) -> None:
    print("=== [Python SDK] Building wheels & running clean-install suite", flush=True)
    tmp = Path(tempfile.mkdtemp(prefix="wasmos-verify-py-")).resolve()
    try:
        wheel_dir = tmp / "wheels"
        wheel_dir.mkdir(parents=True)
        py_root = REPO_ROOT / "sdk" / "python"

        py_env = {"WASMOS_PY_VERSION": semver}
        client_whl = run_pep517_hook(py_root / "wasmos-client", "build_wheel", wheel_dir, py_env)
        wasmos_whl = run_pep517_hook(
            py_root / "wasmos",
            "build_wheel",
            wheel_dir,
            {**py_env, "WASMOS_STAGE_FFI_LIB": str(ffi_lib)},
        )
        print(f"Built wheels: {client_whl.name}, {wasmos_whl.name}", flush=True)

        sdist_dir = tmp / "sdists"
        sdist_dir.mkdir(parents=True)
        sdists = [
            run_pep517_hook(py_root / "wasmos-client", "build_sdist", sdist_dir, py_env),
            run_pep517_hook(py_root / "wasmos", "build_sdist", sdist_dir, py_env),
        ]
        validate_python_distributions([client_whl, wasmos_whl], sdists)
        print(f"Built & verified sdists: {', '.join(s.name for s in sdists)}", flush=True)

        venv_dir = tmp / "venv"
        try:
            venv.EnvBuilder(with_pip=True, clear=True).create(venv_dir)
        except subprocess.CalledProcessError:
            venv.EnvBuilder(with_pip=False, clear=True).create(venv_dir)
        vpy = install_wheels_into_venv(venv_dir, wheel_dir)

        run_dir = tmp / "clean_app"
        run_dir.mkdir()
        test_copy = run_dir / "test_sdk.py"
        shutil.copy2(py_root / "tests" / "test_sdk.py", test_copy)

        env = clean_test_env(busybox_wasm, wasmos_bin)
        check_origin = (
            "import pathlib, wasmos, wasmos_client; "
            f"root = pathlib.Path({str(venv_dir)!r}).resolve(); "
            "assert root in pathlib.Path(wasmos.__file__).resolve().parents, wasmos.__file__; "
            "assert root in pathlib.Path(wasmos_client.__file__).resolve().parents, wasmos_client.__file__"
        )
        subprocess.run([str(vpy), "-c", check_origin], cwd=run_dir, env=env, check=True)
        subprocess.run([str(vpy), str(test_copy), "-v"], cwd=run_dir, env=env, check=True)

        if artifacts_dir is not None:
            py_out = artifacts_dir / "pypi"
            py_out.mkdir(parents=True, exist_ok=True)
            shutil.copy2(wasmos_whl, py_out / wasmos_whl.name)
            if include_universal:
                shutil.copy2(client_whl, py_out / client_whl.name)
                for sdist in sdists:
                    shutil.copy2(sdist, py_out / sdist.name)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def node_platform_key() -> tuple[str, str]:
    plat = {"darwin": "darwin", "win32": "win32"}.get(sys.platform, "linux")
    mach = platform.machine().lower()
    arch = "arm64" if mach in ("arm64", "aarch64") else "x64"
    return plat, arch


def verify_typescript_sdk(
    ffi_lib: Path,
    busybox_wasm: Path,
    wasmos_bin: Path | None,
    semver: str,
    artifacts_dir: Path | None,
    include_universal: bool,
) -> None:
    print("=== [TypeScript SDK] Packing tarballs, type-checking & running clean-install suite", flush=True)
    tmp = Path(tempfile.mkdtemp(prefix="wasmos-verify-ts-")).resolve()
    try:
        pkg_dir = tmp / "pkgs"
        pkg_dir.mkdir(parents=True)
        ts_root = REPO_ROOT / "sdk" / "typescript"

        pack_env = dict(os.environ)
        pack_env["WASMOS_STAGE_FFI_LIB"] = str(ffi_lib)
        node_bin = shutil.which("node") or "node"
        tsc_bin = shutil.which("tsc") or "tsc"
        npm_bin = shutil.which("npm") or ("npm.cmd" if sys.platform == "win32" else "npm")

        subprocess.run(
            [
                node_bin,
                str(ts_root / "scripts" / "build-and-pack.mjs"),
                "--out-dir",
                str(pkg_dir),
                "--version",
                semver,
            ],
            cwd=REPO_ROOT,
            env=pack_env,
            check=True,
        )
        subprocess.run(
            [tsc_bin, "-p", str(ts_root / "tests" / "tsconfig.json")],
            cwd=REPO_ROOT,
            check=True,
        )

        plat, arch = node_platform_key()
        plat_key = f"{plat}-{arch}"

        client_tgz = pkg_dir / f"submilli-wasmos-client-{semver}.tgz"
        wasmos_tgz = pkg_dir / f"submilli-wasmos-{semver}.tgz"
        plat_tgz = pkg_dir / f"submilli-wasmos-{plat_key}-{semver}.tgz"
        for tgz in (client_tgz, wasmos_tgz, plat_tgz):
            if not tgz.is_file():
                raise FileNotFoundError(f"Expected packed npm tarball missing: {tgz}")

        app_dir = tmp / "clean_node_app"
        app_dir.mkdir()
        (app_dir / "package.json").write_text(
            json.dumps(
                {
                    "name": "wasmos-clean-install-check",
                    "private": True,
                    "type": "module",
                    "dependencies": {
                        "@submilli/wasmos": f"file:{wasmos_tgz.resolve().as_posix()}",
                        f"@submilli/wasmos-{plat_key}": f"file:{plat_tgz.resolve().as_posix()}",
                    },
                    "overrides": {
                        "@submilli/wasmos-client": f"file:{client_tgz.resolve().as_posix()}",
                    },
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

        npm_cache = tmp / "npm_cache"
        npm_env = clean_test_env(busybox_wasm, wasmos_bin)
        npm_env["NPM_CONFIG_UPDATE_NOTIFIER"] = "false"
        subprocess.run(
            [
                npm_bin,
                "install",
                "--offline",
                "--omit=optional",
                "--no-audit",
                "--no-fund",
                "--cache",
                str(npm_cache),
            ],
            cwd=app_dir,
            env=npm_env,
            check=True,
        )

        test_copy = app_dir / "sdk.test.mjs"
        shutil.copy2(ts_root / "tests" / "sdk.test.mjs", test_copy)
        subprocess.run([node_bin, "--test", str(test_copy)], cwd=app_dir, env=npm_env, check=True)

        if artifacts_dir is not None:
            npm_out = artifacts_dir / "npm"
            npm_out.mkdir(parents=True, exist_ok=True)
            shutil.copy2(plat_tgz, npm_out / plat_tgz.name)
            if include_universal:
                shutil.copy2(client_tgz, npm_out / client_tgz.name)
                shutil.copy2(wasmos_tgz, npm_out / wasmos_tgz.name)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ffi-lib", type=Path, help="Path to compiled libwasmos.{so,dylib} / wasmos.dll")
    parser.add_argument("--wasmos", type=Path, help="Path to compiled wasmos CLI binary for daemon tests")
    parser.add_argument("--version", help="Release SemVer version (e.g. 0.2.13 or 0.2.14-rc.1)")
    parser.add_argument(
        "--artifacts-dir",
        type=Path,
        help="Copy verified PyPI wheels/sdists and npm tarballs into <dir>/{pypi,npm}",
    )
    parser.add_argument(
        "--platform-only-artifacts",
        action="store_true",
        help="When --artifacts-dir is set, emit only platform-specific binary packages (skip universal packages)",
    )
    parser.add_argument("--skip-python", action="store_true")
    parser.add_argument("--skip-typescript", action="store_true")
    args = parser.parse_args()

    semver = assert_repo_sdk_versions_in_sync(args.version)
    ffi_lib = locate_artifact(args.ffi_lib, native_lib_filename())
    bin_name = "wasmos.exe" if sys.platform == "win32" else "wasmos"
    try:
        wasmos_bin: Path | None = locate_artifact(args.wasmos, bin_name)
    except FileNotFoundError:
        if args.wasmos is not None:
            raise
        wasmos_bin = None

    busybox_wasm = (
        REPO_ROOT / "crates" / "kernel" / "tests" / "fixtures" / "dyncall" / "busybox-v2.wasm"
    ).resolve()
    if not busybox_wasm.is_file():
        raise FileNotFoundError(f"Missing busybox fixture: {busybox_wasm}")

    artifacts_dir = args.artifacts_dir.resolve() if args.artifacts_dir is not None else None
    include_universal = not args.platform_only_artifacts

    if not args.skip_python:
        verify_python_sdk(ffi_lib, busybox_wasm, wasmos_bin, semver, artifacts_dir, include_universal)
    if not args.skip_typescript:
        verify_typescript_sdk(ffi_lib, busybox_wasm, wasmos_bin, semver, artifacts_dir, include_universal)
    print("=== All SDK clean-install verifications passed!", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
