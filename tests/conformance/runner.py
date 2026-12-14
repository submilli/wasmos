#!/usr/bin/env python3
"""WasmOS conformance test runner (plan issues M0-16 and M0-17).

Boots a pinned test image under the `wasmos` CLI binary, executes each guest
test program defined in a conformance suite manifest (plus optional discovered
`libc-test` and BusyBox test suites from pinned OCI package overlays), compares
results against expectations, and tracks known failures (`known-failures.json`).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import fnmatch
import gzip
import hashlib
import io
import json
import os
import pathlib
import subprocess
import sys
import tarfile
import tempfile
import time
from dataclasses import dataclass

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
DEFAULT_SUITE = HERE / "suite.json"
DEFAULT_KNOWN_FAILURES = HERE / "known-failures.json"
DEFAULT_CACHE_DIR = ROOT / "target/conformance-cache"

sys.path.insert(0, str(HERE))
import oci_overlay  # noqa: E402


@dataclass
class CaseResult:
    test_id: str
    outcome: str  # PASS, FAIL, XFAIL, XPASS
    duration_s: float
    exit_code: int | None
    expected_status: int | None
    detail: str = ""


def resolve_wasmos_binary(explicit: pathlib.Path | None) -> pathlib.Path:
    if explicit is not None:
        if not explicit.is_file():
            raise SystemExit(f"wasmos binary not found at {explicit}")
        return explicit.resolve()
    for candidate in [
        ROOT / "target/release/wasmos",
        ROOT / "target/release/wasmos.exe",
        ROOT / "target/debug/wasmos",
        ROOT / "target/debug/wasmos.exe",
    ]:
        if candidate.is_file():
            return candidate.resolve()
    raise SystemExit(
        "Could not find `wasmos` binary in target/release or target/debug. "
        "Build it with `cargo build -p wasmos-cli --bin wasmos` or pass `--wasmos <path>`."
    )


def _norm_tar_path(name: str) -> str:
    clean = name.lstrip("./").lstrip("/")
    return clean.rstrip("/")


def _merge_overlay_tar(
    overlay_tgz: pathlib.Path,
    entries: dict[str, tuple[tarfile.TarInfo, bytes | None]],
    extracted_json: dict[str, dict],
    *,
    strip_prefix: str = "",
    dest_prefix: str = "",
    include_prefixes: list[str] | None = None,
) -> None:
    """Merge entries from a `.tar.gz` overlay into `entries` and capture suite manifests."""
    wanted_manifests = {
        "usr/share/libc-test/manifest.json",
        "usr/share/busybox-tests/manifest.json",
        "usr/share/python-ctypes-tests/manifest.json",
        "usr/share/pcre2-tests/manifest.json",
    }
    clean_strip = _norm_tar_path(strip_prefix)
    clean_dest = _norm_tar_path(dest_prefix)
    clean_includes = [_norm_tar_path(p) for p in (include_prefixes or []) if _norm_tar_path(p)]
    with tarfile.open(overlay_tgz, mode="r:gz") as tf:
        for member in tf.getmembers():
            norm = _norm_tar_path(member.name)
            if not norm:
                continue
            rel = norm
            if clean_strip:
                if norm == clean_strip:
                    rel = ""
                elif norm.startswith(clean_strip + "/"):
                    rel = norm[len(clean_strip) + 1 :]
                else:
                    continue
            if clean_includes:
                if not rel or not any(
                    rel == inc or rel.startswith(inc + "/") for inc in clean_includes
                ):
                    continue
            if clean_strip:
                norm = f"{clean_dest}/{rel}".strip("/") if clean_dest else rel
                if not norm:
                    continue
            elif clean_dest:
                norm = f"{clean_dest}/{norm}"
            info = tarfile.TarInfo(norm)
            info.type = member.type
            info.mode = member.mode
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            if member.issym() or member.islnk():
                info.linkname = member.linkname
                entries[norm] = (info, None)
            elif member.isdir():
                entries.setdefault(norm, (info, None))
            elif member.isfile():
                f = tf.extractfile(member)
                payload = f.read() if f is not None else b""
                info.size = len(payload)
                entries[norm] = (info, payload)
                if norm in wanted_manifests:
                    extracted_json[norm] = json.loads(payload.decode("utf-8"))


def build_pinned_fixture_rootfs(
    image_cfg: dict,
    out_tar_gz: pathlib.Path,
    local_overrides: dict[str, pathlib.Path],
    cache_dir: pathlib.Path,
    *,
    skip_overlays: bool = False,
) -> tuple[pathlib.Path, str, dict[str, dict], list[str]]:
    manifest_path = (ROOT / image_cfg["manifest"]).resolve()
    fixtures_dir = manifest_path.parent
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    by_path = {entry["path"]: entry for entry in manifest.get("fixtures", [])}

    entries: dict[str, tuple[tarfile.TarInfo, bytes | None]] = {}
    extracted_json: dict[str, dict] = {}
    overlay_digests: list[str] = []

    def add_dir(guest_dir: str) -> None:
        norm = _norm_tar_path(guest_dir)
        if not norm:
            return
        info = tarfile.TarInfo(norm)
        info.type = tarfile.DIRTYPE
        info.mode = 0o755
        info.mtime = 0
        info.uid = 0
        info.gid = 0
        entries[norm] = (info, None)

    def add_bytes(guest_path: str, payload: bytes, mode: int) -> None:
        norm = _norm_tar_path(guest_path)
        info = tarfile.TarInfo(norm)
        info.size = len(payload)
        info.mode = mode
        info.mtime = 0
        info.uid = 0
        info.gid = 0
        entries[norm] = (info, payload)

    def add_symlink(guest_path: str, target: str) -> None:
        norm = _norm_tar_path(guest_path)
        info = tarfile.TarInfo(norm)
        info.type = tarfile.SYMTYPE
        info.linkname = target
        info.mode = 0o777
        info.mtime = 0
        info.uid = 0
        info.gid = 0
        entries[norm] = (info, None)

    for d in sorted(set(image_cfg.get("dirs", ["bin", "etc", "root", "tmp", "usr", "usr/bin"]))):
        add_dir(d)

    abi_major = manifest.get("abi_major", 2)
    add_bytes("etc/wasmos-abi", f"{abi_major}\n".encode("ascii"), 0o644)

    # Merge OCI package overlays (split into pre-files and post-files).
    post_overlays: list[dict] = []
    if not skip_overlays:
        for ov_spec in image_cfg.get("overlays", []):
            if ov_spec.get("after_files"):
                post_overlays.append(ov_spec)
                continue
            ov_path, ov_digest = oci_overlay.resolve_overlay(ov_spec, local_overrides, cache_dir)
            overlay_digests.append(f"{ov_spec['name']}={ov_digest}")
            _merge_overlay_tar(
                ov_path,
                entries,
                extracted_json,
                strip_prefix=str(ov_spec.get("strip_prefix", "")),
                dest_prefix=str(ov_spec.get("dest_prefix", "")),
                include_prefixes=ov_spec.get("include_prefixes"),
            )

    for item in sorted(image_cfg.get("files", []), key=lambda x: x["dest"]):
        fixture_rel = item["fixture"]
        entry = by_path.get(fixture_rel)
        if entry is None:
            raise SystemExit(
                f"Conformance image references fixture `{fixture_rel}` not in {manifest_path}"
            )
        src = fixtures_dir / fixture_rel
        data = src.read_bytes()
        actual_sha = hashlib.sha256(data).hexdigest()
        if actual_sha != entry["sha256"]:
            raise SystemExit(
                f"Fixture `{fixture_rel}` SHA-256 mismatch "
                f"(manifest={entry['sha256']}, disk={actual_sha})"
            )
        mode = int(str(item.get("mode", "755")), 8)
        add_bytes(item["dest"], data, mode)

    for text_item in sorted(image_cfg.get("text_files", []), key=lambda x: x["dest"]):
        mode = int(str(text_item.get("mode", "644")), 8)
        add_bytes(text_item["dest"], text_item["content"].encode("utf-8"), mode)

    for repo_item in sorted(image_cfg.get("repo_files", []), key=lambda x: x["dest"]):
        src_path = (ROOT / repo_item["src"]).resolve()
        mode = int(str(repo_item.get("mode", "644")), 8)
        add_bytes(repo_item["dest"], src_path.read_bytes(), mode)

    for link in sorted(image_cfg.get("symlinks", []), key=lambda x: x["dest"]):
        add_symlink(link["dest"], link["target"])

    for ov_spec in post_overlays:
        ov_path, ov_digest = oci_overlay.resolve_overlay(ov_spec, local_overrides, cache_dir)
        overlay_digests.append(f"{ov_spec['name']}={ov_digest}")
        _merge_overlay_tar(
            ov_path,
            entries,
            extracted_json,
            strip_prefix=str(ov_spec.get("strip_prefix", "")),
            dest_prefix=str(ov_spec.get("dest_prefix", "")),
            include_prefixes=ov_spec.get("include_prefixes"),
        )

    # If busybox-tests overlay is present, ensure /usr/share/busybox-tests/busybox points to /bin/busybox.
    if "usr/share/busybox-tests/manifest.json" in extracted_json and "bin/busybox" in entries:
        add_symlink("usr/share/busybox-tests/busybox", "/bin/busybox")

    # If upstream GNU Bash tests are present, install clean-room helper scripts (recho, zecho, xcase)
    # and record the discovered runner scripts for `discover: bash-tests`.
    bash_runners = sorted(
        k[len("usr/share/bash-tests/tests/run-") :]
        for k in entries
        if k.startswith("usr/share/bash-tests/tests/run-")
    )
    if bash_runners and "bin/bash" in entries:
        extracted_json["usr/share/bash-tests/manifest.json"] = {"tests": bash_runners}
        add_bytes(
            "usr/share/bash-tests/bin/recho",
            (
                "#!/bin/bash\n"
                "i=1\n"
                "for a in \"$@\"; do\n"
                "    printf 'argv[%d] = <' \"$i\"\n"
                "    printf '%s' \"$a\" | awk 'BEGIN{ORS=\"\"; for(c=1;c<32;c++) m[sprintf(\"%c\",c)]=\"^\"sprintf(\"%c\",c+64); m[sprintf(\"%c\",127)]=\"^?\"} {if(NR>1) printf \"^J\"; n=length($0); for(j=1;j<=n;j++){ch=substr($0,j,1); printf \"%s\", (ch in m ? m[ch] : ch)}}'\n"
                "    printf '>\\n'\n"
                "    i=$((i + 1))\n"
                "done\n"
            ).encode("utf-8"),
            0o755,
        )
        add_bytes(
            "usr/share/bash-tests/bin/zecho",
            b"#!/bin/bash\nIFS=' '\nprintf '%s\\n' \"$*\"\n",
            0o755,
        )
        add_bytes(
            "usr/share/bash-tests/bin/xcase",
            (
                "#!/bin/bash\n"
                "op=\n"
                "while getopts 'lnu' opt; do\n"
                "    case \"$opt\" in\n"
                "        u) op=u ;;\n"
                "        l) op=l ;;\n"
                "        n) ;;\n"
                "    esac\n"
                "done\n"
                "shift $((OPTIND - 1))\n"
                "if [ $# -gt 0 ] && [ \"$1\" != '-' ]; then\n"
                "    exec < \"$1\"\n"
                "fi\n"
                "while IFS= read -r line; do\n"
                "    case \"$op\" in\n"
                "        u) printf '%s\\n' \"${line^^}\" ;;\n"
                "        l) printf '%s\\n' \"${line,,}\" ;;\n"
                "        *) printf '%s\\n' \"$line\" ;;\n"
                "    esac\n"
                "done\n"
            ).encode("utf-8"),
            0o755,
        )

    # Emit parent directories deterministically before children.
    all_parents: set[str] = set()
    for norm in list(entries.keys()):
        parts = norm.split("/")
        for idx in range(1, len(parts)):
            parent = "/".join(parts[:idx])
            if parent not in entries:
                all_parents.add(parent)
    for parent in sorted(all_parents):
        add_dir(parent)

    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tf:
        for norm in sorted(entries.keys()):
            info, payload = entries[norm]
            if payload is not None:
                tf.addfile(info, io.BytesIO(payload))
            else:
                tf.addfile(info)

    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, mtime=0) as gz:
        gz.write(tar_buf.getvalue())
    gz_bytes = gz_buf.getvalue()
    out_tar_gz.write_bytes(gz_bytes)
    digest = f"sha256:{hashlib.sha256(gz_bytes).hexdigest()}"
    return out_tar_gz, digest, extracted_json, overlay_digests


def prepare_image(
    suite: dict,
    image_override: str | None,
    allow_unpinned: bool,
    tmp_dir: pathlib.Path,
    local_overrides: dict[str, pathlib.Path],
    cache_dir: pathlib.Path,
    *,
    skip_overlays: bool = False,
) -> tuple[str, str, dict[str, dict], list[str]]:
    if image_override is not None:
        p = pathlib.Path(image_override)
        if p.is_file():
            digest = f"sha256:{hashlib.sha256(p.read_bytes()).hexdigest()}"
            return str(p.resolve()), digest, {}, []
        if "@sha256:" not in image_override and not allow_unpinned:
            raise SystemExit(
                f"OCI image `{image_override}` is not pinned by digest (@sha256:...); "
                "pass --allow-unpinned to override."
            )
        return image_override, image_override, {}, []

    img_src = suite["image_source"]
    kind = img_src.get("kind")
    if kind == "fixture-rootfs":
        tar_path, digest, manifests, ov_digests = build_pinned_fixture_rootfs(
            img_src,
            tmp_dir / "conformance-rootfs.tar.gz",
            local_overrides,
            cache_dir,
            skip_overlays=skip_overlays,
        )
        return str(tar_path), digest, manifests, ov_digests
    if kind == "oci":
        ref = img_src["reference"]
        if "@sha256:" not in ref and not allow_unpinned:
            raise SystemExit(
                f"Suite OCI image `{ref}` must be pinned with `@sha256:...`"
            )
        return ref, ref, {}, []
    raise SystemExit(f"Unsupported image_source.kind: {kind!r}")


def expand_discovered_cases(
    suite: dict,
    extracted_manifests: dict[str, dict],
) -> list[dict]:
    discovered: list[dict] = []
    for spec in suite.get("discover", []):
        kind = spec["kind"]
        if kind == "libc-test":
            manifest = extracted_manifests.get("usr/share/libc-test/manifest.json")
            if manifest is None:
                continue
            allowed_cats = set(spec.get("categories", ["functional", "regression", "api"]))
            include_globs = [str(p) for p in spec.get("include", [])]
            exclude_ids = set(spec.get("exclude", []))
            ref_expected_fail: set[str] = set()
            if "reference_file" in spec:
                ref_path = (ROOT / spec["reference_file"]).resolve()
                if ref_path.is_file():
                    ref_doc = json.loads(ref_path.read_text(encoding="utf-8"))
                    ref_expected_fail = set(ref_doc.get("aarch64_failures", []))
            timeout = float(spec.get("timeout", 20.0))
            memory = str(spec.get("memory", "256m"))
            cpus = spec.get("cpus")
            for item in manifest.get("tests", []):
                cat = str(item["category"])
                raw_id = str(item["id"])
                if cat not in allowed_cats or raw_id in exclude_ids:
                    continue
                if include_globs and not any(fnmatch.fnmatch(raw_id, pat) for pat in include_globs):
                    continue
                if raw_id in ref_expected_fail:
                    continue
                case: dict = {
                    "id": f"libc-test/{raw_id}",
                    "argv": [
                        "/usr/libexec/libc-test/common/runtest",
                        "-t",
                        str(max(1, int(timeout))),
                        str(item["binary"]),
                    ],
                    "workdir": "/usr/libexec/libc-test",
                    "env": [
                        "PATH=/usr/bin:/bin",
                        "HOME=/tmp",
                        "LD_LIBRARY_PATH=/usr/libexec/libc-test/functional:/usr/libexec/libc-test/regression:/lib:/usr/lib",
                    ],
                    "memory": memory,
                    "timeout": timeout,
                    "check_mode": "exit_only",
                    "expected_status": 0,
                }
                if cpus is not None:
                    case["cpus"] = int(cpus)
                discovered.append(case)
        elif kind == "busybox-tests":
            manifest = extracted_manifests.get("usr/share/busybox-tests/manifest.json")
            if manifest is None:
                continue
            exclude_applets = set(spec.get("exclude", []))
            timeout = float(spec.get("timeout", 30.0))
            memory = str(spec.get("memory", "256m"))
            for item in manifest.get("applets", []):
                applet = str(item["applet"])
                if applet in exclude_applets:
                    continue
                discovered.append(
                    {
                        "id": f"busybox-suite/{applet}",
                        "argv": [
                            "/bin/sh",
                            "-c",
                            f"cd /usr/share/busybox-tests/testsuite && bindir=/usr/share/busybox-tests tsdir=/usr/share/busybox-tests/testsuite ./runtest {applet}",
                        ],
                        "env": ["PATH=/usr/bin:/bin", "HOME=/tmp", "ECHO=/bin/echo", "SKIP_INTERNET_TESTS=1"],
                        "memory": memory,
                        "timeout": timeout,
                        "check_mode": "busybox_applet",
                        "expected_status": 0,
                    }
                )
        elif kind == "bash-tests":
            manifest = extracted_manifests.get("usr/share/bash-tests/manifest.json")
            if manifest is None:
                continue
            available = set(manifest.get("tests", []))
            selected = spec.get("tests", sorted(available))
            timeout = float(spec.get("timeout", 60.0))
            memory = str(spec.get("memory", "256m"))
            for raw_name in selected:
                name = str(raw_name)
                if name not in available:
                    raise SystemExit(
                        f"Bash test `{name}` not found in /usr/share/bash-tests/tests/run-{name}"
                    )
                discovered.append(
                    {
                        "id": f"bash-suite/{name}",
                        "argv": ["/bin/bash", f"./run-{name}"],
                        "workdir": "/usr/share/bash-tests/tests",
                        "env": [
                            "PATH=/usr/share/bash-tests/bin:/usr/bin:/bin",
                            "THIS_SH=/bin/bash",
                            "BASH_TSTOUT=/tmp/xx",
                            "TMPDIR=/tmp",
                            "HOME=/tmp",
                            "LC_ALL=C",
                        ],
                        "memory": memory,
                        "timeout": timeout,
                        "check_mode": "exit_only",
                        "expected_status": 0,
                    }
                )
        elif kind == "python-ctypes-tests":
            # One case per module of CPython's `test_ctypes`. The package's runner skips the
            # tests its manifest names, with the reason, and fails on a name no test has.
            manifest = extracted_manifests.get("usr/share/python-ctypes-tests/manifest.json")
            if manifest is None:
                continue
            exclude_modules = set(spec.get("exclude", []))
            timeout = float(spec.get("timeout", 300.0))
            memory = str(spec.get("memory", "1g"))
            for raw_module in manifest.get("modules", []):
                module = str(raw_module)
                if module in exclude_modules:
                    continue
                discovered.append(
                    {
                        "id": f"ctypes/{module}",
                        "argv": [str(manifest["python"]), str(manifest["runner"]), module],
                        "env": ["PATH=/usr/bin:/bin", "HOME=/tmp", "TMPDIR=/tmp"],
                        "memory": memory,
                        "timeout": timeout,
                        "check_mode": "exit_only",
                        "expected_status": 0,
                    }
                )
        elif kind == "pcre2-tests":
            # PCRE2's own suites against the `pcre2` package, whose JIT emits RV64 code that the
            # kernel interprets (`docs/abi.md` §12): one case per `RunTest` test, each with and
            # without the JIT in 8-, 16- and 32-bit mode, `RunGrepTest`, `pcre2_jit_test`, and
            # `pcre2-bench` with a minimal run, which checks the JIT finds what the interpreter
            # finds.
            manifest = extracted_manifests.get("usr/share/pcre2-tests/manifest.json")
            if manifest is None:
                continue
            exclude_ids = set(spec.get("exclude", []))
            timeout = float(spec.get("timeout", 600.0))
            memory = str(spec.get("memory", "512m"))
            for item in manifest.get("cases", []):
                raw_id = str(item["id"])
                if raw_id in exclude_ids:
                    continue
                discovered.append(
                    {
                        "id": f"pcre2/{raw_id}",
                        "argv": [str(a) for a in item["argv"]],
                        "env": ["PATH=/usr/bin:/bin", "HOME=/tmp", "TMPDIR=/tmp", "LC_ALL=C"],
                        "memory": memory,
                        "timeout": timeout,
                        "check_mode": "exit_only",
                        "expected_status": 0,
                    }
                )
        else:
            raise SystemExit(f"Unsupported discover.kind: {kind!r}")
    return discovered


def parse_expected_file(path: pathlib.Path) -> tuple[str, int]:
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines(keepends=True)
    if not lines or not lines[-1].startswith("status "):
        raise ValueError(f"{path}: expected final line `status <N>`")
    status = int(lines[-1][len("status ") :].strip())
    stdout = "".join(lines[:-1])
    return stdout, status


def _summarize_busybox_output(stdout: str) -> str:
    passed = 0
    failed_names: list[str] = []
    skipped = 0
    for line in stdout.splitlines():
        if line.startswith("PASS: "):
            passed += 1
        elif line.startswith("FAIL: "):
            failed_names.append(line[len("FAIL: ") :].strip())
        elif line.startswith(("SKIPPED: ", "UNTESTED: ")):
            skipped += 1
    if failed_names:
        sample = ", ".join(failed_names[:4])
        more = f" (+{len(failed_names) - 4} more)" if len(failed_names) > 4 else ""
        return f"pass={passed} fail={len(failed_names)} skip={skipped} failed=[{sample}{more}]"
    return f"pass={passed} fail=0 skip={skipped}"


def run_case(
    case: dict,
    wasmos_bin: pathlib.Path,
    image_arg: str,
    store_dir: pathlib.Path,
    default_timeout: float,
    known_failures: dict[str, dict],
    proc_env: dict[str, str],
) -> CaseResult:
    test_id = case["id"]
    argv = case["argv"]
    memory = case.get("memory", "256m")
    timeout = float(case.get("timeout", default_timeout))
    env_vars = case.get("env", ["PATH=/usr/bin:/bin", "HOME=/tmp"])
    stdin_data = case.get("stdin", "").encode("utf-8")
    workdir = case.get("workdir")
    check_mode = case.get("check_mode", "exact")

    if "expected_file" in case:
        exp_stdout, exp_status = parse_expected_file((ROOT / case["expected_file"]).resolve())
    else:
        exp_stdout = case.get("expected_stdout", "")
        exp_status = int(case.get("expected_status", 0))

    cmd = [
        str(wasmos_bin),
        "--store-dir",
        str(store_dir),
        "run",
        "--rm",
        "--network",
        "none",
        "-m",
        memory,
    ]
    if "cpus" in case:
        cmd.extend(["--cpus", str(case["cpus"])])
    if case.get("init"):
        cmd.append("--init")
    if workdir:
        cmd.extend(["-w", str(workdir)])
    for e in env_vars:
        cmd.extend(["-e", e])
    if stdin_data:
        cmd.append("-i")
    cmd.append(image_arg)
    cmd.extend(argv)

    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            input=stdin_data if stdin_data else None,
            capture_output=True,
            timeout=timeout,
            check=False,
            env=proc_env,
        )
    except subprocess.TimeoutExpired:
        dur = time.monotonic() - t0
        outcome = "XFAIL" if test_id in known_failures else "FAIL"
        return CaseResult(
            test_id=test_id,
            outcome=outcome,
            duration_s=dur,
            exit_code=None,
            expected_status=exp_status,
            detail=f"timed out after {timeout:.1f}s",
        )
    dur = time.monotonic() - t0

    actual_stdout = proc.stdout.decode("utf-8", errors="replace")
    actual_stderr = proc.stderr.decode("utf-8", errors="replace")

    if check_mode == "exit_only":
        passed = proc.returncode == exp_status
    elif check_mode == "busybox_applet":
        passed = proc.returncode == exp_status and "FAIL: " not in actual_stdout
    else:
        passed = proc.returncode == exp_status and actual_stdout == exp_stdout

    if passed:
        if test_id in known_failures:
            return CaseResult(
                test_id=test_id,
                outcome="XPASS",
                duration_s=dur,
                exit_code=proc.returncode,
                expected_status=exp_status,
                detail="passed unexpectedly (listed in known-failures.json)",
            )
        return CaseResult(
            test_id=test_id,
            outcome="PASS",
            duration_s=dur,
            exit_code=proc.returncode,
            expected_status=exp_status,
        )

    diff_parts: list[str] = []
    if proc.returncode != exp_status:
        diff_parts.append(f"exit_code={proc.returncode} (expected {exp_status})")
    if check_mode == "busybox_applet":
        diff_parts.append(_summarize_busybox_output(actual_stdout))
    elif check_mode == "exit_only":
        snippet = actual_stdout.strip().splitlines()[:3]
        if snippet:
            diff_parts.append(f"stdout={' | '.join(snippet)!r}")
    elif actual_stdout != exp_stdout:
        diff_parts.append(f"stdout={actual_stdout!r} (expected {exp_stdout!r})")
    if actual_stderr.strip():
        err_line = actual_stderr.strip().splitlines()[0]
        diff_parts.append(f"stderr={err_line!r}")
    detail = "; ".join(diff_parts)

    if test_id in known_failures:
        return CaseResult(
            test_id=test_id,
            outcome="XFAIL",
            duration_s=dur,
            exit_code=proc.returncode,
            expected_status=exp_status,
            detail=detail,
        )
    return CaseResult(
        test_id=test_id,
        outcome="FAIL",
        duration_s=dur,
        exit_code=proc.returncode,
        expected_status=exp_status,
        detail=detail,
    )


def load_suite(suite_path: pathlib.Path) -> dict:
    raw = json.loads(suite_path.read_text(encoding="utf-8"))
    if "extends" not in raw:
        return raw
    base = load_suite((ROOT / raw["extends"]).resolve())
    merged = dict(base)
    for k, v in raw.items():
        if k in ("extends", "image_source", "tests", "discover", "warmup_argvs"):
            continue
        merged[k] = v
    if "image_source" in raw:
        base_img = dict(base.get("image_source", {}))
        ov_img = raw["image_source"]
        for k, v in ov_img.items():
            if k in ("dirs", "files", "text_files", "repo_files", "symlinks", "overlays") and isinstance(v, list):
                base_img[k] = list(base_img.get(k, [])) + v
            else:
                base_img[k] = v
        merged["image_source"] = base_img
    if "tests" in raw:
        merged["tests"] = list(base.get("tests", [])) + list(raw["tests"])
    if "discover" in raw:
        merged["discover"] = list(base.get("discover", [])) + list(raw["discover"])
    if "warmup_argvs" in raw:
        merged["warmup_argvs"] = list(base.get("warmup_argvs", [])) + list(raw["warmup_argvs"])
    return merged


def parse_overlay_overrides(raw_items: list[str]) -> dict[str, pathlib.Path]:
    overrides: dict[str, pathlib.Path] = {}
    for item in raw_items:
        if "=" not in item:
            raise SystemExit(f"Invalid --overlay `{item}` (expected `name=/path/to/pkg.tar.gz`)")
        name, path_str = item.split("=", 1)
        overrides[name.strip()] = pathlib.Path(path_str.strip())
    return overrides


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--wasmos",
        type=pathlib.Path,
        default=None,
        help="Path to the `wasmos` CLI binary (defaults to target/{release,debug}/wasmos).",
    )
    parser.add_argument(
        "--suite",
        type=pathlib.Path,
        default=DEFAULT_SUITE,
        help="Path to conformance suite JSON.",
    )
    parser.add_argument(
        "--known-failures",
        type=pathlib.Path,
        default=DEFAULT_KNOWN_FAILURES,
        help="Path to tracked known-failures JSON.",
    )
    parser.add_argument(
        "--image",
        default=None,
        help="Override suite image with a pinned OCI reference (@sha256:...) or local .tar/.tar.gz.",
    )
    parser.add_argument(
        "--allow-unpinned",
        action="store_true",
        help="Allow an unpinned OCI tag when using --image.",
    )
    parser.add_argument(
        "--overlay",
        action="append",
        default=[],
        help="Override a named OCI overlay with a local `.tar.gz` archive (`name=path`).",
    )
    parser.add_argument(
        "--skip-overlays",
        action="store_true",
        help="Skip fetching OCI package overlays (runs only static fixture tests).",
    )
    parser.add_argument(
        "--cache-dir",
        type=pathlib.Path,
        default=pathlib.Path(os.environ.get("WASMOS_CONFORMANCE_CACHE", str(DEFAULT_CACHE_DIR))),
        help="Local cache directory for pulled OCI package overlays.",
    )
    parser.add_argument(
        "--filter",
        default="*",
        help="Glob filter on test ids (e.g. `signals/*`, `protocol/*`, `libc-test/*`).",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=min(4, os.cpu_count() or 1),
        help="Maximum concurrent guest runs.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=90.0,
        help="Default per-test timeout in seconds.",
    )
    parser.add_argument(
        "--strict-xpass",
        action="store_true",
        help="Treat unexpected passes (XPASS) as failures.",
    )
    parser.add_argument(
        "--json-report",
        type=pathlib.Path,
        default=None,
        help="Write a structured JSON report to this path.",
    )
    parser.add_argument(
        "--wasmos-cache-dir",
        type=pathlib.Path,
        default=None,
        help="Optional persistent Wasmtime compiled-module cache directory for guest runs.",
    )
    parser.add_argument(
        "--quiet-pass",
        action="store_true",
        help="Only print FAIL/XFAIL/XPASS lines (suppress individual PASS lines).",
    )
    args = parser.parse_args()

    wasmos_bin = resolve_wasmos_binary(args.wasmos)
    suite_path = args.suite.resolve()
    suite = load_suite(suite_path)
    local_overrides = parse_overlay_overrides(args.overlay)

    known_failures: dict[str, dict] = {}
    if args.known_failures.is_file():
        kf_doc = json.loads(args.known_failures.read_text(encoding="utf-8"))
        known_failures = kf_doc.get("known_failures", {})

    with tempfile.TemporaryDirectory(prefix="wasmos-conformance-") as tmp:
        tmp_dir = pathlib.Path(tmp)
        store_dir = tmp_dir / "store"
        store_dir.mkdir(parents=True, exist_ok=True)

        image_arg, image_digest, extracted_manifests, overlay_digests = prepare_image(
            suite,
            args.image,
            args.allow_unpinned,
            tmp_dir,
            local_overrides,
            args.cache_dir.resolve(),
            skip_overlays=args.skip_overlays,
        )

        all_cases = list(suite.get("tests", [])) + expand_discovered_cases(
            suite, extracted_manifests
        )
        cases = [c for c in all_cases if fnmatch.fnmatch(c["id"], args.filter)]
        if not cases:
            print(f"ERROR: no conformance tests matched filter `{args.filter}`", file=sys.stderr)
            return 1

        submilli_home = tmp_dir / "submilli"
        proc_env = dict(os.environ)
        proc_env["SUBMILLI_HOME"] = str(submilli_home)
        if args.wasmos_cache_dir is not None:
            cache_path = args.wasmos_cache_dir.resolve()
            cache_path.mkdir(parents=True, exist_ok=True)
            proc_env["WASMOS_CACHE_DIR"] = str(cache_path)
        else:
            proc_env.pop("WASMOS_CACHE_DIR", None)
        proc_env.pop("WASMOS_NO_CACHE", None)

        # Warm up compiled-module disk cache once per shared binary (e.g. /bin/busybox,
        # /bin/bash + its DSOs) so parallel workers hit the cache instead of stampeding
        # Cranelift compilation in debug builds.
        warmup_cmds: list[list[str]] = []
        warmup_argv = suite.get("warmup_argv")
        if warmup_argv:
            warmup_cmds.append(list(warmup_argv))
        for extra_warmup in suite.get("warmup_argvs", []):
            if extra_warmup:
                warmup_cmds.append(list(extra_warmup))
        if warmup_cmds and args.jobs > 1:
            for cmd in warmup_cmds:
                subprocess.run(
                    [
                        str(wasmos_bin),
                        "--store-dir",
                        str(store_dir),
                        "run",
                        "--rm",
                        "--network",
                        "none",
                        "-m",
                        "256m",
                        image_arg,
                        *cmd,
                    ],
                    capture_output=True,
                    timeout=180,
                    check=False,
                    env=proc_env,
                )

        print(f"Conformance suite: {suite.get('name', suite_path.name)}")
        print(f"CLI binary:        {wasmos_bin}")
        print(f"Pinned test image: {image_digest}")
        for ov in overlay_digests:
            print(f"Overlay package:   {ov}")
        print(f"Running {len(cases)} tests (jobs={max(1, args.jobs)}) ...\n")

        results: list[CaseResult] = []
        jobs = max(1, args.jobs)
        if jobs == 1:
            for case in cases:
                results.append(
                    run_case(
                        case,
                        wasmos_bin,
                        image_arg,
                        store_dir,
                        args.timeout,
                        known_failures,
                        proc_env,
                    )
                )
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
                futs = [
                    pool.submit(
                        run_case,
                        case,
                        wasmos_bin,
                        image_arg,
                        store_dir,
                        args.timeout,
                        known_failures,
                        proc_env,
                    )
                    for case in cases
                ]
                for fut in futs:
                    results.append(fut.result())

    counts = {"PASS": 0, "FAIL": 0, "XFAIL": 0, "XPASS": 0}
    by_group: dict[str, dict[str, int]] = {}
    for r in results:
        counts[r.outcome] = counts.get(r.outcome, 0) + 1
        grp = r.test_id.split("/", 1)[0]
        g_counts = by_group.setdefault(grp, {"PASS": 0, "FAIL": 0, "XFAIL": 0, "XPASS": 0})
        g_counts[r.outcome] += 1
        if args.quiet_pass and r.outcome == "PASS":
            continue
        suffix = f"  ({r.detail})" if r.detail else ""
        print(f"[{r.outcome:5s}] {r.test_id:44s} {r.duration_s:5.2f}s{suffix}")

    print("\nBreakdown by area:")
    for grp in sorted(by_group):
        gc = by_group[grp]
        print(
            f"  {grp:16s}  pass={gc['PASS']:3d}  fail={gc['FAIL']:3d}  "
            f"xfail={gc['XFAIL']:3d}  xpass={gc['XPASS']:3d}"
        )

    print(
        f"\nSummary: {counts['PASS']} passed, {counts['FAIL']} failed, "
        f"{counts['XFAIL']} xfail, {counts['XPASS']} xpass"
    )

    if args.json_report is not None:
        args.json_report.parent.mkdir(parents=True, exist_ok=True)
        report = {
            "suite": suite.get("name", suite_path.name),
            "image_digest": image_digest,
            "overlays": overlay_digests,
            "wasmos_binary": str(wasmos_bin),
            "counts": counts,
            "by_area": by_group,
            "results": [
                {
                    "id": r.test_id,
                    "outcome": r.outcome,
                    "duration_s": round(r.duration_s, 4),
                    "exit_code": r.exit_code,
                    "expected_status": r.expected_status,
                    "detail": r.detail,
                }
                for r in results
            ],
        }
        args.json_report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if counts["FAIL"] > 0:
        return 1
    if args.strict_xpass and counts["XPASS"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
