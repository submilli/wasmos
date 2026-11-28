#!/usr/bin/env python3
"""WasmOS conformance test runner (plan issues M0-16 and M0-17).

Boots a pinned test image under the `wasmos` CLI binary, executes each guest
test program defined in a conformance suite manifest, compares stdout and exit
status against expectations, and tracks known failures (`known-failures.json`).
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

ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_SUITE = ROOT / "tests/conformance/suite.json"
DEFAULT_KNOWN_FAILURES = ROOT / "tests/conformance/known-failures.json"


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


def build_pinned_fixture_rootfs(image_cfg: dict, out_tar_gz: pathlib.Path) -> tuple[pathlib.Path, str]:
    manifest_path = (ROOT / image_cfg["manifest"]).resolve()
    fixtures_dir = manifest_path.parent
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    by_path = {entry["path"]: entry for entry in manifest.get("fixtures", [])}

    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        def add_dir(guest_dir: str) -> None:
            info = tarfile.TarInfo(guest_dir.lstrip("/"))
            info.type = tarfile.DIRTYPE
            info.mode = 0o755
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            tf.addfile(info)

        def add_bytes(guest_path: str, payload: bytes, mode: int) -> None:
            info = tarfile.TarInfo(guest_path.lstrip("/"))
            info.size = len(payload)
            info.mode = mode
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            tf.addfile(info, io.BytesIO(payload))

        def add_symlink(guest_path: str, target: str) -> None:
            info = tarfile.TarInfo(guest_path.lstrip("/"))
            info.type = tarfile.SYMTYPE
            info.linkname = target
            info.mode = 0o777
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            tf.addfile(info)

        for d in sorted(set(image_cfg.get("dirs", ["bin", "etc", "tmp", "usr", "usr/bin"]))):
            add_dir(d)

        abi_major = manifest.get("abi_major", 2)
        add_bytes("etc/wasmos-abi", f"{abi_major}\n".encode("ascii"), 0o644)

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

        for link in sorted(image_cfg.get("symlinks", []), key=lambda x: x["dest"]):
            add_symlink(link["dest"], link["target"])

    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, mtime=0) as gz:
        gz.write(tar_buf.getvalue())
    gz_bytes = gz_buf.getvalue()
    out_tar_gz.write_bytes(gz_bytes)
    digest = f"sha256:{hashlib.sha256(gz_bytes).hexdigest()}"
    return out_tar_gz, digest


def prepare_image(
    suite: dict,
    image_override: str | None,
    allow_unpinned: bool,
    tmp_dir: pathlib.Path,
) -> tuple[str, str]:
    if image_override is not None:
        p = pathlib.Path(image_override)
        if p.is_file():
            digest = f"sha256:{hashlib.sha256(p.read_bytes()).hexdigest()}"
            return str(p.resolve()), digest
        if "@sha256:" not in image_override and not allow_unpinned:
            raise SystemExit(
                f"OCI image `{image_override}` is not pinned by digest (@sha256:...); "
                "pass --allow-unpinned to override."
            )
        return image_override, image_override

    img_src = suite["image_source"]
    kind = img_src.get("kind")
    if kind == "fixture-rootfs":
        tar_path, digest = build_pinned_fixture_rootfs(img_src, tmp_dir / "conformance-rootfs.tar.gz")
        return str(tar_path), digest
    if kind == "oci":
        ref = img_src["reference"]
        if "@sha256:" not in ref and not allow_unpinned:
            raise SystemExit(
                f"Suite OCI image `{ref}` must be pinned with `@sha256:...`"
            )
        return ref, ref
    raise SystemExit(f"Unsupported image_source.kind: {kind!r}")


def parse_expected_file(path: pathlib.Path) -> tuple[str, int]:
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines(keepends=True)
    if not lines or not lines[-1].startswith("status "):
        raise ValueError(f"{path}: expected final line `status <N>`")
    status = int(lines[-1][len("status ") :].strip())
    stdout = "".join(lines[:-1])
    return stdout, status


def run_case(
    case: dict,
    wasmos_bin: pathlib.Path,
    image_arg: str,
    store_dir: pathlib.Path,
    default_timeout: float,
    known_failures: dict[str, dict],
) -> CaseResult:
    test_id = case["id"]
    argv = case["argv"]
    memory = case.get("memory", "256m")
    timeout = float(case.get("timeout", default_timeout))
    env_vars = case.get("env", ["PATH=/usr/bin:/bin", "HOME=/tmp"])
    stdin_data = case.get("stdin", "").encode("utf-8")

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
        "--network",
        "none",
        "-m",
        memory,
    ]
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
    if actual_stdout != exp_stdout:
        diff_parts.append(f"stdout={actual_stdout!r} (expected {exp_stdout!r})")
    if actual_stderr.strip():
        diff_parts.append(f"stderr={actual_stderr.strip()!r}")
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
        "--filter",
        default="*",
        help="Glob filter on test ids (e.g. `signals/*` or `busybox/*`).",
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
    args = parser.parse_args()

    wasmos_bin = resolve_wasmos_binary(args.wasmos)
    suite_path = args.suite.resolve()
    suite = json.loads(suite_path.read_text(encoding="utf-8"))

    known_failures: dict[str, dict] = {}
    if args.known_failures.is_file():
        kf_doc = json.loads(args.known_failures.read_text(encoding="utf-8"))
        known_failures = kf_doc.get("known_failures", {})

    cases = [c for c in suite.get("tests", []) if fnmatch.fnmatch(c["id"], args.filter)]
    if not cases:
        print(f"ERROR: no conformance tests matched filter `{args.filter}`", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="wasmos-conformance-") as tmp:
        tmp_dir = pathlib.Path(tmp)
        store_dir = tmp_dir / "store"
        store_dir.mkdir(parents=True, exist_ok=True)

        image_arg, image_digest = prepare_image(
            suite, args.image, args.allow_unpinned, tmp_dir
        )
        print(f"Conformance suite: {suite.get('name', suite_path.name)}")
        print(f"CLI binary:        {wasmos_bin}")
        print(f"Pinned test image: {image_digest}")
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
                    )
                    for case in cases
                ]
                for fut in futs:
                    results.append(fut.result())

    counts = {"PASS": 0, "FAIL": 0, "XFAIL": 0, "XPASS": 0}
    for r in results:
        counts[r.outcome] = counts.get(r.outcome, 0) + 1
        suffix = f"  ({r.detail})" if r.detail else ""
        print(f"[{r.outcome:5s}] {r.test_id:36s} {r.duration_s:5.2f}s{suffix}")

    print(
        f"\nSummary: {counts['PASS']} passed, {counts['FAIL']} failed, "
        f"{counts['XFAIL']} xfail, {counts['XPASS']} xpass"
    )

    if args.json_report is not None:
        args.json_report.parent.mkdir(parents=True, exist_ok=True)
        report = {
            "suite": suite.get("name", suite_path.name),
            "image_digest": image_digest,
            "wasmos_binary": str(wasmos_bin),
            "counts": counts,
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
