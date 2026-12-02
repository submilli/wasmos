#!/usr/bin/env python3
"""Rebuild committed C and WAT test fixtures with a pinned ABI v2 toolchain and update manifest.json."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
FIXTURES_DIR = ROOT / "crates/kernel/tests/fixtures"
MANIFEST_PATH = FIXTURES_DIR / "manifest.json"


def find_tool(toolchain_dir: pathlib.Path, candidates: list[str]) -> pathlib.Path:
    for rel in candidates:
        p = toolchain_dir / rel
        if p.is_file():
            return p
    raise SystemExit(
        f"Could not locate any of {candidates} under {toolchain_dir}"
    )


def build_c_fixture(
    cc: pathlib.Path,
    postlink: pathlib.Path,
    src: pathlib.Path,
    out_wasm: pathlib.Path,
    extra_cflags: list[str],
) -> None:
    if cc.name.startswith("wasm64-submilli-linux-musl-"):
        # The ABI v2 compiler wrapper invokes `wasmos-postlink` automatically.
        cmd_cc = [
            str(cc),
            "-static",
            "-O2",
            "-pthread",
            *extra_cflags,
            str(src),
            "-o",
            str(out_wasm),
        ]
        subprocess.run(cmd_cc, check=True)
        return

    raw_wasm = out_wasm.with_suffix(".raw.wasm")
    cmd_cc = [
        str(cc),
        "--target=wasm64-submilli-linux-musl",
        "-static",
        "-O2",
        "-pthread",
        *extra_cflags,
        str(src),
        "-o",
        str(raw_wasm),
    ]
    subprocess.run(cmd_cc, check=True)
    subprocess.run([str(postlink), str(raw_wasm), "-o", str(out_wasm)], check=True)
    raw_wasm.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--toolchain-dir",
        type=pathlib.Path,
        required=True,
        help="Root directory of the extracted ABI v2 toolchain.",
    )
    parser.add_argument(
        "--toolchain-digest",
        required=True,
        help="Digest identifying the toolchain artifact (e.g. sha256:...).",
    )
    parser.add_argument(
        "--toolchain-label",
        default=None,
        help="Key under manifest.toolchains (defaults to release-<date>).",
    )
    parser.add_argument(
        "--busybox-wasm",
        type=pathlib.Path,
        default=None,
        help="Optional rebuilt ABI v2 busybox binary to install as dyncall/busybox-v2.wasm.",
    )
    parser.add_argument(
        "--skip-protocol",
        action="store_true",
        help="Skip rebuilding WAT protocol fixtures (requires `wasm-tools`).",
    )
    args = parser.parse_args()

    tc_dir = args.toolchain_dir.resolve()
    cc = find_tool(
        tc_dir,
        [
            "bin/wasm64-submilli-linux-musl-clang",
            "bin/clang",
        ],
    )
    postlink = find_tool(tc_dir, ["bin/wasmos-postlink", "bin/postlink"])

    label = args.toolchain_label or f"release-{dt.date.today().isoformat()}"
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    manifest.setdefault("toolchains", {})[label] = {
        "digest": args.toolchain_digest,
        "status": "pipeline",
        "built_on": dt.date.today().isoformat(),
        "notes": "Built via scripts/rebuild-fixtures.py.",
    }

    rebuilt_paths: set[str] = set()
    has_protocol = False
    for entry in manifest["fixtures"]:
        rel = entry["path"]
        out_path = FIXTURES_DIR / rel
        if rel == "dyncall/busybox-v2.wasm":
            if args.busybox_wasm is not None:
                out_path.write_bytes(args.busybox_wasm.read_bytes())
                rebuilt_paths.add(rel)
            continue

        if rel.endswith(".elf"):
            # linux/riscv64 executables are built by rv64/build.sh, not by this toolchain.
            continue
        src_rel = entry.get("source")
        if not isinstance(src_rel, str):
            continue
        if src_rel.startswith("protocol/") and src_rel.endswith(".wat"):
            has_protocol = True
            continue
        if not src_rel.endswith(".c"):
            continue
        src_path = FIXTURES_DIR / src_rel
        extra_cflags: list[str] = []
        if src_rel.startswith("signals/"):
            extra_cflags.append(f"-I{FIXTURES_DIR / 'signals'}")
        print(f"Building {rel} from {src_rel} ...")
        build_c_fixture(cc, postlink, src_path, out_path, extra_cflags)
        rebuilt_paths.add(rel)

    if has_protocol and not args.skip_protocol:
        print("Rebuilding postlink protocol WAT fixtures ...")
        subprocess.run(
            [
                sys.executable,
                str(FIXTURES_DIR / "protocol/build_protocol_fixtures.py"),
                "--postlink",
                str(postlink),
            ],
            check=True,
        )
        for entry in manifest["fixtures"]:
            rel = entry["path"]
            if rel.startswith("protocol/") and rel.endswith(".wasm"):
                rebuilt_paths.add(rel)

    for entry in manifest["fixtures"]:
        rel = entry["path"]
        if rel not in rebuilt_paths:
            continue
        data = (FIXTURES_DIR / rel).read_bytes()
        entry["sha256"] = hashlib.sha256(data).hexdigest()
        entry["size"] = len(data)
        entry["toolchain"] = label
        entry["toolchain_digest"] = args.toolchain_digest

    # Drop toolchain entries no longer referenced by any fixture.
    used_toolchains = {e["toolchain"] for e in manifest["fixtures"]}
    manifest["toolchains"] = {
        k: v for k, v in manifest["toolchains"].items() if k in used_toolchains
    }

    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    subprocess.run(
        [sys.executable, str(ROOT / "scripts/check-fixtures.py"), "--require-sha256-digest"],
        check=True,
    )
    print(f"Rebuilt {len(rebuilt_paths)} fixtures under toolchain {label} ({args.toolchain_digest})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
