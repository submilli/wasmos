#!/usr/bin/env python3
"""Verify that every committed binary test fixture is recorded in manifest.json
with its SHA-256, toolchain digest, and valid ABI v2 `submilli.target` header
(for a `linux/riscv64` or `linux/aarch64` `.elf` fixture: an executable header of that
machine).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_FIXTURES_DIR = ROOT / "crates/kernel/tests/fixtures"
DEFAULT_MANIFEST = DEFAULT_FIXTURES_DIR / "manifest.json"
BINARY_SUFFIXES = {".wasm", ".so", ".elf"}
KNOWN_V2_FLAGS = (1 << 0) | (1 << 2) | (1 << 3)


def read_uleb128(data: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        if pos >= len(data) or shift >= 64:
            raise ValueError("truncated or overflowing ULEB128")
        b = data[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7


def parse_target_header_v2(data: bytes) -> tuple[int, int, int, int]:
    if data[:8] != b"\x00asm\x01\x00\x00\x00":
        raise ValueError("not a WebAssembly binary")
    pos = 8
    while pos < len(data):
        sec_id = data[pos]
        pos += 1
        sec_len, pos = read_uleb128(data, pos)
        sec_end = pos + sec_len
        if sec_end > len(data):
            raise ValueError("truncated Wasm section")
        if sec_id == 0:
            name_len, name_start = read_uleb128(data, pos)
            name_end = name_start + name_len
            if name_end <= sec_end and data[name_start:name_end] == b"submilli.target":
                payload = data[name_end:sec_end]
                if len(payload) != 16:
                    raise ValueError(f"submilli.target length {len(payload)} != 16")
                magic = payload[0:4]
                major, minor, profile = struct.unpack_from("<HHB", payload, 4)
                reserved = payload[9:12]
                (flags,) = struct.unpack_from("<I", payload, 12)
                if magic != b"smli":
                    raise ValueError(f"bad target magic {magic!r}")
                if reserved != b"\x00\x00\x00":
                    raise ValueError(f"non-zero reserved bytes {reserved!r}")
                if major != 2 or minor > 2 or profile != 0:
                    raise ValueError(
                        f"unsupported ABI header major={major} minor={minor} profile={profile}"
                    )
                if flags & ~KNOWN_V2_FLAGS:
                    raise ValueError(f"unknown ABI v2 flags: 0x{flags:x}")
                return major, minor, profile, flags
        pos = sec_end
    raise ValueError("missing submilli.target custom section")


# `e_machine` of the `.elf` fixtures under each directory.
ELF_MACHINES = {"rv64": (243, "EM_RISCV"), "aarch64": (183, "EM_AARCH64")}


def check_elf(rel: str, data: bytes) -> None:
    """A `.elf` fixture is a `linux/riscv64` or `linux/aarch64` executable, which the kernel
    translates into an ABI v2 module itself (docs/abi.md sections 16 and 18): it carries no
    target header to check. Its machine is the one its directory is for."""
    top = rel.split("/", 1)[0]
    if top not in ELF_MACHINES:
        raise ValueError(f"an ELF fixture outside {sorted(ELF_MACHINES)}")
    wanted, name = ELF_MACHINES[top]
    if data[:4] != b"\x7fELF":
        raise ValueError("not an ELF file")
    if len(data) < 20 or data[4] != 2 or data[5] != 1:
        raise ValueError("not a 64-bit little-endian ELF file")
    e_type, machine = struct.unpack_from("<HH", data, 16)
    if machine != wanted:
        raise ValueError(f"e_machine {machine} is not {name} ({wanted})")
    if e_type not in (2, 3):
        raise ValueError(f"e_type {e_type} is not an executable")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--manifest",
        type=pathlib.Path,
        default=DEFAULT_MANIFEST,
        help="Path to fixture manifest.json",
    )
    parser.add_argument(
        "--require-sha256-digest",
        action="store_true",
        help="Reject stand-in toolchain digests and require `sha256:...` digests (for M0-19).",
    )
    args = parser.parse_args()

    manifest_path = args.manifest.resolve()
    fixtures_dir = manifest_path.parent
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    errors: list[str] = []
    if manifest.get("schema_version") != 1:
        errors.append(f"unexpected schema_version: {manifest.get('schema_version')!r}")
    if manifest.get("abi_major") != 2:
        errors.append(f"unexpected manifest abi_major: {manifest.get('abi_major')!r}")

    toolchains = manifest.get("toolchains", {})
    if not isinstance(toolchains, dict) or not toolchains:
        errors.append("manifest.toolchains must be a non-empty object")

    entries = manifest.get("fixtures", [])
    if not isinstance(entries, list) or not entries:
        errors.append("manifest.fixtures must be a non-empty list")

    recorded_paths: set[str] = set()
    for entry in entries:
        rel = entry.get("path")
        if not isinstance(rel, str) or not rel:
            errors.append(f"fixture entry missing path: {entry!r}")
            continue
        if rel in recorded_paths:
            errors.append(f"duplicate manifest entry for {rel}")
            continue
        recorded_paths.add(rel)

        tc_key = entry.get("toolchain")
        tc_digest = entry.get("toolchain_digest")
        if not isinstance(tc_key, str) or tc_key not in toolchains:
            errors.append(f"{rel}: unknown toolchain key {tc_key!r}")
        if not isinstance(tc_digest, str) or not tc_digest.strip():
            errors.append(f"{rel}: missing non-empty toolchain_digest")
        elif tc_key in toolchains and toolchains[tc_key].get("digest") != tc_digest:
            errors.append(
                f"{rel}: toolchain_digest {tc_digest!r} != toolchains[{tc_key!r}].digest"
            )
        elif args.require_sha256_digest and not tc_digest.startswith("sha256:"):
            errors.append(f"{rel}: expected sha256:... toolchain_digest, got {tc_digest!r}")

        bin_path = fixtures_dir / rel
        if not bin_path.is_file():
            errors.append(f"{rel}: file does not exist at {bin_path}")
            continue
        data = bin_path.read_bytes()
        actual_sha = hashlib.sha256(data).hexdigest()
        if entry.get("sha256") != actual_sha:
            errors.append(
                f"{rel}: sha256 mismatch (manifest={entry.get('sha256')}, disk={actual_sha})"
            )
        if entry.get("size") != len(data):
            errors.append(
                f"{rel}: size mismatch (manifest={entry.get('size')}, disk={len(data)})"
            )
        if entry.get("abi_major") != 2:
            errors.append(f"{rel}: abi_major must be 2, got {entry.get('abi_major')!r}")
        try:
            if rel.endswith(".elf"):
                check_elf(rel, data)
            else:
                parse_target_header_v2(data)
        except ValueError as exc:
            errors.append(f"{rel}: invalid ABI v2 target header: {exc}")

        expected_rel = entry.get("expected")
        if expected_rel is not None and not (fixtures_dir / expected_rel).is_file():
            errors.append(f"{rel}: missing expected file {expected_rel}")

    disk_binaries = {
        p.relative_to(fixtures_dir).as_posix()
        for p in fixtures_dir.rglob("*")
        if p.is_file() and p.suffix in BINARY_SUFFIXES
    }
    untracked = sorted(disk_binaries - recorded_paths)
    for rel in untracked:
        errors.append(f"{rel}: committed binary fixture missing from manifest.json")

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(
        f"OK: {len(recorded_paths)} ABI v2 fixtures verified against {manifest_path.relative_to(ROOT)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
