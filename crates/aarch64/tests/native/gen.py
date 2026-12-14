#!/usr/bin/env python3
"""Generates the native test vectors of `wasmos-aarch64` on an arm64 Mac.

    python3 crates/aarch64/tests/native/gen.py [--work DIR] [--scale F] [SUITE ...]

With no suite named, every registered suite is regenerated; a name may be a shell pattern
(`base_*`). For each suite this draws tests from its templates (`harness.py`), writes their
stubs as assembly, builds the runner (`runner.c`, `tramp.S`) with them, runs it, and leaves
`tests/vectors/<suite>.a64v` and an updated `tests/vectors/manifest.json`. Tests the
processor refused, which this crate's decoder accepted, are listed at the end: each is a
finding, and none is in a vector file.

`README.md` has the vector format and how to add a suite.
"""

import argparse
import fnmatch
import hashlib
import importlib
import json
import pathlib
import platform
import struct
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
CRATE = HERE.parent.parent
VECTORS = CRATE / "tests" / "vectors"
sys.path.insert(0, str(HERE))

import harness  # noqa: E402

FORMAT_VERSION = 1


def load_suites():
    for path in sorted(HERE.glob("suites_*.py")):
        importlib.import_module(path.stem)
    suites = {}
    for suite, name, count, ops, refused, function in harness.TEMPLATES:
        suites.setdefault(suite, []).append((name, count, ops, refused, function))
    return suites


def build_helper(target_dir):
    command = ["cargo", "build", "--quiet", "-p", "wasmos-aarch64", "--example", "a64_words"]
    env = None
    if target_dir:
        import os

        env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir))
    subprocess.run(command, cwd=CRATE, check=True, env=env)
    metadata = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--no-deps"], cwd=CRATE, check=True, capture_output=True, env=env
    )
    target = pathlib.Path(json.loads(metadata.stdout)["target_directory"])
    return target / "debug" / "examples" / "a64_words"


def run_suite(suite, templates, helper, work, scale):
    print(f"{suite}:")
    tests, owners = [], []
    for name, count, ops, refused, function in templates:
        count = max(1, round(count * scale))
        found = harness.collect(helper, suite, name, count, ops, refused, function, print)
        tests += found
        owners += [name] * len(found)

    base_seed = harness.seed_of(suite)
    header = b"A64V" + struct.pack("<IQI", FORMAT_VERSION, base_seed, len(tests))
    tests_in = work / f"{suite}.in"
    tests_in.write_bytes(header + b"".join(harness.input_record(test) for test in tests))

    lines = ["    .text", "    .globl _a64_stubs", "    .p2align 2", "_a64_stubs:"]
    for test in tests:
        lines += [f"    .inst 0x{word:08x}" for word in test.words]
        lines.append(f"    .inst 0x{harness.BR_X17:08x}")
    stubs = work / f"{suite}.S"
    stubs.write_text("\n".join(lines) + "\n")

    binary = work / f"{suite}.run"
    subprocess.run(
        ["cc", "-O1", "-Wall", "-o", str(binary), str(HERE / "runner.c"), str(HERE / "tramp.S"), str(stubs)], check=True
    )
    vectors = VECTORS / f"{suite}.a64v"
    report = work / f"{suite}.report"
    subprocess.run([str(binary), str(tests_in), str(vectors), str(report)], check=True)

    findings = []
    for line in report.read_text().splitlines():
        why, index, signal, *words = line.split()
        findings.append((suite, owners[int(index)], why, int(signal), words))
    return len(tests), findings


def selfcheck(work):
    """The runner's checksum of its state generator, which the Rust replay test repeats."""
    empty = work / "empty.S"
    empty.write_text("    .text\n    .globl _a64_stubs\n_a64_stubs:\n    .inst 0xd61f0220\n")
    binary = work / "selfcheck.run"
    subprocess.run(["cc", "-O1", "-o", str(binary), str(HERE / "runner.c"), str(HERE / "tramp.S"), str(empty)], check=True)
    return subprocess.run([str(binary), "--selfcheck"], check=True, capture_output=True, text=True).stdout.strip()


def write_manifest(counts, generator_checksum):
    path = VECTORS / "manifest.json"
    old = {}
    if path.exists():
        old = {entry["path"]: entry for entry in json.loads(path.read_text()).get("files", [])}
    files = []
    # The vector files, and the lists of refused words `legality.py` writes (four bytes a word).
    for vectors in sorted(list(VECTORS.glob("*.a64v")) + list(VECTORS.glob("*.a64w"))):
        data = vectors.read_bytes()
        words = len(data) // 4 if vectors.suffix == ".a64w" else None
        entry = {
            "path": vectors.name,
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "tests": words if words is not None else counts.get(vectors.stem, old.get(vectors.name, {}).get("tests", 0)),
        }
        files.append(entry)
    manifest = {
        "format": FORMAT_VERSION,
        "generator": "crates/aarch64/tests/native/gen.py",
        "state_generator_checksum": generator_checksum,
        "files": files,
    }
    path.write_text(json.dumps(manifest, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("suites", nargs="*", help="suites to regenerate (shell patterns); all by default")
    parser.add_argument("--list", action="store_true", help="list the suites and their templates")
    parser.add_argument("--work", type=pathlib.Path, help="directory for generated assembly and binaries")
    parser.add_argument("--scale", type=float, default=1.0, help="multiplies every template's count")
    parser.add_argument("--target-dir", type=pathlib.Path, help="CARGO_TARGET_DIR for building the decoder helper")
    args = parser.parse_args()

    suites = load_suites()
    if args.list:
        for suite, templates in suites.items():
            print(f"{suite}: " + ", ".join(f"{name} ({count})" for name, count, *_ in templates))
        return 0
    chosen = [
        suite for suite in suites if not args.suites or any(fnmatch.fnmatch(suite, pattern) for pattern in args.suites)
    ]
    if not chosen:
        sys.exit("no suite matches")
    if platform.machine() != "arm64" or platform.system() != "Darwin":
        sys.exit("the native oracle needs an arm64 Mac")

    work = args.work or pathlib.Path(tempfile.mkdtemp(prefix="a64-oracle-"))
    work.mkdir(parents=True, exist_ok=True)
    VECTORS.mkdir(exist_ok=True)
    helper = build_helper(args.target_dir)

    counts, findings = {}, []
    for suite in chosen:
        counts[suite], found = run_suite(suite, suites[suite], helper, work, args.scale)
        findings += found
    write_manifest(counts, selfcheck(work))

    total = sum((VECTORS / f"{suite}.a64v").stat().st_size for suite in chosen)
    print(f"{sum(counts.values())} tests in {len(chosen)} suites, {total} bytes")
    executed = [finding for finding in findings if finding[2] == "accepted"]
    findings = [finding for finding in findings if finding[2] != "accepted"]
    if executed:
        # Not a fault of the decoder by itself: the processor has features the crate does not.
        print(f"{len(executed)} words the decoder rejects were executed by the processor (signal 0), or got past")
        print("decoding and faulted (another signal); none is recorded:")
        groups = {}
        for suite, name, _, signal, words in executed:
            groups.setdefault((f"{suite}/{name}", signal), []).append(" ".join(words))
        for (where, signal), examples in groups.items():
            shown = ", ".join(examples[:12]) + (", ..." if len(examples) > 12 else "")
            print(f"  {where}: {len(examples)} (signal {signal}): {shown}")
    if findings:
        print(f"{len(findings)} tests were left out:")
        infos = harness.decode(helper, [int(word, 16) for *_, words in findings for word in words])
        ops = iter(info.op for info in infos)
        groups = {}
        for suite, name, why, signal, words in findings:
            decoded = [next(ops) for _ in words]
            key = (f"{suite}/{name}", f"{why} (signal {signal})" if signal else why, "+".join(decoded))
            groups.setdefault(key, []).append(" ".join(words))
        for (where, why, decoded), examples in groups.items():
            shown = ", ".join(examples[:8]) + (", ..." if len(examples) > 8 else "")
            print(f"  {where}: {len(examples)} {decoded} {why}: {shown}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
