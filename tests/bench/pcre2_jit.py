#!/usr/bin/env python3
"""PCRE2's JIT on the kernel's AArch64 interpreter and hot-region tier, against PCRE2's interpreter and native code.

The benchmark behind arch-plan M4-15 (migrated to AArch64 in SUB-2714). `pcre2-bench`, from
the `pcre2-tests` package, runs under wasmos on the root of `tests/conformance/suite-pcre2.json`:
the library is WebAssembly, and its JIT emits AArch64 code that the kernel runs on its
interpreter and hot-region tier (`docs/abi.md` §12.9). The same `bench.c`, taken from that
package, is then built natively against the same PCRE2 release and run on this machine, JIT
and all, for reference.

Each program runs `--runs` times; a case's time is the lowest of those runs. Under wasmos the
benchmark also reads `/proc/self/dyncall` (abi §12.7), so the table can give the AArch64
instructions each case ran, the share executed on the hot-region tier (`translated`), and the
rate they ran at once the cost of entering the code, measured by `gate-entry`, is taken out.

    python3 tests/bench/pcre2_jit.py --wasmos target/release/wasmos \\
        [--overlay pcre2=<tar.gz> --overlay pcre2-tests=<tar.gz>] [--no-native] [--json out.json]

Use a release build of wasmos, and an idle machine.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/conformance"))
import runner  # noqa: E402

SUITE = ROOT / "tests/conformance/suite-pcre2.json"
# The release the `pcre2` package is built from (wasmos-packages `packages/pcre2/pkg.toml`).
PCRE2_URL = "https://github.com/PCRE2Project/pcre2/releases/download/pcre2-10.49/pcre2-10.49.tar.gz"
PCRE2_SHA256 = "929f0b20e62879252a15886b06c89f1edef61a363cbd5826fb041080a5e557ae"
BENCH = "/usr/libexec/pcre2-tests/pcre2-bench"
BENCH_SOURCE = "usr/share/pcre2-tests/bench.c"


def parse(text: str) -> dict[tuple[str, str], dict[str, str]]:
    rows = {}
    for line in text.splitlines():
        if not line.startswith("case="):
            continue
        fields = dict(item.split("=", 1) for item in line.split())
        rows[(fields["case"], fields["mode"])] = fields
    return rows


def best_of(outputs: list[str]) -> dict[tuple[str, str], dict[str, str]]:
    """The fastest run of each case; the counts are the same in every run."""
    best: dict[tuple[str, str], dict[str, str]] = {}
    for out in outputs:
        for key, row in parse(out).items():
            if key not in best or float(row["ns"]) < float(best[key]["ns"]):
                best[key] = row
    return best


def run_guest(wasmos: pathlib.Path, overrides: dict, cache: pathlib.Path, seconds: float, runs: int, tmp: pathlib.Path):
    suite = runner.load_suite(SUITE)
    root, _, _, overlays = runner.build_pinned_fixture_rootfs(suite["image_source"], tmp / "root.tar.gz", overrides, cache)
    outputs = []
    for i in range(runs):
        cmd = [str(wasmos), "--store-dir", str(tmp / "store"), "run", "--network", "none", "-m", "512m",
               str(root), BENCH, "--seconds", str(seconds)]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise SystemExit(f"pcre2-bench under wasmos failed ({proc.returncode}):\n{proc.stderr}")
        print(f"  wasmos run {i + 1}/{runs} done", file=sys.stderr)
        outputs.append(proc.stdout)
    return outputs, overlays, root


def bench_source(root: pathlib.Path, dest: pathlib.Path) -> pathlib.Path:
    with tarfile.open(root, "r:gz") as tf:
        member = tf.getmember(BENCH_SOURCE)
        data = tf.extractfile(member)
        if data is None:
            raise SystemExit(f"{BENCH_SOURCE} is not a file in the root")
        dest.write_bytes(data.read())
    return dest


def build_native(cache: pathlib.Path, source: pathlib.Path, tmp: pathlib.Path) -> pathlib.Path:
    cache.mkdir(parents=True, exist_ok=True)
    archive = cache / "pcre2-10.49.tar.gz"
    if not archive.is_file() or hashlib.sha256(archive.read_bytes()).hexdigest() != PCRE2_SHA256:
        print(f"  fetching {PCRE2_URL}", file=sys.stderr)
        with urllib.request.urlopen(PCRE2_URL, timeout=120) as resp:
            archive.write_bytes(resp.read())
    if hashlib.sha256(archive.read_bytes()).hexdigest() != PCRE2_SHA256:
        raise SystemExit(f"{archive}: wrong sha256")
    src = tmp / "pcre2-native"
    src.mkdir()
    subprocess.run(["tar", "-xzf", str(archive), "-C", str(src)], check=True)
    tree = next(src.iterdir())
    print("  building PCRE2 natively", file=sys.stderr)
    subprocess.run(["sh", "./configure", "--enable-jit", "--disable-shared", "--enable-static", "CFLAGS=-O2"],
                   cwd=tree, check=True, capture_output=True)
    subprocess.run(["make", f"-j{os.cpu_count() or 4}", "libpcre2-8.la"], cwd=tree, check=True, capture_output=True)
    exe = tmp / "pcre2-bench-native"
    cc = os.environ.get("CC", "cc")
    subprocess.run([cc, "-O2", f"-I{tree / 'src'}", str(source), str(tree / ".libs/libpcre2-8.a"), "-o", str(exe)], check=True)
    return exe


def ms(ns: float) -> str:
    return f"{ns / 1e6:.3f}" if ns < 1e7 else f"{ns / 1e6:.1f}"


def report(guest: dict, native: dict | None) -> str:
    out = []
    gate_mode = "aarch64" if ("gate-entry", "aarch64") in guest else "rv64"
    isa = "AArch64" if gate_mode == "aarch64" else "RV64"
    entry = guest.get(("gate-entry", gate_mode))
    entry_ns = float(entry["ns"]) / float(entry["calls"]) if entry else 0.0
    out.append(f"Gate primitives (wasmos, {isa} code the benchmark writes itself):\n")
    out.append(f"| Case | Per | Time | {isa} instructions | Translated |")
    out.append("|---|---|---:|---:|---:|")
    for name, per in (("gate-entry", "call"), ("gate-loop", "call"), ("gate-callout", "call out")):
        row = guest.get((name, gate_mode))
        if row is None:
            continue
        calls = float(row["calls"])
        n = float(row["callouts"]) if name == "gate-callout" else calls
        instr = float(row["instructions"])
        trans = float(row.get("translated", 0))
        pct = f"{trans / instr * 100:.0f}%" if instr > 0 else "–"
        out.append(f"| {name} | {per} | {float(row['ns']) / n:,.1f} ns | {instr / n:,.0f} | {pct} |")
    loop = guest.get(("gate-loop", gate_mode))
    if loop:
        rate = float(loop["instructions"]) / (float(loop["ns"]) - entry_ns) * 1e3
        out.append(f"\n{isa} tier on a two-instruction loop: {rate:,.0f} M instructions/s.\n")

    cases = [c for (c, m) in guest if m == "jit"]
    head = f"| Case | wasmos JIT ms | wasmos interp ms | JIT ÷ interp | {isa} instr | tier % | entries | M instr/s |"
    sep = "|---|---:|---:|---:|---:|---:|---:|---:|"
    if native:
        head += " native JIT ms | native interp ms | wasmos JIT ÷ native JIT |"
        sep += "---:|---:|---:|"
    out += ["Per rep (a 1 MiB scan for the patterns, 1000 calls for `tiny-*`, one match with 1000 callouts, eight compiles):\n", head, sep]
    for case in cases:
        jit, interp = guest[(case, "jit")], guest.get((case, "interp"))
        jit_ns = float(jit["ns"])
        interp_ns = float(interp["ns"]) if interp else float("nan")
        instr = float(jit.get("instructions", 0))
        trans = float(jit.get("translated", 0))
        pct = f"{trans / instr * 100:.0f}%" if instr > 0 else "–"
        entries = float(jit.get("entries", 0))
        busy = jit_ns - entries * entry_ns
        rate = f"{instr / busy * 1e3:,.0f}" if instr > 0 and busy > 0 else "–"
        line = (f"| {case} | {ms(jit_ns)} | {ms(interp_ns)} | {jit_ns / interp_ns:.2f} | {instr:,.0f} | "
                f"{pct} | {entries:,.0f} | {rate} |")
        if native:
            nj, ni = native.get((case, "jit")), native.get((case, "interp"))
            nj_ns = float(nj["ns"]) if nj else float("nan")
            ni_ns = float(ni["ns"]) if ni else float("nan")
            line += f" {ms(nj_ns)} | {ms(ni_ns)} | {jit_ns / nj_ns:,.0f} |"
        out.append(line)
    out.append(f"\nM instr/s takes out {entry_ns:,.0f} ns per entry (`gate-entry`); the rest of the time "
               "includes the WebAssembly side of `pcre2_match`.")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--wasmos", type=pathlib.Path, default=None)
    ap.add_argument("--overlay", action="append", default=[], help="name=path of a local package tarball")
    ap.add_argument("--cache-dir", type=pathlib.Path, default=ROOT / "target/conformance-cache")
    ap.add_argument("--seconds", type=float, default=1.0, help="minimum time per case and mode")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--no-native", action="store_true", help="skip the native reference")
    ap.add_argument("--json", type=pathlib.Path, default=None, help="write the raw rows here")
    args = ap.parse_args()

    wasmos = runner.resolve_wasmos_binary(args.wasmos)
    overrides = runner.parse_overlay_overrides(args.overlay)
    with tempfile.TemporaryDirectory(prefix="wasmos-bench-") as tmp_name:
        tmp = pathlib.Path(tmp_name)
        (tmp / "store").mkdir()
        outputs, overlays, root = run_guest(wasmos, overrides, args.cache_dir.resolve(), args.seconds, args.runs, tmp)
        guest = best_of(outputs)
        native = None
        native_outputs: list[str] = []
        if not args.no_native:
            exe = build_native(args.cache_dir.resolve() / "bench", bench_source(root, tmp / "bench.c"), tmp)
            for i in range(args.runs):
                proc = subprocess.run([str(exe), "--seconds", str(args.seconds)], capture_output=True, text=True, check=True)
                print(f"  native run {i + 1}/{args.runs} done", file=sys.stderr)
                native_outputs.append(proc.stdout)
            native = best_of(native_outputs)

    print(f"wasmos: {wasmos}")
    for line in overlays:
        print(f"overlay: {line}")
    first = outputs[0].splitlines()[0] if outputs and outputs[0] else ""
    print(f"guest: {first}")
    if native_outputs:
        print(f"native: {native_outputs[0].splitlines()[0]}")
    print()
    print(report(guest, native))
    if args.json:
        rows = {"guest": [dict(r) for r in guest.values()], "native": [dict(r) for r in (native or {}).values()]}
        args.json.write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
