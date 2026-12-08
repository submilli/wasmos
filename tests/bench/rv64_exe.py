#!/usr/bin/env python3
"""RISC-V executables against the same program built for wasm64, and natively.

The benchmark behind arch-plan M4-21. `tests/bench/rv64/bench.c` is built as a static
`linux/riscv64` executable, which the kernel translates ahead of time (`docs/abi.md` §16), and
as a wasm64 module (`tests/bench/rv64/build.sh`; both binaries are committed). For each it
records:

- what it costs to get machine code: the translator's analysis, the compile (which, for the
  executable, includes lowering each function to Cranelift IR), CPU time and peak memory of
  that, and the size of the input's code and of the compiled module
  (`cargo run --release -p wasmos-vm --example compile_time`);
- the start-up of `wasmos run` with the compiled module in the disk cache;
- the run time of each case, measured inside the program, so start-up is not in it: compute
  (`sha256`, `nbody`, `matmul`), calls (`fib`, `indirect`, `sort`) and `threads` (create and
  join 2,000 threads, one at a time).

The program is also built with the host's `cc` and run natively, for reference. Every number is
the best of `--runs`.

    cargo build --release -p wasmos-cli -p wasmos-vm --example compile_time
    python3 tests/bench/rv64_exe.py --wasmos target/release/wasmos \\
        --compile-time target/release/examples/compile_time [--runs 5] [--json out.json]

Use release builds and an idle machine.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BENCH_DIR = ROOT / "tests/bench/rv64"
BUILDS = {"rv64": "bench.elf", "wasm64": "bench.wasm"}
MODES = ["compute", "calls", "threads"]
THREADS = 2000


def elf_code_bytes(data: bytes) -> int:
    """Bytes in the executable sections of a 64-bit little-endian ELF file."""
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum = struct.unpack_from("<HH", data, 0x3A)
    total = 0
    for i in range(shnum):
        base = shoff + i * shentsize
        flags, = struct.unpack_from("<Q", data, base + 8)
        size, = struct.unpack_from("<Q", data, base + 32)
        sh_type, = struct.unpack_from("<I", data, base + 4)
        if flags & 0x4 and sh_type != 8:  # SHF_EXECINSTR, not SHT_NOBITS
            total += size
    return total


def wasm_code_bytes(data: bytes) -> int:
    """Bytes of the code section of a WebAssembly module."""
    pos = 8
    while pos < len(data):
        section = data[pos]
        pos += 1
        size = shift = 0
        while True:
            byte = data[pos]
            pos += 1
            size |= (byte & 0x7F) << shift
            shift += 7
            if not byte & 0x80:
                break
        if section == 10:
            return size
        pos += size
    return 0


def run_measured(argv: list[str]) -> tuple[str, float, float, int]:
    """Runs `argv`; returns its output (stderr included), wall seconds, CPU seconds and peak
    RSS in bytes. Exit status 2 is the program's usage message, which a start-up run asks for."""
    start = time.perf_counter()
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    assert proc.stdout is not None
    out = proc.stdout.read()
    _, status, usage = os.wait4(proc.pid, 0)
    wall = time.perf_counter() - start
    code = os.waitstatus_to_exitcode(status)
    if code not in (0, 2):
        sys.exit(f"{' '.join(argv)} failed ({code}):\n{out.decode()}")
    # ru_maxrss is bytes on macOS and KiB on Linux.
    rss = usage.ru_maxrss if sys.platform == "darwin" else usage.ru_maxrss * 1024
    return out.decode(), wall, usage.ru_utime + usage.ru_stime, rss


def fields(line: str) -> dict[str, str]:
    return dict(item.split("=", 1) for item in line.split() if "=" in item)


def cases(text: str) -> dict[str, dict[str, str]]:
    return {f["case"]: f for f in map(fields, text.splitlines()) if "case" in f}


def best_cases(outputs: list[str]) -> dict[str, dict[str, int | str]]:
    best: dict[str, dict[str, int | str]] = {}
    for out in outputs:
        for name, row in cases(out).items():
            ns = int(row["ns"])
            if name not in best or ns < int(best[name]["ns"]):
                best[name] = {"ns": ns, "check": row["check"]}
    return best


def compile_costs(tool: str, runs: int) -> dict[str, dict[str, float]]:
    rows: dict[str, list[dict[str, float]]] = {build: [] for build in BUILDS}
    for _ in range(runs):
        for build, name in BUILDS.items():
            out, wall, cpu, rss = run_measured([tool, str(BENCH_DIR / name)])
            line = next(l for l in out.splitlines() if l.startswith("analyse_ns="))
            row = {k: float(v) for k, v in fields(line).items()}
            rows[build].append({**row, "cpu_s": cpu, "rss": rss, "wall_s": wall})
    return {
        build: {
            "analyse_ms": min(r["analyse_ns"] for r in rs) / 1e6,
            "compile_ms": min(r["compile_ns"] for r in rs) / 1e6,
            "process_cpu_ms": min(r["cpu_s"] for r in rs) * 1e3,
            "peak_rss_mib": max(r["rss"] for r in rs) / 2**20,
            "compiled_bytes": rs[0]["compiled_bytes"],
        }
        for build, rs in rows.items()
    }


def run_all(wasmos: str, cc: str | None, work: Path, runs: int) -> tuple[dict[str, dict], dict]:
    """Start-up and cases under wasmos, and the cases natively. Each round runs every build
    once, one after another, so that a busy host slows them alike."""
    root = work / "root"
    (root / "bin").mkdir(parents=True)
    for name in BUILDS.values():
        (root / "bin" / name).write_bytes((BENCH_DIR / name).read_bytes())
        (root / "bin" / name).chmod(0o755)
    image = work / "root.tar"
    with tarfile.open(image, "w") as tar:
        tar.add(root / "bin", arcname="bin")
    base = [wasmos, "run", "--rm", "--store-dir", str(work / "store"), "--cache-dir", str(work / "cache"),
            "--network", "none", str(image)]
    cmds = {build: base + [f"/bin/{name}"] for build, name in BUILDS.items()}
    if cc:
        exe = work / "bench-native"
        subprocess.run([cc, "-O2", "-ffp-contract=off", "-o", str(exe), str(BENCH_DIR / "bench.c"), "-lpthread"],
                       check=True)
        cmds["native"] = [str(exe)]
    results: dict[str, dict] = {}
    for build in BUILDS:
        # The first run compiles and fills the disk cache; with no mode the program exits at once.
        _, cold, cold_cpu, cold_rss = run_measured(cmds[build])
        results[build] = {"cold_start_ms": cold * 1e3, "cold_start_cpu_ms": cold_cpu * 1e3,
                          "cold_start_rss_mib": cold_rss / 2**20}
    warm: dict[str, list] = {build: [] for build in BUILDS}
    outputs: dict[str, list[str]] = {build: [] for build in cmds}
    for _ in range(runs):
        for build in BUILDS:
            warm[build].append(run_measured(cmds[build]))
        for mode in MODES:
            for build, cmd in cmds.items():
                outputs[build].append(run_measured(cmd + [mode])[0])
    for build in BUILDS:
        results[build]["warm_start_ms"] = min(w[1] for w in warm[build]) * 1e3
        results[build]["warm_start_rss_mib"] = max(w[3] for w in warm[build]) / 2**20
        results[build]["cases"] = best_cases(outputs[build])
    return results, {"cases": best_cases(outputs["native"])} if cc else {}


def ms(ns: int | str) -> str:
    return f"{int(ns) / 1e6:.0f}"


def report(result: dict) -> str:
    lines = [f"Host: {result['host']}", ""]
    lines += ["| | rv64 | wasm64 |", "|---|---:|---:|"]
    comp, runs = result["compile"], result["run"]
    rows = [
        ("code in the input (KiB)", lambda b: f"{result['code_bytes'][b] / 1024:.0f}"),
        ("analyse (ms)", lambda b: f"{comp[b]['analyse_ms']:.1f}"),
        ("compile (ms)", lambda b: f"{comp[b]['compile_ms']:.1f}"),
        ("CPU of both, whole process (ms)", lambda b: f"{comp[b]['process_cpu_ms']:.0f}"),
        ("peak memory, whole process (MiB)", lambda b: f"{comp[b]['peak_rss_mib']:.0f}"),
        ("compiled module (KiB)", lambda b: f"{comp[b]['compiled_bytes'] / 1024:.0f}"),
        ("`wasmos run`, cold cache (ms)", lambda b: f"{runs[b]['cold_start_ms']:.0f}"),
        ("`wasmos run`, warm cache (ms)", lambda b: f"{runs[b]['warm_start_ms']:.0f}"),
    ]
    for label, cell in rows:
        lines.append(f"| {label} | {cell('rv64')} | {cell('wasm64')} |")
    lines += ["", "| case | native (ms) | wasm64 (ms) | rv64 (ms) | rv64 / wasm64 | rv64 / native |",
              "|---|---:|---:|---:|---:|---:|"]
    nat = result.get("native", {}).get("cases", {})
    for name in runs["rv64"]["cases"]:
        r, w = runs["rv64"]["cases"][name], runs["wasm64"]["cases"].get(name)
        n = nat.get(name)
        checks = {r["check"], w["check"] if w else r["check"], n["check"] if n else r["check"]}
        flag = "" if len(checks) == 1 else " (results differ)"
        ratio_w = f"{int(r['ns']) / int(w['ns']):.2f}" if w else "-"
        ratio_n = f"{int(r['ns']) / int(n['ns']):.2f}" if n else "-"
        lines.append(f"| {name}{flag} | {ms(n['ns']) if n else '-'} | {ms(w['ns']) if w else '-'} | {ms(r['ns'])} "
                     f"| {ratio_w} | {ratio_n} |")
    per = {b: int(runs[b]["cases"]["threads"]["ns"]) / THREADS / 1e3 for b in BUILDS}
    lines += ["", f"One thread created and joined: rv64 {per['rv64']:.1f} µs, wasm64 {per['wasm64']:.1f} µs"
              + (f", native {int(nat['threads']['ns']) / THREADS / 1e3:.1f} µs" if "threads" in nat else "")]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--wasmos", required=True)
    parser.add_argument("--compile-time", required=True, help="the compile_time example of wasmos-vm")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--cc", default="cc")
    parser.add_argument("--no-native", action="store_true")
    parser.add_argument("--json")
    args = parser.parse_args()

    result: dict = {"host": f"{platform.system()} {platform.machine()}", "runs": args.runs}
    result["code_bytes"] = {
        "rv64": elf_code_bytes((BENCH_DIR / BUILDS["rv64"]).read_bytes()),
        "wasm64": wasm_code_bytes((BENCH_DIR / BUILDS["wasm64"]).read_bytes()),
    }
    result["compile"] = compile_costs(args.compile_time, args.runs)
    with tempfile.TemporaryDirectory() as tmp:
        cc = None if args.no_native else args.cc
        result["run"], result["native"] = run_all(os.path.abspath(args.wasmos), cc, Path(tmp), args.runs)
    print(report(result))
    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
