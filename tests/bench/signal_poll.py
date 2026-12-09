#!/usr/bin/env python3
"""What the engine-safepoint signal poll costs real v2 programs.

The benchmark behind arch-plan M5-09. M0-20 put the loop poll of `docs/abi.md` §10.2 on the cold
slow path of Wasmtime's epoch check: every function of a module that has a
`__submilli_signal_poll` (exported, imported, or named) gets a cold block that calls it. Nothing
runs on the fast path, but the block can change how Cranelift allocates registers in the rest of
the function. This measures that, on the released v2 packages (`signal_poll/image.json`):

- `polled`: the packages as built, so the engine emits the poll blocks;
- `unpolled`: the same root with `__submilli_signal_poll` renamed, at the same length, in every
  module, so the engine finds no poll function and emits none. Imports and exports are renamed
  alike, so the programs still link; only signal delivery at safepoints is lost, which no
  workload needs.

The workloads are those of the first measurement (M0-20, `spikes/poll-gate-cost`): nine BusyBox
applets and six Python workloads (`signal_poll/workload.py`). Each is its own `wasmos run`, and a
run that does no work (the same command with the applet replaced by `true`, or Python with no
workload) is subtracted. A round runs both variants of a workload one after the other, so a busy
host slows them alike; every number is the best of `--runs`.

What is counted: retired user-mode instructions and cycles through `perf stat` on Linux, or
`/usr/bin/time -l` on macOS, where the host allows it; CPU time and wall time always.

    cargo build --release -p wasmos-cli
    python3 tests/bench/signal_poll.py --wasmos target/release/wasmos [--runs 3] [--json out.json]
"""

from __future__ import annotations

import argparse
import gzip
import io
import json
import os
import platform
import re
import resource
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/conformance"))
import runner  # noqa: E402

POLL = b"__submilli_signal_poll"
NO_POLL = b"__submilli_signal_noop"
VARIANTS = ["unpolled", "polled"]
TIMEOUT = 300

# Input data is generated inside the guest with BusyBox: reading a large file through a bind
# mount is slow (plan issue X-06).
GEN = {
    "none": "true",
    "n": "busybox seq 1 4000000 > /tmp/n",
    "big": "busybox seq 1 4000000 > /tmp/n; busybox cat /tmp/n /tmp/n /tmp/n > /tmp/big",
    "r": "busybox seq 1 700000 | busybox awk '{print ($1*7919)%1000003, \"k\" ($1*104729)%999983}' > /tmp/r",
}
B5 = "/tmp/big /tmp/big /tmp/big /tmp/big /tmp/big"
# workload -> (data it needs, applet command line)
BUSYBOX = {
    "sha256": ("big", "sha256sum " + B5),
    "gzip": ("n", "gzip -c /tmp/n"),
    "sort": ("r", "sort /tmp/r"),
    "sortn": ("r", "sort -n /tmp/r"),
    "awk": ("none", "awk 'BEGIN{for(i=0;i<1500000;i++){s+=i%7; t=t+length(i)}; print s,t}'"),
    "sh": ("none", "sh -c 'i=0; while [ $i -lt 1200000 ]; do i=$((i+1)); done'"),
    "grep": ("n", "grep -c '[0-9]*7[0-9]*31$' /tmp/n"),
    "sed": ("n", "sed 's/1\\(.\\)2/2\\11/g' /tmp/n"),
    "wc": ("big", "wc " + B5),
}
PYTHON = ["loops", "objects", "containers", "strings", "json", "regex"]


def build_roots(work: Path, cache: Path) -> dict[str, Path]:
    """The image as released, and the same image with every poll function renamed."""
    cfg = json.loads((ROOT / "tests/bench/signal_poll/image.json").read_text())
    polled = work / "polled.tar.gz"
    runner.build_pinned_fixture_rootfs(cfg, polled, {}, cache)
    out = io.BytesIO()
    renamed: list[str] = []
    with tarfile.open(polled, "r:gz") as src, tarfile.open(fileobj=out, mode="w") as dst:
        for member in src.getmembers():
            if not member.isfile():
                dst.addfile(member)
                continue
            f = src.extractfile(member)
            data = f.read() if f is not None else b""
            if data.startswith(b"\0asm") and POLL in data:
                data = data.replace(POLL, NO_POLL)
                renamed.append(member.name)
            dst.addfile(member, io.BytesIO(data))
    for need in ("bin/busybox", "lib/libc.so", "usr/bin/python3.13"):
        if not any(name == need or name.endswith("/" + need) for name in renamed):
            sys.exit(f"{need} has no {POLL.decode()}: the image is not what this benchmark expects")
    unpolled = work / "unpolled.tar.gz"
    with gzip.GzipFile(unpolled, "wb", mtime=0) as gz:
        gz.write(out.getvalue())
    print(f"renamed the poll function in {len(renamed)} modules", file=sys.stderr)
    return {"polled": polled, "unpolled": unpolled}


class Counter:
    """Runs a command and returns what it cost: instructions and cycles when the host counts
    them, CPU and wall seconds always."""

    def __init__(self) -> None:
        self.kind = "none"
        if sys.platform == "darwin":
            self.kind = "time"
        elif shutil.which("perf"):
            probe = subprocess.run(["perf", "stat", "-x,", "-e", "instructions:u,cycles:u", "true"],
                                   capture_output=True, text=True)
            if probe.returncode == 0 and self._perf(probe.stderr)[0] is not None:
                self.kind = "perf"

    @staticmethod
    def _perf(err: str) -> tuple[int | None, int | None]:
        found: dict[str, int] = {}
        for line in err.splitlines():
            parts = line.split(",")
            if len(parts) > 2 and parts[0].isdigit():
                found[parts[2].split(":")[0]] = int(parts[0])
        return found.get("instructions"), found.get("cycles")

    def measure(self, argv: list[str]) -> dict[str, float]:
        prefix = {"perf": ["perf", "stat", "-x,", "-e", "instructions:u,cycles:u", "--"],
                  "time": ["/usr/bin/time", "-l"]}.get(self.kind, [])
        start = time.perf_counter()
        proc = subprocess.Popen(prefix + argv, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        try:
            _, err = proc.communicate(timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            proc.kill()
            sys.exit(f"run exceeded {TIMEOUT} s: {' '.join(argv)}")
        wall = time.perf_counter() - start
        if proc.returncode != 0:
            sys.exit(f"run failed ({proc.returncode}): {' '.join(argv)}\n{err[-1500:]}")
        row = {"wall": wall}
        if self.kind == "perf":
            ins, cyc = self._perf(err)
            row.update(ins=float(ins or 0), cyc=float(cyc or 0))
        elif self.kind == "time":
            ins = re.search(r"(\d+)\s+instructions retired", err)
            cyc = re.search(r"(\d+)\s+cycles elapsed", err)
            row.update(ins=float(ins.group(1)) if ins else 0.0, cyc=float(cyc.group(1)) if cyc else 0.0)
        return row


def commands(wasmos: str, work: Path, image: Path) -> dict[str, list[str]]:
    """Every workload and every start-up baseline, as a command line."""
    base = [wasmos, "run", "--rm", "--store-dir", str(work / "store"), "--cache-dir", str(work / "cache"),
            "--network", "none", "-m", "2g", str(image)]
    cmds: dict[str, list[str]] = {}
    for data in GEN:
        cmds[f"busybox-startup-{data}"] = base + ["/bin/busybox", "sh", "-c", f"{GEN[data]}; exec busybox true"]
    for name, (data, applet) in BUSYBOX.items():
        cmds[f"busybox-{name}"] = base + ["/bin/busybox", "sh", "-c", f"{GEN[data]}; exec busybox {applet}"]
    py = base + ["-e", "PYTHONHOME=/usr", "/usr/bin/python3.13", "/root/workload.py"]
    cmds["python-startup"] = py + ["startup"]
    for name in PYTHON:
        cmds[f"python-{name}"] = py + [name]
    return cmds


def baseline(work: str) -> str:
    if work.startswith("busybox-"):
        return f"busybox-startup-{BUSYBOX[work[len('busybox-'):]][0]}"
    return "python-startup"


def cpu_seconds() -> float:
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


def run_all(wasmos: str, work: Path, roots: dict[str, Path], runs: int) -> dict[str, dict[str, dict[str, list[float]]]]:
    counter = Counter()
    print(f"counting with: {counter.kind}", file=sys.stderr)
    cmds = {v: commands(wasmos, work, roots[v]) for v in VARIANTS}
    for v in VARIANTS:  # compile every module once, into the disk cache
        counter.measure(cmds[v]["busybox-startup-none"])
        counter.measure(cmds[v]["python-startup"])
    res: dict[str, dict[str, dict[str, list[float]]]] = {v: {} for v in VARIANTS}
    for r in range(runs):
        for name in cmds[VARIANTS[0]]:
            for v in VARIANTS:
                before = cpu_seconds()
                row = counter.measure(cmds[v][name])
                row["cpu"] = cpu_seconds() - before
                for key, value in row.items():
                    res[v].setdefault(name, {}).setdefault(key, []).append(value)
        print(f"round {r + 1}/{runs} done", file=sys.stderr, flush=True)
    return res


def net(res: dict, variant: str, work: str, key: str) -> float:
    rows = res[variant]
    return min(rows[work][key]) - min(rows[baseline(work)][key])


def summarize(res: dict) -> dict[str, dict]:
    """Per workload and metric: the net amount for each variant and the polled overhead in %."""
    keys = [k for k in ("ins", "cyc", "cpu", "wall") if k in res["polled"]["python-startup"]
            and min(res["polled"]["python-startup"][k]) > 0]
    works = [w for w in res["polled"] if "startup" not in w]
    table: dict[str, dict] = {}
    for w in works:
        table[w] = {}
        for k in keys:
            base, polled = net(res, "unpolled", w, k), net(res, "polled", w, k)
            table[w][k] = {"unpolled": base, "polled": polled,
                           "overhead_pct": (polled / base - 1) * 100 if base > 0 else 0.0}
    return {"keys": keys, "workloads": table}


UNITS = {"ins": ("instructions", "billions", 1e9), "cyc": ("cycles", "billions", 1e9),
         "cpu": ("CPU time", "s", 1.0), "wall": ("wall time", "s", 1.0)}


def report(result: dict) -> str:
    summary = result["summary"]
    keys, table = summary["keys"], summary["workloads"]
    lines = [f"Host: {result['host']}; counted with {result['counter']}; best of {result['runs']}", ""]
    for k in keys:
        what, unit, scale = UNITS[k]
        lines += [f"**{what} ({unit})**, start-up subtracted; overhead of `polled` relative to `unpolled`", "",
                  "| workload | unpolled | polled | overhead |", "|---|---:|---:|---:|"]
        for w, row in table.items():
            cell = row[k]
            lines.append(f"| {w} | {cell['unpolled'] / scale:.2f} | {cell['polled'] / scale:.2f} "
                         f"| {cell['overhead_pct']:+.1f}% |")
        lines.append("")
    lines += ["**Summary** (mean of the per-workload overheads; worst is the largest)", "",
              "| metric | busybox, average | busybox, worst | Python, average | Python, worst |",
              "|---|---:|---:|---:|---:|"]
    for k in keys:
        cells = []
        for prefix in ("busybox-", "python-"):
            pcts = [row[k]["overhead_pct"] for w, row in table.items() if w.startswith(prefix)]
            cells += [f"{sum(pcts) / len(pcts):+.1f}%", f"{max(pcts):+.1f}%"]
        lines.append(f"| {UNITS[k][0]} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def host() -> str:
    cpu = platform.processor() or platform.machine()
    try:
        model = next(l.split(":", 1)[1].strip() for l in Path("/proc/cpuinfo").read_text().splitlines()
                     if l.startswith(("model name", "CPU part")))
        cpu = f"{platform.machine()}, {model}"
    except (OSError, StopIteration):
        pass
    return f"{platform.system()} {platform.machine()} ({cpu}), {os.cpu_count()} CPUs"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--wasmos", required=True)
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--json", type=Path)
    ap.add_argument("--cache-dir", type=Path, default=ROOT / "target/conformance-cache",
                    help="where pulled package overlays are kept")
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="signal-poll-") as tmp:
        work = Path(tmp)
        roots = build_roots(work, args.cache_dir)
        res = run_all(str(Path(args.wasmos).resolve()), work, roots, args.runs)
        counter = Counter().kind
    result = {"host": host(), "counter": counter, "runs": args.runs, "raw": res, "summary": summarize(res)}
    if args.json:
        args.json.write_text(json.dumps(result, indent=1) + "\n")
    print(report(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
