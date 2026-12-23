#!/usr/bin/env python3
"""AArch64 executables against native code and against the same program built for wasm64.

The measurement of SUB-2734, phase 1: what `linux/aarch64` programs cost under the kernel's
translator (`docs/arch.md` §8.15) and what the code they generate costs on the interpreter
and the tier of regions (§8.16). Four programs, in `tests/bench/aarch64/` (see its README):

- `aarch64/bench.c`, built twice for AArch64 and for wasm64:
  as a compiler builds it, which vectorises its loops, and without vectorisation, where
  native, wasm64 and AArch64 run the same scalar code. Two ratios come out of that build:
  wasm64 over native is what the sandbox costs any code the engine runs, and AArch64 over
  wasm64 is what translation adds.
- `extra.c`: Advanced SIMD written as such, and an interpreter's dispatch.
- `gobench/`: a Go program, built here with `--go` (the workflow does; it is 2.5 MB). The
  kernel gives a guest one processor, so the native run has `GOMAXPROCS=1`.
- `jit.c`: generated code. What a region costs to translate and to publish, and what an
  instruction and a call cost interpreted, translated and native.

On an arm64 host every AArch64 program is also run as machine code made of its own
instructions, which is what the kernel does there unless `WASMOS_A64_NATIVE=0` (§8.17):
the columns "own code". The other columns of the translator are run with that.

Native is the same ELF file where the host can run it (Linux on arm64) and the source built
with `--cc` and `--go` elsewhere, which cannot run the generated-code program. Every number
is the best of `--runs`, except the vectorised build's `compute` under the translator, which
takes minutes and runs once.

    cargo build --release -p wasmos-cli -p wasmos-vm --example compile_time
    python3 tests/bench/aarch64_exe.py --wasmos target/release/wasmos \\
        --compile-time target/release/examples/compile_time [--go go] [--runs 3] [--json out.json]

Use release builds and an idle machine.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shlex
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BENCH = ROOT / "tests/bench/aarch64"
LOADER = ROOT / "crates/kernel/tests/fixtures/aarch64/alpine/ld-musl-aarch64.elf"
NOVEC = ["-fno-vectorize", "-fno-slp-vectorize"]
# The calls `fib(38)` makes, and the iterations of `indirect` (`bench.c`).
CALLS = {"fib": 126491971, "indirect": 160000000, "go-fib": 126491971, "go-iface": 160000000}
# Counts for the generated-code program with the tier off: the interpreter is slower.
INTERPRETED = {"steady": "20000000", "branches": "1000000"}
TIER_ENV = "WASMOS_RV64_TIER"
OWN_ENV = "WASMOS_A64_NATIVE"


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


def host_is_arm64() -> bool:
    return platform.machine() in ("aarch64", "arm64")


def same_elf_runs() -> bool:
    return platform.system() == "Linux" and platform.machine() in ("aarch64", "arm64")


class Bench:
    """Runs every program in every way and keeps the best time of each case."""

    def __init__(self, wasmos: str, work: Path, go_elf: Path | None):
        self.work = work
        self.best: dict[str, dict[str, dict]] = {}
        root = work / "root"
        (root / "bin").mkdir(parents=True)
        (root / "lib").mkdir()
        files = {"bench.elf": BENCH, "bench-novec.elf": BENCH, "extra.elf": BENCH, "jit.elf": BENCH,
                 "bench.wasm": BENCH, "bench-novec.wasm": BENCH}
        for name, where in files.items():
            self.install(where / name, root / "bin" / name)
        if go_elf:
            self.install(go_elf, root / "bin/gobench")
        self.install(LOADER, root / "lib/ld-musl-aarch64.so.1")
        (root / "lib/libc.musl-aarch64.so.1").symlink_to("ld-musl-aarch64.so.1")
        image = work / "root.tar"
        with tarfile.open(image, "w") as tar:
            tar.add(root / "bin", arcname="bin")
            tar.add(root / "lib", arcname="lib")
        self.guest = [wasmos, "run", "--rm", "--store-dir", str(work / "store"), "--cache-dir", str(work / "cache"),
                      "--network", "none", str(image)]
        self.root = root

    @staticmethod
    def install(src: Path, dst: Path) -> None:
        dst.write_bytes(src.read_bytes())
        dst.chmod(0o755)

    def run(self, column: str, argv: list[str], env: dict[str, str] | None = None) -> None:
        env = env or {}
        saved = {key: os.environ.get(key) for key in env}
        os.environ.update(env)
        try:
            out = run_measured(argv)[0]
        finally:
            for key, value in saved.items():
                if value is None:
                    del os.environ[key]
                else:
                    os.environ[key] = value
        best = self.best.setdefault(column, {})
        for row in map(fields, out.splitlines()):
            if "case" not in row:
                continue
            case = {k: (v if k == "case" else int(v)) for k, v in row.items()}
            # A region's cost is what the kernel counted, not the time the case took.
            key = "translate_us" if case["case"].startswith(("publish", "republish")) else "ns"
            if case["case"] not in best or case[key] < best[case["case"]][key]:
                best[case["case"]] = case

    def in_guest(self, column: str, binary: str, *args: str, tier: bool = True) -> None:
        # Compiled code, also where the host would run the executable's own instructions.
        env = {OWN_ENV: "0"} if tier else {OWN_ENV: "0", TIER_ENV: "off"}
        self.run(column, self.guest + [f"/bin/{binary}", *args], env)

    def in_guest_as_own_code(self, column: str, binary: str, *args: str) -> None:
        """The same with the executable's code built from its own instructions, on a host
        that runs them."""
        if host_is_arm64():
            self.run(column, self.guest + [f"/bin/{binary}", *args], {OWN_ENV: "1"})


def native_commands(work: Path, cc: str | None, go: str | None, go_elf: Path | None) -> dict[str, list[str]]:
    """How to run each program on the processor: the ELF file itself, or a build of its source."""
    if same_elf_runs():
        cmds = {name: [str(BENCH / f"{name}.elf")] for name in ("bench", "bench-novec", "extra")}
        loader = work / "ld-musl-aarch64.so.1"
        Bench.install(LOADER, loader)
        cmds["jit"] = [str(loader), str(BENCH / "jit.elf")]
        if go_elf:
            cmds["gobench"] = [str(go_elf)]
        return cmds
    cmds = {}
    if cc:
        flags = shlex.split(cc) + ["-O2", "-ffp-contract=off", "-w"]
        for name, src, extra in (("bench", BENCH / "bench.c", []), ("bench-novec", BENCH / "bench.c", NOVEC),
                                 ("extra", BENCH / "extra.c", [])):
            exe = work / f"native-{name}"
            subprocess.run(flags + extra + ["-o", str(exe), str(src), "-lpthread"], check=True)
            cmds[name] = [str(exe)]
    if go:
        exe = work / "native-gobench"
        subprocess.run([go, "build", "-trimpath", "-o", str(exe), "."], cwd=BENCH / "gobench", check=True)
        cmds["gobench"] = [str(exe)]
    return cmds


def build_go(go: str, work: Path) -> Path:
    out = work / "gobench.elf"
    env = {**os.environ, "GOOS": "linux", "GOARCH": "arm64", "CGO_ENABLED": "0"}
    subprocess.run([go, "build", "-trimpath", "-ldflags=-s -w", "-o", str(out), "."], cwd=BENCH / "gobench",
                   env=env, check=True)
    return out


def measure(bench: Bench, native: dict[str, list[str]], runs: int, has_go: bool) -> None:
    # Fill the disk cache first: with no mode a program prints its usage and exits.
    binaries = ["bench.elf", "bench-novec.elf", "extra.elf", "jit.elf", "bench.wasm", "bench-novec.wasm"]
    own_log = bench.work / "a64-own.log"
    for binary in binaries + ["gobench"] * has_go:
        run_measured(bench.guest + [f"/bin/{binary}"])
        if host_is_arm64() and not binary.endswith(".wasm"):
            bench.run("warm", bench.guest + [f"/bin/{binary}"], {OWN_ENV: "1", "WASMOS_A64_NATIVE_LOG": str(own_log)})
    if host_is_arm64():
        lines = own_log.read_text(encoding="utf-8").splitlines() if own_log.is_file() else []
        for binary in ["bench.elf", "bench-novec.elf", "extra.elf", "jit.elf"] + ["gobench"] * has_go:
            hits = [line for line in lines if f"/bin/{binary}:" in line]
            if not hits or not all(": own " in line for line in hits):
                sys.exit(f"expected own code for /bin/{binary} on arm64, got: {hits}")
    bench.in_guest("a64", "bench.elf", "compute")
    for _ in range(runs):
        for mode in ("compute", "calls", "threads"):
            bench.in_guest("wasm64", "bench.wasm", mode)
            bench.in_guest("wasm64-novec", "bench-novec.wasm", mode)
            bench.in_guest("a64-novec", "bench-novec.elf", mode)
            bench.in_guest_as_own_code("own-novec", "bench-novec.elf", mode)
            bench.in_guest_as_own_code("own", "bench.elf", mode)
            if mode != "compute":
                bench.in_guest("a64", "bench.elf", mode)
            for column, name in (("native", "bench"), ("native-novec", "bench-novec")):
                if name in native:
                    bench.run(column, native[name] + [mode])
        for mode in ("simd", "dispatch"):
            bench.in_guest("a64", "extra.elf", mode)
            bench.in_guest_as_own_code("own", "extra.elf", mode)
            if "extra" in native:
                bench.run("native", native["extra"] + [mode])
        for mode in ("calls", "runtime", "library") if has_go else ():
            bench.in_guest("a64", "gobench", mode)
            bench.in_guest_as_own_code("own", "gobench", mode)
            if "gobench" in native:
                bench.run("native", native["gobench"] + [mode], {"GOMAXPROCS": "1"})
        bench.in_guest("tier", "jit.elf", "publish")
        bench.in_guest_as_own_code("tier-own", "jit.elf", "publish")
        for mode in ("steady", "branches"):
            bench.in_guest("tier", "jit.elf", mode)
            bench.in_guest_as_own_code("tier-own", "jit.elf", mode)
            bench.in_guest("interp", "jit.elf", mode, INTERPRETED[mode], tier=False)
            if "jit" in native:
                bench.run("native", native["jit"] + [mode])


def compile_costs(tool: str, files: dict[str, Path], runs: int) -> dict[str, dict[str, float]]:
    costs = {}
    for name, path in files.items():
        rows = []
        for _ in range(runs):
            out, _, cpu, rss = run_measured([tool, str(path)])
            line = next(l for l in out.splitlines() if l.startswith("analyse_ns="))
            rows.append({**{k: float(v) for k, v in fields(line).items()}, "cpu_s": cpu, "rss": rss})
        data = path.read_bytes()
        costs[name] = {
            "code_kib": (wasm_code_bytes(data) if name.endswith(".wasm") else elf_code_bytes(data)) / 1024,
            "analyse_ms": min(r["analyse_ns"] for r in rows) / 1e6,
            "compile_ms": min(r["compile_ns"] for r in rows) / 1e6,
            "process_cpu_ms": min(r["cpu_s"] for r in rows) * 1e3,
            "peak_rss_mib": max(r["rss"] for r in rows) / 2**20,
            "compiled_kib": rows[0]["compiled_bytes"] / 1024,
        }
    return costs


def ms(case: dict | None) -> str:
    if not case:
        return "-"
    return f"{case['ns'] / 1e6:.0f}" if case["ns"] >= 1e7 else f"{case['ns'] / 1e6:.2f}"


def ratio(a: dict | None, b: dict | None, per: bool = False) -> str:
    """`a` over `b`: of the times, or with `per` of the time per unit, where the counts differ."""
    if not a or not b:
        return "-"
    value = (a["ns"] / a["n"]) / (b["ns"] / b["n"]) if per else a["ns"] / b["ns"]
    return f"{value:.1f}×" if value < 100 else f"{value:.0f}×"


def each(case: dict | None) -> str:
    return f"{case['ns'] / case['n']:.2f}" if case else "-"


def table(head: list[str], rows: list[list[str]]) -> list[str]:
    lines = ["| " + " | ".join(head) + " |", "|---|" + "---:|" * (len(head) - 1)]
    return lines + ["| " + " | ".join(row) + " |" for row in rows] + [""]


def report(result: dict) -> str:
    best = result["cases"]
    get = lambda column, case: best.get(column, {}).get(case)  # noqa: E731
    c_cases = ["sha256", "nbody", "matmul", "fib", "indirect", "sort", "threads"]
    lines = [f"Host: {result['host']}; native is {result['native']}", ""]

    lines += ["**The C program as a compiler builds it** (`-O2`, loops vectorised), ms", ""]
    lines += table(["case", "native", "wasm64", "aarch64", "wasm64 / native", "aarch64 / native"], [
        [c, ms(get("native", c)), ms(get("wasm64", c)), ms(get("a64", c)), ratio(get("wasm64", c), get("native", c)),
         ratio(get("a64", c), get("native", c))] for c in c_cases])

    lines += ["**The same without vectorisation**, where all three run the same scalar code, ms", ""]
    lines += table(
        ["case", "native", "wasm64", "aarch64", "sandbox: wasm64 / native", "translation: aarch64 / wasm64",
         "aarch64 / native"],
        [[c, ms(get("native-novec", c)), ms(get("wasm64-novec", c)), ms(get("a64-novec", c)),
          ratio(get("wasm64-novec", c), get("native-novec", c)), ratio(get("a64-novec", c), get("wasm64-novec", c)),
          ratio(get("a64-novec", c), get("native-novec", c))] for c in c_cases])

    def per_call(column: str, case: str) -> str:
        got = get(column, case)
        return f"{got['ns'] / CALLS[case]:.2f}" if got else "-"
    lines += ["**One call**, ns", ""]
    lines += table(["case", "native", "wasm64", "aarch64"], [
        ["`fib`, direct", per_call("native-novec", "fib"), per_call("wasm64-novec", "fib"), per_call("a64-novec", "fib")],
        ["`indirect`, through a pointer", per_call("native-novec", "indirect"), per_call("wasm64-novec", "indirect"),
         per_call("a64-novec", "indirect")],
        ["Go, direct", per_call("native", "go-fib"), "-", per_call("a64", "go-fib")],
        ["Go, through an interface", per_call("native", "go-iface"), "-", per_call("a64", "go-iface")]])

    extra = ["simd-int", "simd-bytes", "simd-float", "dispatch-goto", "dispatch-switch"]
    lines += ["**Advanced SIMD and an interpreter's dispatch**: ms, and ns for one SIMD instruction or dispatch", ""]
    lines += table(["case", "native", "aarch64", "aarch64 / native", "one, native", "one, aarch64"], [
        [c, ms(get("native", c)), ms(get("a64", c)), ratio(get("a64", c), get("native", c)), each(get("native", c)),
         each(get("a64", c))] for c in extra])

    go_cases = [c for c in best.get("a64", {}) if c.startswith("go-")]
    if go_cases:
        lines += ["**Go**, ms; native on one processor, which is what a guest has", ""]
        lines += table(["case", "native", "aarch64", "aarch64 / native"], [
            [c, ms(get("native", c)), ms(get("a64", c)), ratio(get("a64", c), get("native", c))] for c in go_cases])

    if best.get("own"):
        lines += ["**The executable's own instructions as its code** (`docs/arch.md` §8.17; compiled is with `WASMOS_A64_NATIVE=0`), ms", ""]
        rows = [(f"{c}, not vectorised", "native-novec", "a64-novec", "own-novec", c) for c in c_cases]
        rows += [(c, "native", "a64", "own", c) for c in c_cases[:3] + extra + go_cases]
        lines += table(["case", "native", "compiled", "own code", "compiled / own code", "own code / native"], [
            [label, ms(get(native, c)), ms(get(compiled, c)), ms(get(own, c)), ratio(get(compiled, c), get(own, c)),
             ratio(get(own, c), get(native, c))] for label, native, compiled, own, c in rows])

    lines += ["**Generated code: a region**, µs each, by the instructions of the loop it was made from", ""]
    sizes = sorted(int(c.split("-")[1]) for c in best.get("tier", {}) if c.startswith("publish-"))

    def region(col: str, kind: str, size: int) -> str:
        got = get(col, f"{kind}-{size}")
        return f"{got['translate_us'] / got['regions']:.0f}" if got and got["regions"] else "-"
    if best.get("tier-own"):
        lines += table(
            ["loop", "compiled and published", "own code, built and published", "compiled, already built", "own code, already built"],
            [[str(size), region("tier", "publish", size), region("tier-own", "publish", size),
              region("tier", "republish", size), region("tier-own", "republish", size)] for size in sizes])
    else:
        lines += table(["loop", "translated, compiled and published", "published, already compiled"],
                       [[str(size), region("tier", "publish", size), region("tier", "republish", size)] for size in sizes])

    lines += ["**Generated code: one instruction, one call**, ns", ""]
    names = {"steady": "an instruction of a loop", "call-bl": "`bl` and `ret`", "call-blr": "`blr` and `ret`",
             "call-blr-far": "`blr` and `ret`, far", "jump-br": "`br`"}
    if best.get("tier-own"):
        lines += table(
            ["", "interpreted", "translated", "own code", "native", "translated / own code", "own code / native"],
            [[label, each(get("interp", c)), each(get("tier", c)), each(get("tier-own", c)), each(get("native", c)),
              ratio(get("tier", c), get("tier-own", c), per=True), ratio(get("tier-own", c), get("native", c), per=True)]
             for c, label in names.items()])
    else:
        lines += table(["", "interpreted", "translated", "native", "interpreted / translated", "translated / native"], [
            [label, each(get("interp", c)), each(get("tier", c)), each(get("native", c)),
             ratio(get("interp", c), get("tier", c), per=True), ratio(get("tier", c), get("native", c), per=True)]
            for c, label in names.items()])

    comp = result["compile"]
    lines += ["**Getting machine code**", ""]
    rows = [("code in the input (KiB)", "code_kib", ".0f"), ("analyse (ms)", "analyse_ms", ".1f"),
            ("compile (ms)", "compile_ms", ".1f"), ("CPU of both, whole process (ms)", "process_cpu_ms", ".0f"),
            ("peak memory, whole process (MiB)", "peak_rss_mib", ".0f"), ("compiled module (KiB)", "compiled_kib", ".0f")]
    lines += table([""] + list(comp), [[label] + [format(comp[f][key], fmt) for f in comp] for label, key, fmt in rows])
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--wasmos", required=True)
    parser.add_argument("--compile-time", required=True, help="the compile_time example of wasmos-vm")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--cc", default="cc", help="builds the native C programs where the ELF files cannot run")
    parser.add_argument("--go", help="the `go` command: builds the Go program, which is left out without it")
    parser.add_argument("--json")
    args = parser.parse_args()

    result: dict = {"host": f"{platform.system()} {platform.machine()}", "runs": args.runs,
                    "native": "the same ELF files" if same_elf_runs() else f"the sources built with `{args.cc}`"}
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        go_elf = build_go(args.go, work) if args.go else None
        files = {"bench.elf": BENCH / "bench.elf", "bench-novec.elf": BENCH / "bench-novec.elf",
                 "bench.wasm": BENCH / "bench.wasm", "bench-novec.wasm": BENCH / "bench-novec.wasm"}
        if go_elf:
            files["gobench"] = go_elf
        result["compile"] = compile_costs(args.compile_time, files, args.runs)
        bench = Bench(os.path.abspath(args.wasmos), work, go_elf)
        measure(bench, native_commands(work, args.cc, args.go, go_elf), args.runs, bool(go_elf))
        result["cases"] = bench.best
    print(report(result))
    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
