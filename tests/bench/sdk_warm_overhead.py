#!/usr/bin/env python3
"""Benchmark warm per-OS execution overhead of Python and TypeScript embedded SDKs against the
native Rust `wasmos-vm` API using the exact same local `.tar.gz` image (`SUB-2760`)."""

from __future__ import annotations

import argparse
import asyncio
import gzip
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
APPLETS = ("cat", "echo", "sh", "tr")


def _build_local_busybox_archive(dest_dir: Path) -> Path:
    bb_path = REPO_ROOT / "crates" / "kernel" / "tests" / "fixtures" / "dyncall" / "busybox-v2.wasm"
    bb_bytes = bb_path.read_bytes()
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb") as gz:
        with tarfile.open(fileobj=gz, mode="w") as tf:
            ti = tarfile.TarInfo(name="bin/busybox")
            ti.size = len(bb_bytes)
            ti.mode = 0o755
            tf.addfile(ti, io.BytesIO(bb_bytes))
            for app in APPLETS:
                sym = tarfile.TarInfo(name=f"bin/{app}")
                sym.type = tarfile.SYMTYPE
                sym.linkname = "/bin/busybox"
                tf.addfile(sym)
    out = dest_dir / "bench-image.tar.gz"
    out.write_bytes(buf.getvalue())
    return out


def _stats_from_ms(samples: list[float], name: str) -> dict[str, float | int | str]:
    s = sorted(samples)
    n = len(s)
    return {
        "runtime": name,
        "iters": n,
        "min_ms": round(s[0], 3),
        "p50_ms": round(s[(n - 1) * 50 // 100], 3),
        "mean_ms": round(sum(s) / n, 3),
        "p95_ms": round(s[(n - 1) * 95 // 100], 3),
    }


async def _bench_python(image_path: Path, store_dir: Path, warmup: int, iters: int) -> dict[str, float | int | str]:
    sys.path.insert(0, str(REPO_ROOT / "sdk" / "python" / "wasmos-client" / "src"))
    sys.path.insert(0, str(REPO_ROOT / "sdk" / "python" / "wasmos" / "src"))
    from wasmos import NetPolicy, WasmOS

    samples_ms: list[float] = []
    async with await WasmOS.embedded(store_dir=store_dir, no_cache=True, workers=4) as host:
        async with await host.prepare_image(image_path) as img:
            for i in range(warmup + iters):
                t0 = time.perf_counter()
                res = await host.run(
                    image=img,
                    argv=["/bin/sh", "-c", "tr a-z A-Z < /in.txt"],
                    env={"PATH": "/usr/bin:/bin"},
                    files={"/in.txt": b"warm benchmark payload\n"},
                    memory_max=64 << 20,
                    net=NetPolicy.deny_all(),
                )
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                if res.exit_code != 0 or res.stdout != b"WARM BENCHMARK PAYLOAD\n":
                    raise RuntimeError(f"unexpected python output: {res}")
                if i >= warmup:
                    samples_ms.append(elapsed_ms)
    return _stats_from_ms(samples_ms, "python-sdk")


def _bench_typescript(image_path: Path, store_dir: Path, warmup: int, iters: int) -> dict[str, float | int | str]:
    sdk_entry = (REPO_ROOT / "sdk" / "typescript" / "wasmos" / "dist" / "index.js").as_uri()
    js_code = f"""
import {{ NetPolicy, WasmOS }} from {json.dumps(sdk_entry)};

const imagePath = {json.dumps(str(image_path))};
const storeDir = {json.dumps(str(storeDir := store_dir))};
const warmup = {warmup};
const iters = {iters};

const host = await WasmOS.embedded({{ storeDir, noCache: true, workers: 4 }});
const samples = [];
try {{
  const img = await host.prepareImage(imagePath);
  try {{
    for (let i = 0; i < warmup + iters; i++) {{
      const t0 = performance.now();
      const res = await host.run({{
        image: img,
        argv: ["/bin/sh", "-c", "tr a-z A-Z < /in.txt"],
        env: {{ PATH: "/usr/bin:/bin" }},
        files: {{ "/in.txt": "warm benchmark payload\\n" }},
        memoryMax: 64 * 1024 * 1024,
        net: NetPolicy.denyAll(),
      }});
      const elapsed = performance.now() - t0;
      if (res.exitCode !== 0 || res.stdoutText !== "WARM BENCHMARK PAYLOAD\\n") {{
        throw new Error("unexpected ts output: " + res.stdoutText);
      }}
      if (i >= warmup) samples.push(elapsed);
    }}
  }} finally {{
    await img.close();
  }}
}} finally {{
  await host.close();
}}
samples.sort((a, b) => a - b);
const n = samples.length;
const mean = samples.reduce((a, b) => a + b, 0) / n;
console.log(JSON.stringify({{
  runtime: "typescript-sdk",
  iters: n,
  min_ms: Number(samples[0].toFixed(3)),
  p50_ms: Number(samples[Math.floor(((n - 1) * 50) / 100)].toFixed(3)),
  mean_ms: Number(mean.toFixed(3)),
  p95_ms: Number(samples[Math.floor(((n - 1) * 95) / 100)].toFixed(3)),
}}));
"""
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", js_code],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(proc.stdout.strip())


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", type=Path, help="Optional local .tar.gz image path")
    parser.add_argument("--rust-bench", type=Path, default=REPO_ROOT / "target" / "release" / "examples" / "warm_bench")
    parser.add_argument("--warmup", type=int, default=5)
    parser.add_argument("--iters", type=int, default=40)
    args = parser.parse_args()

    if not args.rust_bench.is_file():
        raise FileNotFoundError(
            f"Missing {args.rust_bench}; build with `cargo build --release -p wasmos-ffi --example warm_bench`"
        )

    with tempfile.TemporaryDirectory(prefix="wasmos-sdk-bench-") as tmp:
        tmp_path = Path(tmp)
        img_path = args.image.resolve() if args.image else _build_local_busybox_archive(tmp_path)

        rust_proc = subprocess.run(
            [
                str(args.rust_bench),
                "--image",
                str(img_path),
                "--store-dir",
                str(tmp_path / "store-rs"),
                "--warmup",
                str(args.warmup),
                "--iters",
                str(args.iters),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        rust_stats = json.loads(rust_proc.stdout.strip())
        py_stats = asyncio.run(_bench_python(img_path, tmp_path / "store-py", args.warmup, args.iters))
        ts_stats = _bench_typescript(img_path, tmp_path / "store-ts", args.warmup, args.iters)

    base_p50 = float(rust_stats["p50_ms"])
    print(f"Warm OS lifecycle benchmark ({args.iters} iterations after {args.warmup} warmup runs)")
    print(f"{'Runtime':<18} {'min (ms)':>10} {'p50 (ms)':>10} {'mean (ms)':>10} {'p95 (ms)':>10} {'p50 delta':>14}")
    print("-" * 78)
    for row in (rust_stats, py_stats, ts_stats):
        p50 = float(row["p50_ms"])
        delta_us = (p50 - base_p50) * 1000.0
        delta_str = "baseline" if row["runtime"] == "rust" else f"{delta_us:+.0f} us"
        print(
            f"{str(row['runtime']):<18} {row['min_ms']:>10.3f} {row['p50_ms']:>10.3f} "
            f"{row['mean_ms']:>10.3f} {row['p95_ms']:>10.3f} {delta_str:>14}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())