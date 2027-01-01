#!/usr/bin/env python3
"""Reproducible WasmOS embedded concurrency & capacity benchmark harness (SUB-2761).

Separates:
  - Remote image provisioning (`--pull`, timed outside guest execution)
  - Compilation cache modes (`empty_cache`, `populated_disk_cache`, `prepared_in_memory`)
  - Concurrency steps (`1, 10, 100, 1000`) across `idle_shell`, `shell_pipeline`,
    `python_json`, `node_version`, and `node_script`
  - Repeated teardown resource retention
  - Native host process, container (Docker), and microVM baselines

Supports `--smoke` for fast offline CI verification using the committed `busybox-v2.wasm`
fixture.
"""

from __future__ import annotations

import argparse
import gzip
import io
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))

from capacity_baselines import (  # noqa: E402
    probe_microvm_baseline,
    run_container_baselines,
    run_native_baselines,
)
from capacity_report import render_markdown_report  # noqa: E402

DEFAULT_IMAGES: dict[str, tuple[str, int]] = {
    "idle_shell": ("ghcr.io/wasmos-pkgs/wasmos:v2", 32),
    "shell_pipeline": ("ghcr.io/wasmos-pkgs/wasmos:v2", 32),
    "python_json": ("ghcr.io/wasmos-pkgs/wasmos-python:v2-3.13", 64),
    "node_version": ("ghcr.io/wasmos-pkgs/wasmos-node:v2-26", 256),
    "node_script": ("ghcr.io/wasmos-pkgs/wasmos-node:v2-26", 256),
}

SMOKE_APPLETS = ("cat", "echo", "printf", "sh", "sort", "tr", "uniq", "wc")


def _cmd_out(argv: list[str]) -> str | None:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, check=False)
        if proc.returncode == 0:
            return proc.stdout.strip()
    except OSError:
        pass
    return None


def _collect_environment() -> dict[str, Any]:
    cpu_model = (
        _cmd_out(["sysctl", "-n", "machdep.cpu.brand_string"])
        if platform.system() == "Darwin"
        else None
    )
    if not cpu_model and Path("/proc/cpuinfo").is_file():
        for line in Path("/proc/cpuinfo").read_text(errors="ignore").splitlines():
            if line.lower().startswith("model name"):
                cpu_model = line.split(":", 1)[1].strip()
                break
    mem_bytes = None
    if platform.system() == "Darwin":
        raw = _cmd_out(["sysctl", "-n", "hw.memsize"])
        if raw and raw.isdigit():
            mem_bytes = int(raw)
    elif Path("/proc/meminfo").is_file():
        for line in Path("/proc/meminfo").read_text(errors="ignore").splitlines():
            if line.startswith("MemTotal:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    mem_bytes = int(parts[1]) * 1024
                    break

    git_commit = _cmd_out(["git", "-C", str(REPO_ROOT), "rev-parse", "--short=12", "HEAD"])
    git_dirty = bool(_cmd_out(["git", "-C", str(REPO_ROOT), "status", "--porcelain", "--untracked-files=no"]))
    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "os": platform.system(),
        "os_release": platform.release(),
        "os_version": platform.version(),
        "arch": platform.machine(),
        "cpu_model": cpu_model or platform.processor() or "unknown",
        "cpu_count": os.cpu_count(),
        "host_memory_bytes": mem_bytes,
        "git_commit": git_commit or "unknown",
        "git_dirty": git_dirty,
        "rustc_version": _cmd_out(["rustc", "--version"]) or "unknown",
        "python_version": platform.python_version(),
        "node_version": _cmd_out(["node", "--version"]) or "unavailable",
    }


def _build_smoke_busybox_archive(dest_dir: Path) -> Path:
    bb_path = REPO_ROOT / "crates" / "kernel" / "tests" / "fixtures" / "dyncall" / "busybox-v2.wasm"
    if not bb_path.is_file():
        raise FileNotFoundError(f"Missing committed fixture {bb_path}")
    bb_bytes = bb_path.read_bytes()
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb") as gz:
        with tarfile.open(fileobj=gz, mode="w") as tf:
            ti = tarfile.TarInfo(name="bin/busybox")
            ti.size = len(bb_bytes)
            ti.mode = 0o755
            tf.addfile(ti, io.BytesIO(bb_bytes))
            for app in SMOKE_APPLETS:
                sym = tarfile.TarInfo(name=f"bin/{app}")
                sym.type = tarfile.SYMTYPE
                sym.linkname = "/bin/busybox"
                tf.addfile(sym)
    out = dest_dir / "smoke-busybox.tar.gz"
    out.write_bytes(buf.getvalue())
    return out


def _run_capacity_bench(
    bench_bin: Path,
    *,
    workload: str,
    image: str,
    store_dir: Path,
    cache_dir: Path | None,
    cache_mode: str,
    concurrency: list[int],
    single_waves: int,
    step_rounds: int = 1,
    warmup: int,
    vcpus: int,
    memory_mb: int,
    task_size_gib: int | None = None,
    admission_percent: int,
    workers: int,
    single_threaded_caller: bool = False,
    module_cache_mb: int,
    disk_cache_mb: int,
    idle_hold_ms: int,
    teardown_rounds: int,
    teardown_batch: int,
    teardown_only: bool = False,
    timeout_secs: int,
) -> dict[str, Any]:
    cli_workload = workload.replace("_", "-")
    cli_mode = cache_mode.replace("_", "-")
    argv = [
        str(bench_bin),
        "--workload",
        cli_workload,
        "--image",
        image,
        "--store-dir",
        str(store_dir),
        "--cache-mode",
        cli_mode,
        "--concurrency",
        ",".join(str(n) for n in concurrency),
        "--single-waves",
        str(single_waves),
        "--step-rounds",
        str(step_rounds),
        "--warmup",
        str(warmup),
        "--vcpus",
        str(vcpus),
        "--memory-mb",
        str(memory_mb),
        "--admission-percent",
        str(admission_percent),
        "--workers",
        str(workers),
        "--module-cache-mb",
        str(module_cache_mb),
        "--disk-cache-mb",
        str(disk_cache_mb),
        "--idle-hold-ms",
        str(idle_hold_ms),
        "--teardown-rounds",
        str(teardown_rounds),
        "--teardown-batch",
        str(teardown_batch),
        "--timeout-secs",
        str(timeout_secs),
    ]
    if task_size_gib is not None:
        argv += ["--task-size-gib", str(task_size_gib)]
    if single_threaded_caller:
        argv.append("--single-threaded-caller")
    if teardown_only:
        argv.append("--teardown-only")
    if cache_dir is not None:
        argv += ["--cache-dir", str(cache_dir)]
    tag = "teardown" if teardown_only else f"steps={concurrency} rounds={step_rounds}"
    print(
        f"  [wasmos] workload={workload} mode={cache_mode} {tag} mem={memory_mb}MiB ...",
        flush=True,
    )
    proc = subprocess.run(argv, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"capacity_bench failed ({proc.returncode}) for {workload}/{cache_mode}:\n"
            f"stderr: {proc.stderr}\nstdout: {proc.stdout[:500]}"
        )
    return json.loads(proc.stdout)


def _aggregate_disk_cache_runs(reps: list[dict[str, Any]]) -> dict[str, Any]:
    if len(reps) <= 1:
        return reps[0]
    first_vals: list[float] = []
    total_vals: list[float] = []
    thrs: list[float] = []
    walls: list[float] = []
    order_key: list[tuple[float, int]] = []
    for idx, rep in enumerate(reps):
        s0 = rep["steps"][0]
        f = s0["first_output_ms"].get("p50_ms")
        t = s0["total_ms"].get("p50_ms")
        if f is not None:
            first_vals.append(f)
        if t is not None:
            total_vals.append(t)
        thrs.append(s0["throughput_oses_per_sec"])
        walls.append(s0["wall_ms"])
        order_key.append((f if f is not None else float("inf"), idx))
    order_key.sort()
    chosen = reps[order_key[len(order_key) // 2][1]]

    def _triple(vals: list[float]) -> tuple[float | None, float | None, float | None]:
        if not vals:
            return None, None, None
        s = sorted(vals)
        return round(s[0], 3), round(s[len(s) // 2], 3), round(s[-1], 3)

    t_min, t_med, t_max = _triple(thrs)
    w_min, w_med, w_max = _triple(walls)
    f_min, f_med, f_max = _triple(first_vals)
    tot_min, tot_med, tot_max = _triple(total_vals)
    chosen["steps"][0]["spread"] = {
        "rounds": len(reps),
        "throughput_min_oses_per_sec": t_min,
        "throughput_median_oses_per_sec": t_med,
        "throughput_max_oses_per_sec": t_max,
        "wall_min_ms": w_min,
        "wall_median_ms": w_med,
        "wall_max_ms": w_max,
        "first_output_p50_min_ms": f_min,
        "first_output_p50_median_ms": f_med,
        "first_output_p50_max_ms": f_max,
        "total_p50_min_ms": tot_min,
        "total_p50_median_ms": tot_med,
        "total_p50_max_ms": tot_max,
        "per_round_throughput": thrs,
        "per_round_first_output_p50_ms": [r["steps"][0]["first_output_ms"].get("p50_ms") for r in reps],
        "per_round_total_p50_ms": [r["steps"][0]["total_ms"].get("p50_ms") for r in reps],
    }
    return chosen


def _provision_images(wasmos_bin: Path, store_dir: Path, images: list[str]) -> dict[str, Any]:
    t0 = time.perf_counter()
    pulled: dict[str, float] = {}
    for img in sorted(set(images)):
        ti = time.perf_counter()
        proc = subprocess.run(
            [str(wasmos_bin), "--store-dir", str(store_dir), "pull", img],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"wasmos pull {img} failed: {proc.stderr}")
        pulled[img] = round((time.perf_counter() - ti) * 1000.0, 2)
    return {
        "performed": True,
        "total_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "images_ms": pulled,
    }


def _verify_smoke(results: dict[str, Any]) -> None:
    wasmos = results["wasmos"]
    for w in ("idle_shell", "shell_pipeline"):
        for mode in ("empty_cache", "populated_disk_cache", "prepared_in_memory"):
            rep = wasmos[w][mode]
            for step in rep["steps"]:
                o = step["outcomes"]
                if o["succeeded"] != o["requested"] or o["admission_refused"] != 0:
                    raise AssertionError(f"smoke step failed for {w}/{mode}/N={step['concurrency']}: {o}")
                post = step["post_teardown"]
                if post["live_address_spaces"] != 0 or post["os_count"] != 0 or post["committed_address_space_bytes"] != 0:
                    raise AssertionError(f"smoke teardown leak in {w}/{mode}: {post}")
        tr = wasmos[w]["prepared_in_memory"]["teardown_retention"]
        if (
            tr["retained_live_address_spaces"] != 0
            or tr["retained_os_count"] != 0
            or tr["retained_committed_bytes"] != 0
            or tr["retained_admitted_memory_bytes"] != 0
        ):
            raise AssertionError(f"smoke repeated teardown leak in {w}: {tr}")


def main() -> int:
    parser = argparse.ArgumentParser(description="WasmOS 1..1,000 concurrent OS capacity benchmark")
    parser.add_argument(
        "--bench",
        type=Path,
        default=REPO_ROOT / "target" / "release" / "examples" / "capacity_bench",
        help="Path to release capacity_bench binary",
    )
    parser.add_argument(
        "--wasmos",
        type=Path,
        default=REPO_ROOT / "target" / "release" / "wasmos",
        help="Path to wasmos CLI (used only with --pull)",
    )
    parser.add_argument("--store-dir", type=Path, default=Path.home() / ".wasmos")
    parser.add_argument("--smoke", action="store_true", help="Fast offline smoke mode for CI")
    parser.add_argument("--pull", action="store_true", help="Run separate remote image pull phase first")
    parser.add_argument("--workloads", default="", help="Comma-separated workload subset")
    parser.add_argument("--steps", default="", help="Comma-separated concurrency steps")
    parser.add_argument("--rounds", type=int, default=None, help="Repeated rounds per concurrency step for spread")
    parser.add_argument("--single-waves", type=int, default=None)
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--vcpus", type=int, default=1)
    parser.add_argument("--task-size-gib", type=int, default=None, help="Override TASK_SIZE in GiB (power of two)")
    parser.add_argument("--admission-percent", type=int, default=80)
    parser.add_argument("--workers", type=int, default=max(2, os.cpu_count() or 4))
    parser.add_argument(
        "--single-threaded-caller",
        action="store_true",
        help="Drive Os::start and console draining from a single-threaded Tokio runtime",
    )
    parser.add_argument("--module-cache-mb", type=int, default=512)
    parser.add_argument("--disk-cache-mb", type=int, default=2048)
    parser.add_argument("--idle-hold-ms", type=int, default=None)
    parser.add_argument("--teardown-rounds", type=int, default=None)
    parser.add_argument("--teardown-batch", type=int, default=None)
    parser.add_argument("--timeout-secs", type=int, default=180)
    parser.add_argument("--skip-baselines", action="store_true")
    parser.add_argument("--skip-docker", action="store_true")
    parser.add_argument("--container-max-concurrency", type=int, default=10)
    parser.add_argument("--json", type=Path, help="Output path for raw machine-readable JSON")
    parser.add_argument("--report", type=Path, help="Output path for short Markdown report")
    args = parser.parse_args()

    bench_bin = args.bench.resolve()
    if not bench_bin.is_file():
        raise FileNotFoundError(
            f"Missing {bench_bin}; build with `cargo build --release -p wasmos-cli --example capacity_bench`"
        )

    if args.smoke:
        workloads = ["idle_shell", "shell_pipeline"]
        steps = [1, 10]
        step_rounds = 2 if args.rounds is None else max(1, args.rounds)
        single_waves = 3 if args.single_waves is None else args.single_waves
        idle_hold_ms = 150 if args.idle_hold_ms is None else args.idle_hold_ms
        teardown_rounds = 3 if args.teardown_rounds is None else args.teardown_rounds
        teardown_batch = 5 if args.teardown_batch is None else args.teardown_batch
        skip_docker = True
    else:
        workloads = (
            [w.strip() for w in args.workloads.split(",") if w.strip()]
            if args.workloads
            else list(DEFAULT_IMAGES.keys())
        )
        steps = (
            [int(x.strip()) for x in args.steps.split(",") if x.strip()]
            if args.steps
            else [1, 10, 100, 1000]
        )
        step_rounds = 5 if args.rounds is None else max(1, args.rounds)
        single_waves = 5 if args.single_waves is None else args.single_waves
        idle_hold_ms = 2000 if args.idle_hold_ms is None else args.idle_hold_ms
        teardown_rounds = 5 if args.teardown_rounds is None else args.teardown_rounds
        teardown_batch = 20 if args.teardown_batch is None else args.teardown_batch
        skip_docker = args.skip_docker

    env_info = _collect_environment()
    with tempfile.TemporaryDirectory(prefix="wasmos-capacity-bench-") as tmp:
        tmp_path = Path(tmp)
        if args.smoke:
            smoke_archive = _build_smoke_busybox_archive(tmp_path)
            store_dir = tmp_path / "store"
            store_dir.mkdir()
            workload_images = {w: (str(smoke_archive), 32) for w in workloads}
            provisioning = {"performed": False, "note": "offline smoke mode using committed busybox-v2.wasm"}
        else:
            store_dir = args.store_dir.resolve()
            workload_images = {w: DEFAULT_IMAGES[w] for w in workloads}
            if args.pull:
                provisioning = _provision_images(
                    args.wasmos.resolve(),
                    store_dir,
                    [img for img, _ in workload_images.values()],
                )
            else:
                provisioning = {
                    "performed": False,
                    "note": f"used pre-existing local OCI store at {store_dir}; no remote network pull during benchmark",
                }

        wasmos_results: dict[str, dict[str, Any]] = {}
        image_digests: dict[str, dict[str, Any]] = {}

        # Share one populated disk cache per unique image across its workloads so empty_cache
        # compiles cleanly once per image and populated_disk_cache reuses that exact .cwasm file.
        disk_cache_by_image: dict[str, Path] = {}

        for w in workloads:
            img, mem_mb = workload_images[w]
            wasmos_results[w] = {}

            # 1. Empty compilation cache (isolated fresh disk cache dir, N=1)
            empty_cache_dir = tmp_path / f"empty-cache-{w}"
            empty_cache_dir.mkdir()
            empty_rep = _run_capacity_bench(
                bench_bin,
                workload=w,
                image=img,
                store_dir=store_dir,
                cache_dir=empty_cache_dir,
                cache_mode="empty_cache",
                concurrency=[1],
                single_waves=1,
                step_rounds=1,
                warmup=0,
                vcpus=args.vcpus,
                memory_mb=mem_mb,
                task_size_gib=args.task_size_gib,
                admission_percent=args.admission_percent,
                workers=args.workers,
                single_threaded_caller=args.single_threaded_caller,
                module_cache_mb=args.module_cache_mb,
                disk_cache_mb=args.disk_cache_mb,
                idle_hold_ms=min(idle_hold_ms, 250),
                teardown_rounds=0,
                teardown_batch=0,
                timeout_secs=max(args.timeout_secs, 300),
            )
            wasmos_results[w]["empty_cache"] = empty_rep
            disk_cache_by_image[img] = empty_cache_dir
            image_digests[w] = {
                "image": img,
                "digest": empty_rep["image_load"].get("manifest_digest"),
                "memory_mb": mem_mb,
            }

            # 2. Populated disk cache (fresh Host, warm .cwasm disk cache, N=1 + N=10)
            disk_steps = [n for n in steps if n <= 10] or [1]
            disk_rounds = 1 if args.smoke else min(step_rounds, 3)
            disk_reps = [
                _run_capacity_bench(
                    bench_bin,
                    workload=w,
                    image=img,
                    store_dir=store_dir,
                    cache_dir=disk_cache_by_image[img],
                    cache_mode="populated_disk_cache",
                    concurrency=disk_steps,
                    single_waves=1,
                    step_rounds=1,
                    warmup=0,
                    vcpus=args.vcpus,
                    memory_mb=mem_mb,
                    task_size_gib=args.task_size_gib,
                    admission_percent=args.admission_percent,
                    workers=args.workers,
                    single_threaded_caller=args.single_threaded_caller,
                    module_cache_mb=args.module_cache_mb,
                    disk_cache_mb=args.disk_cache_mb,
                    idle_hold_ms=min(idle_hold_ms, 250),
                    teardown_rounds=0,
                    teardown_batch=0,
                    timeout_secs=args.timeout_secs,
                )
                for _ in range(disk_rounds)
            ]
            wasmos_results[w]["populated_disk_cache"] = _aggregate_disk_cache_runs(disk_reps)

            # 3. Prepared in-memory host (full concurrency steps with multi-round spread)
            prep_rep = _run_capacity_bench(
                bench_bin,
                workload=w,
                image=img,
                store_dir=store_dir,
                cache_dir=disk_cache_by_image[img],
                cache_mode="prepared_in_memory",
                concurrency=steps,
                single_waves=single_waves,
                step_rounds=step_rounds,
                warmup=args.warmup,
                vcpus=args.vcpus,
                memory_mb=mem_mb,
                task_size_gib=args.task_size_gib,
                admission_percent=args.admission_percent,
                workers=args.workers,
                single_threaded_caller=args.single_threaded_caller,
                module_cache_mb=args.module_cache_mb,
                disk_cache_mb=args.disk_cache_mb,
                idle_hold_ms=idle_hold_ms,
                teardown_rounds=0,
                teardown_batch=0,
                timeout_secs=args.timeout_secs,
            )

            # 4. Repeated teardown retention in a clean Host process (uncontaminated by N=1,000 peak)
            if teardown_rounds > 0:
                ret_rep = _run_capacity_bench(
                    bench_bin,
                    workload=w,
                    image=img,
                    store_dir=store_dir,
                    cache_dir=disk_cache_by_image[img],
                    cache_mode="prepared_in_memory",
                    concurrency=[teardown_batch],
                    single_waves=1,
                    step_rounds=1,
                    warmup=args.warmup,
                    vcpus=args.vcpus,
                    memory_mb=mem_mb,
                    task_size_gib=args.task_size_gib,
                    admission_percent=args.admission_percent,
                    workers=args.workers,
                    single_threaded_caller=args.single_threaded_caller,
                    module_cache_mb=args.module_cache_mb,
                    disk_cache_mb=args.disk_cache_mb,
                    idle_hold_ms=min(idle_hold_ms, 50),
                    teardown_rounds=teardown_rounds,
                    teardown_batch=teardown_batch,
                    teardown_only=True,
                    timeout_secs=args.timeout_secs,
                )
                prep_rep["teardown_retention"] = ret_rep["teardown_retention"]
            wasmos_results[w]["prepared_in_memory"] = prep_rep

        baselines: dict[str, Any] = {}
        if args.skip_baselines:
            baselines = {
                "native": {"status": "skipped", "reason": "--skip-baselines"},
                "container": {"status": "skipped", "reason": "--skip-baselines"},
                "microvm": probe_microvm_baseline(),
            }
        else:
            print(f"  [baseline] running native host processes (rounds={step_rounds}) ...", flush=True)
            baselines["native"] = run_native_baselines(
                workloads,
                steps,
                single_waves,
                idle_hold_ms,
                float(args.timeout_secs),
                step_rounds=step_rounds,
            )
            if skip_docker:
                baselines["container"] = {
                    "status": "unavailable",
                    "reason": "skipped in smoke mode / --skip-docker",
                }
            else:
                print("  [baseline] running Docker container baseline ...", flush=True)
                baselines["container"] = run_container_baselines(
                    workloads,
                    steps,
                    single_waves,
                    args.container_max_concurrency,
                    float(args.timeout_secs),
                )
            baselines["microvm"] = probe_microvm_baseline()

    full_results: dict[str, Any] = {
        "schema_version": 1,
        "issue": "SUB-2761",
        "mode": "smoke" if args.smoke else "full",
        "environment": env_info,
        "benchmark_config": {
            "workloads": workloads,
            "concurrency_steps": steps,
            "step_rounds": step_rounds,
            "single_waves": single_waves,
            "warmup": args.warmup,
            "vcpus": args.vcpus,
            "task_size_gib": args.task_size_gib,
            "admission_policy": f"host_share({args.admission_percent}%)",
            "workers": args.workers,
            "single_threaded_caller": args.single_threaded_caller,
            "module_cache_mb": args.module_cache_mb,
            "disk_cache_mb": args.disk_cache_mb,
            "idle_hold_ms": idle_hold_ms,
            "teardown_rounds": teardown_rounds,
            "teardown_batch": teardown_batch,
        },
        "image_digests": image_digests,
        "provisioning": provisioning,
        "wasmos": wasmos_results,
        "baselines": baselines,
    }

    if args.smoke:
        _verify_smoke(full_results)
        print("PASS capacity_1000 smoke verification", flush=True)

    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(full_results, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote raw results to {args.json}", flush=True)

    md = render_markdown_report(full_results)
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(md, encoding="utf-8")
        print(f"Wrote report to {args.report}", flush=True)
    elif not args.json:
        print(md)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
