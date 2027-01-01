#!/usr/bin/env python3
"""Native host process, container (Docker), and microVM baselines for SUB-2761."""

from __future__ import annotations

import asyncio
import os
import platform
import resource
import shutil
import subprocess
import sys
import time
from typing import Any


NATIVE_WORKLOADS: dict[str, dict[str, Any]] = {
    "idle_shell": {
        "cmd": ["/bin/sh", "-c", "printf 'READY\\n'; read line; printf 'BYE:%s\\n' \"$line\""],
        "idle": True,
        "ready": b"READY\n",
        "wake": b"ok\n",
        "expected": "READY\nBYE:ok\n",
    },
    "shell_pipeline": {
        "cmd": [
            "/bin/sh",
            "-c",
            "printf 'alpha\\nbeta\\ngamma\\nalpha\\ndelta\\nbeta\\n' | sort | uniq | wc -l",
        ],
        "idle": False,
        "expected": "4",
    },
    "python_json": {
        "cmd": [
            sys.executable,
            "-c",
            "import json; d = json.loads('{\"items\":[1,2,3,4,5,6,7,8],\"tag\":\"wasmos\"}'); "
            "print(json.dumps({'count': len(d['items']), 'sum': sum(d['items']), "
            "'tag': d['tag'].upper()}, sort_keys=True))",
        ],
        "idle": False,
        "expected": '{"count": 8, "sum": 36, "tag": "WASMOS"}',
    },
    "node_version": {
        "cmd": ["node", "--version"],
        "idle": False,
        "expected_prefix": "v",
    },
    "node_script": {
        "cmd": [
            "node",
            "-e",
            "const d = JSON.parse('{\"items\":[1,2,3,4,5,6,7,8],\"tag\":\"wasmos\"}'); "
            "console.log(JSON.stringify({count: d.items.length, "
            "sum: d.items.reduce((a,b)=>a+b,0), tag: d.tag.toUpperCase()}))",
        ],
        "idle": False,
        "expected": '{"count":8,"sum":36,"tag":"WASMOS"}',
    },
}


def _percentile(sorted_ms: list[float], num: int, den: int) -> float | None:
    if not sorted_ms:
        return None
    idx = (len(sorted_ms) - 1) * num // den
    return round(sorted_ms[idx], 3)


def summarize_ms(samples: list[float]) -> dict[str, Any]:
    if not samples:
        return {
            "count": 0,
            "min_ms": None,
            "mean_ms": None,
            "p50_ms": None,
            "p95_ms": None,
            "p99_ms": None,
            "max_ms": None,
        }
    s = sorted(samples)
    return {
        "count": len(s),
        "min_ms": round(s[0], 3),
        "mean_ms": round(sum(s) / len(s), 3),
        "p50_ms": _percentile(s, 50, 100),
        "p95_ms": _percentile(s, 95, 100),
        "p99_ms": _percentile(s, 99, 100),
        "max_ms": round(s[-1], 3),
    }


def _validate(workload: str, code: int, stdout: bytes) -> bool:
    if code != 0:
        return False
    spec = NATIVE_WORKLOADS[workload]
    text = stdout.decode("utf-8", errors="replace")
    if "expected_prefix" in spec:
        t = text.strip()
        return t.startswith(spec["expected_prefix"]) and "." in t
    if spec["idle"]:
        return text == spec["expected"]
    return text.strip() == spec["expected"]


def _sum_pids_rss_bytes(pids: list[int]) -> int | None:
    if not pids:
        return 0
    try:
        # Process in chunks to avoid huge argv lists.
        total_kib = 0
        for i in range(0, len(pids), 200):
            chunk = ",".join(str(p) for p in pids[i : i + 200])
            proc = subprocess.run(
                ["ps", "-o", "rss=", "-p", chunk],
                capture_output=True,
                text=True,
                check=False,
            )
            for line in proc.stdout.splitlines():
                line = line.strip()
                if line.isdigit():
                    total_kib += int(line)
        return total_kib * 1024
    except OSError:
        return None


def _children_cpu_secs() -> tuple[float, float]:
    ru = resource.getrusage(resource.RUSAGE_CHILDREN)
    return ru.ru_utime, ru.ru_stime


def _native_cmd_for(workload: str) -> list[str] | None:
    cmd = list(NATIVE_WORKLOADS[workload]["cmd"])
    exe = cmd[0]
    if os.path.isabs(exe):
        return cmd if os.path.isfile(exe) else None
    found = shutil.which(exe)
    if not found:
        return None
    cmd[0] = found
    return cmd


def _raise_nofile_limit(desired: int = 16384) -> tuple[int, int]:
    """Raise soft RLIMIT_NOFILE so native 1,000-process idle shells are not artificially capped."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft >= desired:
        return soft, hard
    for target in (desired, 10240, 8192, 4096):
        if target <= soft:
            break
        cap = target if hard == resource.RLIM_INFINITY else min(target, hard)
        if cap <= soft:
            continue
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (cap, hard))
            return resource.getrlimit(resource.RLIMIT_NOFILE)
        except (ValueError, OSError):
            continue
    return soft, hard


def _f_spread(values: list[float]) -> tuple[float | None, float | None, float | None]:
    if not values:
        return None, None, None
    s = sorted(values)
    return round(s[0], 3), round(s[len(s) // 2], 3), round(s[-1], 3)


def _aggregate_native_rounds(rounds: list[dict[str, Any]]) -> dict[str, Any]:
    if len(rounds) <= 1:
        return rounds[0]
    thrs = [r["throughput_procs_per_sec"] for r in rounds]
    walls = [r["wall_ms"] for r in rounds]
    first_p50s = [r["first_output_ms"]["p50_ms"] for r in rounds if r["first_output_ms"].get("p50_ms") is not None]
    total_p50s = [r["total_ms"]["p50_ms"] for r in rounds if r["total_ms"].get("p50_ms") is not None]
    order = sorted(range(len(rounds)), key=lambda i: rounds[i]["throughput_procs_per_sec"])
    chosen = dict(rounds[order[len(order) // 2]])
    t_min, t_med, t_max = _f_spread(thrs)
    w_min, w_med, w_max = _f_spread(walls)
    f_min, f_med, f_max = _f_spread(first_p50s)
    tot_min, tot_med, tot_max = _f_spread(total_p50s)
    chosen["spread"] = {
        "rounds": len(rounds),
        "throughput_min_procs_per_sec": t_min,
        "throughput_median_procs_per_sec": t_med,
        "throughput_max_procs_per_sec": t_max,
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
    }
    return chosen


async def _run_native_idle_step(
    cmd: list[str],
    concurrency: int,
    idle_hold_ms: int,
    timeout_secs: float,
) -> dict[str, Any]:
    soft_nofile, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
    # Each idle child holds 2 pipes (stdin + stdout) + stderr = 3 host FDs in the parent.
    safe_fd_cap = max(1, (soft_nofile - 64) // 3) if soft_nofile > 0 else concurrency
    target_spawn = min(concurrency, safe_fd_cap)
    refused = max(0, concurrency - target_spawn)
    ceiling_reason = (
        f"Host RLIMIT_NOFILE={soft_nofile} caps concurrent piped processes at {safe_fd_cap} "
        f"(3 FDs/process with 64-FD reserve)"
        if refused > 0
        else None
    )

    start_ms: list[float] = []
    first_out_ms: list[float] = []
    exit_ms: list[float] = []
    total_ms: list[float] = []
    live: list[tuple[asyncio.subprocess.Process, float, float, bytes]] = []
    spawn_failed = 0
    succeeded = 0
    failed = 0
    errors: list[str] = []

    cpu_u0, cpu_s0 = _children_cpu_secs()
    t_step0 = time.perf_counter()

    for _ in range(target_spawn):
        t0 = time.perf_counter()
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except OSError as exc:
            spawn_failed += 1
            ceiling_reason = ceiling_reason or f"spawn failed: {exc}"
            if len(errors) < 5:
                errors.append(str(exc))
            break
        s_ms = (time.perf_counter() - t0) * 1000.0
        live.append((proc, t0, s_ms, b""))

    async def wait_ready(idx: int) -> tuple[int, bool, float, bytes]:
        proc, t0, _, _ = live[idx]
        assert proc.stdout is not None
        try:
            line = await asyncio.wait_for(proc.stdout.readline(), timeout=timeout_secs)
            f_ms = (time.perf_counter() - t0) * 1000.0
            return idx, line == b"READY\n", f_ms, line
        except Exception as exc:  # noqa: BLE001
            if len(errors) < 5:
                errors.append(f"ready timeout/err: {exc}")
            return idx, False, 0.0, b""

    ready_results = await asyncio.gather(*(wait_ready(i) for i in range(len(live))))
    ready_live: list[tuple[asyncio.subprocess.Process, float, float, float, bytes]] = []
    for idx, ok, f_ms, first_bytes in ready_results:
        proc, t0, s_ms, _ = live[idx]
        if ok:
            ready_live.append((proc, t0, s_ms, f_ms, first_bytes))
        else:
            failed += 1
            try:
                proc.kill()
                await proc.wait()
            except ProcessLookupError:
                pass

    boot_wall_s = time.perf_counter() - t_step0
    pids = [p.pid for p, _, _, _, _ in ready_live if p.pid is not None]
    rss_before_idle = _sum_pids_rss_bytes(pids)
    await asyncio.sleep(idle_hold_ms / 1000.0)
    rss_after_idle = _sum_pids_rss_bytes(pids)
    peak_rss = max(v for v in (rss_before_idle or 0, rss_after_idle or 0))

    async def wake_one(
        proc: asyncio.subprocess.Process,
        t0: float,
        s_ms: float,
        f_ms: float,
        prefix: bytes,
    ) -> bool:
        t_wake = time.perf_counter()
        try:
            assert proc.stdin is not None and proc.stdout is not None
            proc.stdin.write(b"ok\n")
            await proc.stdin.drain()
            proc.stdin.close()
            rest = await asyncio.wait_for(proc.stdout.read(), timeout=timeout_secs)
            code = await asyncio.wait_for(proc.wait(), timeout=timeout_secs)
            now = time.perf_counter()
            ok = _validate("idle_shell", code, prefix + rest)
            if ok:
                start_ms.append(s_ms)
                first_out_ms.append(f_ms)
                exit_ms.append((now - t_wake) * 1000.0)
                total_ms.append((now - t0) * 1000.0)
            return ok
        except Exception as exc:  # noqa: BLE001
            if len(errors) < 5:
                errors.append(f"wake err: {exc}")
            try:
                proc.kill()
                await proc.wait()
            except ProcessLookupError:
                pass
            return False

    wake_res = await asyncio.gather(
        *(wake_one(p, t0, s_ms, f_ms, pre) for p, t0, s_ms, f_ms, pre in ready_live)
    )
    for ok in wake_res:
        if ok:
            succeeded += 1
        else:
            failed += 1

    cpu_u1, cpu_s1 = _children_cpu_secs()
    cpu_total_ms = round(((cpu_u1 - cpu_u0) + (cpu_s1 - cpu_s0)) * 1000.0, 3)
    per_proc_rss = (peak_rss // len(ready_live)) if ready_live else None

    return {
        "concurrency": concurrency,
        "requested": concurrency,
        "admitted": len(live),
        "admission_refused": refused,
        "spawn_failed": spawn_failed,
        "idle_live": len(ready_live),
        "succeeded": succeeded,
        "failed": failed,
        "ceiling_hit": refused > 0 or spawn_failed > 0,
        "ceiling_reason": ceiling_reason,
        "wall_ms": round(boot_wall_s * 1000.0, 3),
        "throughput_procs_per_sec": round(succeeded / boot_wall_s, 2) if boot_wall_s > 0 else 0.0,
        "start_ms": summarize_ms(start_ms),
        "first_output_ms": summarize_ms(first_out_ms),
        "exit_ms": summarize_ms(exit_ms),
        "total_ms": summarize_ms(total_ms),
        "children_cpu_total_ms": cpu_total_ms,
        "peak_children_rss_bytes": peak_rss,
        "rss_per_proc_bytes": per_proc_rss,
        "sample_errors": errors,
    }


async def _run_native_busy_step(
    workload: str,
    cmd: list[str],
    concurrency: int,
    waves: int,
    timeout_secs: float,
) -> dict[str, Any]:
    soft_nofile, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
    # stdout + stderr pipes = 2 FDs/proc; bound in-flight spawns safely below RLIMIT_NOFILE.
    max_inflight = max(1, (soft_nofile - 64) // 2) if soft_nofile > 0 else concurrency
    admitted_cap = min(concurrency, max_inflight)
    refused_per_wave = max(0, concurrency - admitted_cap)
    ceiling_reason = (
        f"Host RLIMIT_NOFILE={soft_nofile} caps simultaneous piped processes at {max_inflight}"
        if refused_per_wave > 0
        else None
    )

    start_ms: list[float] = []
    first_out_ms: list[float] = []
    exit_ms: list[float] = []
    total_ms: list[float] = []
    succeeded = 0
    failed = 0
    spawn_failed = 0
    admitted = 0
    errors: list[str] = []

    cpu_u0, cpu_s0 = _children_cpu_secs()
    t_step0 = time.perf_counter()

    async def run_one() -> tuple[bool, bool]:
        t0 = time.perf_counter()
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except OSError as exc:
            if len(errors) < 5:
                errors.append(str(exc))
            return False, True
        s_ms = (time.perf_counter() - t0) * 1000.0
        assert proc.stdout is not None
        try:
            first = await asyncio.wait_for(proc.stdout.read(4096), timeout=timeout_secs)
            f_ms = (time.perf_counter() - t0) * 1000.0 if first else None
            rest = await asyncio.wait_for(proc.stdout.read(), timeout=timeout_secs)
            t_eof = time.perf_counter()
            code = await asyncio.wait_for(proc.wait(), timeout=timeout_secs)
            t_done = time.perf_counter()
            ok = _validate(workload, code, first + rest)
            if ok:
                start_ms.append(s_ms)
                if f_ms is not None:
                    first_out_ms.append(f_ms)
                exit_ms.append((t_eof - t0) * 1000.0)
                total_ms.append((t_done - t0) * 1000.0)
            elif len(errors) < 5:
                errors.append(f"exit={code} out={(first + rest)[:80]!r}")
            return ok, False
        except Exception as exc:  # noqa: BLE001
            if len(errors) < 5:
                errors.append(f"run err: {exc}")
            try:
                proc.kill()
                await proc.wait()
            except ProcessLookupError:
                pass
            return False, False

    for _ in range(waves):
        admitted += admitted_cap
        results = await asyncio.gather(*(run_one() for _ in range(admitted_cap)))
        for ok, is_spawn_err in results:
            if is_spawn_err:
                spawn_failed += 1
            elif ok:
                succeeded += 1
            else:
                failed += 1

    wall_s = time.perf_counter() - t_step0
    cpu_u1, cpu_s1 = _children_cpu_secs()
    cpu_total_s = (cpu_u1 - cpu_u0) + (cpu_s1 - cpu_s0)

    return {
        "concurrency": concurrency,
        "waves": waves,
        "requested": concurrency * waves,
        "admitted": admitted - spawn_failed,
        "admission_refused": refused_per_wave * waves,
        "spawn_failed": spawn_failed,
        "succeeded": succeeded,
        "failed": failed,
        "ceiling_hit": refused_per_wave > 0 or spawn_failed > 0,
        "ceiling_reason": ceiling_reason,
        "wall_ms": round(wall_s * 1000.0, 3),
        "throughput_procs_per_sec": round(succeeded / wall_s, 2) if wall_s > 0 else 0.0,
        "start_ms": summarize_ms(start_ms),
        "first_output_ms": summarize_ms(first_out_ms),
        "exit_ms": summarize_ms(exit_ms),
        "total_ms": summarize_ms(total_ms),
        "children_cpu_total_ms": round(cpu_total_s * 1000.0, 3),
        "children_cores_used": round(cpu_total_s / wall_s, 3) if wall_s > 0 else 0.0,
        "sample_errors": errors,
    }


def run_native_baselines(
    workloads: list[str],
    steps: list[int],
    single_waves: int,
    idle_hold_ms: int,
    timeout_secs: float,
    step_rounds: int = 1,
) -> dict[str, Any]:
    soft_nofile, hard_nofile = _raise_nofile_limit()
    rounds = max(1, step_rounds)
    out: dict[str, Any] = {
        "status": "available",
        "rlimit_nofile_soft": soft_nofile,
        "rlimit_nofile_hard": None if hard_nofile == resource.RLIM_INFINITY else hard_nofile,
        "step_rounds": rounds,
        "workloads": {},
    }
    for w in workloads:
        cmd = _native_cmd_for(w)
        if cmd is None:
            out["workloads"][w] = {
                "status": "unavailable",
                "reason": f"host binary for `{w}` not found on PATH",
            }
            continue
        w_steps = []
        for n in steps:
            round_results = []
            for _ in range(rounds):
                if NATIVE_WORKLOADS[w]["idle"]:
                    res = asyncio.run(_run_native_idle_step(cmd, n, idle_hold_ms, timeout_secs))
                else:
                    waves = single_waves if n == 1 else 1
                    res = asyncio.run(_run_native_busy_step(w, cmd, n, waves, timeout_secs))
                round_results.append(res)
            w_steps.append(_aggregate_native_rounds(round_results))
        out["workloads"][w] = {"status": "available", "cmd": cmd, "steps": w_steps}
    return out


def _docker_image_digest(image: str) -> str | None:
    proc = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", image],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    val = proc.stdout.strip()
    return val or None


async def _run_docker_busy_step(
    workload: str,
    image: str,
    cmd: list[str],
    concurrency: int,
    waves: int,
    memory_mb: int,
    timeout_secs: float,
) -> dict[str, Any]:
    first_out_ms: list[float] = []
    total_ms: list[float] = []
    succeeded = 0
    failed = 0
    errors: list[str] = []
    t_step0 = time.perf_counter()

    async def run_one() -> bool:
        t0 = time.perf_counter()
        argv = [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--cpus",
            "1",
            "-m",
            f"{memory_mb}m",
            image,
            *cmd,
        ]
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            assert proc.stdout is not None and proc.stderr is not None
            first = await asyncio.wait_for(proc.stdout.read(4096), timeout=timeout_secs)
            f_ms = (time.perf_counter() - t0) * 1000.0 if first else None
            rest = await asyncio.wait_for(proc.stdout.read(), timeout=timeout_secs)
            err = await asyncio.wait_for(proc.stderr.read(), timeout=timeout_secs)
            code = await asyncio.wait_for(proc.wait(), timeout=timeout_secs)
            tot_ms = (time.perf_counter() - t0) * 1000.0
            ok = _validate(workload, code, first + rest)
            if ok:
                if f_ms is not None:
                    first_out_ms.append(f_ms)
                total_ms.append(tot_ms)
            elif len(errors) < 5:
                errors.append(f"exit={code} out={(first + rest)[:60]!r} err={err[:100]!r}")
            return ok
        except Exception as exc:  # noqa: BLE001
            if len(errors) < 5:
                errors.append(str(exc))
            return False

    for _ in range(waves):
        res = await asyncio.gather(*(run_one() for _ in range(concurrency)))
        for ok in res:
            if ok:
                succeeded += 1
            else:
                failed += 1

    wall_s = time.perf_counter() - t_step0
    return {
        "concurrency": concurrency,
        "waves": waves,
        "requested": concurrency * waves,
        "succeeded": succeeded,
        "failed": failed,
        "wall_ms": round(wall_s * 1000.0, 3),
        "throughput_containers_per_sec": round(succeeded / wall_s, 2) if wall_s > 0 else 0.0,
        "first_output_ms": summarize_ms(first_out_ms),
        "total_ms": summarize_ms(total_ms),
        "sample_errors": errors,
    }


def run_container_baselines(
    workloads: list[str],
    steps: list[int],
    single_waves: int,
    max_concurrency: int,
    timeout_secs: float,
) -> dict[str, Any]:
    if not shutil.which("docker"):
        return {"status": "unavailable", "reason": "docker binary not installed"}
    info = subprocess.run(
        ["docker", "info", "--format", "{{.ServerVersion}}|{{.OSType}}/{{.Architecture}}|{{.MemTotal}}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if info.returncode != 0:
        return {
            "status": "unavailable",
            "reason": f"docker daemon unreachable: {info.stderr.strip() or info.stdout.strip()}",
        }
    parts = info.stdout.strip().split("|")
    server_ver = parts[0] if len(parts) > 0 else "unknown"
    server_os = parts[1] if len(parts) > 1 else "unknown"
    server_mem = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else None

    image_candidates: dict[str, tuple[list[str], list[str], int]] = {
        "shell_pipeline": (
            ["busybox:1.38-musl", "alpine:3.21", "alpine:latest"],
            NATIVE_WORKLOADS["shell_pipeline"]["cmd"],
            32,
        ),
        "python_json": (
            ["python:3-alpine", "python:3.13-alpine"],
            [
                "python3",
                "-c",
                "import json; d = json.loads('{\"items\":[1,2,3,4,5,6,7,8],\"tag\":\"wasmos\"}'); "
                "print(json.dumps({'count': len(d['items']), 'sum': sum(d['items']), "
                "'tag': d['tag'].upper()}, sort_keys=True))",
            ],
            64,
        ),
        "node_version": (
            ["node:22-alpine", "node:24-alpine", "node:alpine"],
            ["node", "--version"],
            256,
        ),
        "node_script": (
            ["node:22-alpine", "node:24-alpine", "node:alpine"],
            NATIVE_WORKLOADS["node_script"]["cmd"],
            256,
        ),
    }

    report: dict[str, Any] = {
        "status": "available",
        "runtime": "docker",
        "server_version": server_ver,
        "server_platform": server_os,
        "server_memory_bytes": server_mem,
        "max_concurrency_cap": max_concurrency,
        "note": (
            "Docker on macOS runs containers inside a Linux VM; container steps are capped "
            f"at {max_concurrency} concurrent containers to stay within Docker VM limits."
            if platform.system() == "Darwin"
            else f"Container steps capped at {max_concurrency} concurrent containers."
        ),
        "workloads": {},
    }

    for w in workloads:
        if w == "idle_shell":
            report["workloads"][w] = {
                "status": "unavailable",
                "reason": "Interactive stdin/stdout idle-hold benchmark is measured on WasmOS and native host processes; Docker container baseline covers short-lived execution steps.",
            }
            continue
        candidates, cmd, mem_mb = image_candidates[w]
        chosen = None
        digest = None
        for img in candidates:
            d = _docker_image_digest(img)
            if d:
                chosen = img
                digest = d
                break
        if chosen is None:
            report["workloads"][w] = {
                "status": "unavailable",
                "reason": f"No local Docker image found among {candidates}; run separate provisioning (`docker pull`) to include.",
            }
            continue
        w_steps = []
        for n in steps:
            if n > max_concurrency:
                w_steps.append(
                    {
                        "concurrency": n,
                        "status": "capped",
                        "reason": f"Skipped above container safety cap ({max_concurrency})",
                    }
                )
                continue
            waves = single_waves if n == 1 else 1
            w_steps.append(
                asyncio.run(
                    _run_docker_busy_step(w, chosen, cmd, n, waves, mem_mb, timeout_secs)
                )
            )
        report["workloads"][w] = {
            "status": "available",
            "image": chosen,
            "image_id": digest,
            "memory_limit_mb": mem_mb,
            "steps": w_steps,
        }
    return report


def probe_microvm_baseline() -> dict[str, Any]:
    tools = ["firecracker", "cloud-hypervisor", "vfkit", "tart", "limactl", "container"]
    found = [t for t in tools if shutil.which(t)]
    sys_name = platform.system().lower()
    arch = platform.machine()
    if not found:
        return {
            "status": "unavailable",
            "checked_tools": tools,
            "found_tools": [],
            "reason": (
                f"No supported microVM runner installed on {sys_name}/{arch} "
                "(e.g., Firecracker requires Linux KVM; none of firecracker, "
                "cloud-hypervisor, vfkit, tart, limactl, or Apple container CLI were found)."
            ),
        }
    return {
        "status": "unavailable",
        "checked_tools": tools,
        "found_tools": found,
        "reason": (
            f"Found {found} on {sys_name}/{arch}, but no pre-provisioned comparable Linux microVM "
            "rootfs/kernel image is configured for automated non-interactive execution."
        ),
    }
