#!/usr/bin/env python3
"""Markdown report generator for SUB-2761 capacity & latency benchmark results."""

from __future__ import annotations

from typing import Any


def _mib(val: int | None) -> str:
    if val is None:
        return "n/a"
    return f"{val / (1024 * 1024):.2f} MiB"


def _kib_or_mib(val: int | None) -> str:
    if val is None:
        return "n/a"
    if abs(val) < 1024 * 1024:
        return f"{val / 1024:.1f} KiB"
    return f"{val / (1024 * 1024):.2f} MiB"


def _ms(val: float | None) -> str:
    if val is None:
        return "n/a"
    return f"{val:.2f}"


def _fmt_lat(summary: dict[str, Any] | None) -> str:
    if not summary or summary.get("count", 0) == 0:
        return "n/a"
    return f"{_ms(summary.get('p50_ms'))} / {_ms(summary.get('p95_ms'))} / {_ms(summary.get('p99_ms'))}"


def _fmt_thr_spread(val: float, spread: dict[str, Any] | None, min_key: str, max_key: str) -> str:
    if not spread or spread.get("rounds", 1) <= 1:
        return f"{val:.2f}"
    lo = spread.get(min_key)
    hi = spread.get(max_key)
    if lo is None or hi is None:
        return f"{val:.2f}"
    return f"{val:.2f} ({lo:.2f}–{hi:.2f})"


def _fmt_ms_spread(val: float | None, spread: dict[str, Any] | None, min_key: str, max_key: str) -> str:
    if val is None:
        return "n/a"
    if not spread or spread.get("rounds", 1) <= 1:
        return _ms(val)
    lo = spread.get(min_key)
    hi = spread.get(max_key)
    if lo is None or hi is None:
        return _ms(val)
    return f"{val:.2f} ({lo:.2f}–{hi:.2f})"


def render_markdown_report(data: dict[str, Any]) -> str:
    env = data["environment"]
    cfg = data["benchmark_config"]
    lines: list[str] = []

    lines.append("# WasmOS Embedded Capacity & Latency Benchmarks (SUB-2761)")
    lines.append("")
    lines.append(
        "Reproducible capacity, startup latency, CPU, shared-vs-incremental memory, admission "
        "ceiling, and repeated-teardown retention measurements for applications embedding "
        "`wasmos-vm` in a single host process."
    )
    lines.append("")

    # Environment & Configuration
    lines.append("## 1. Environment & Configuration")
    lines.append("")
    lines.append("| Parameter | Value |")
    lines.append("|---|---|")
    lines.append(f"| CPU | `{env.get('cpu_model', 'unknown')}` ({env.get('cpu_count', '?')} logical cores) |")
    lines.append(f"| Host RAM | {_mib(env.get('host_memory_bytes'))} |")
    lines.append(f"| Host OS / Arch | `{env.get('os', '?')} {env.get('os_release', '')} ({env.get('arch', '?')})` |")
    lines.append(f"| Git Revision | `{env.get('git_commit', 'unknown')}` (dirty: `{env.get('git_dirty', '?')}`) |")
    lines.append(f"| Rust / Wasmtime | `{env.get('rustc_version', 'unknown')}` / Wasmtime `49.0.6` |")
    lines.append(f"| Host Worker Threads | `{cfg.get('workers')}` |")
    first_rep = next(
        (m.get("prepared_in_memory") for m in data.get("wasmos", {}).values() if m.get("prepared_in_memory")),
        None,
    )
    if first_rep and "config" in first_rep and "caller_threads" in first_rep["config"]:
        lines.append(f"| Caller Runtime Threads | `{first_rep['config']['caller_threads']}` |")
    lines.append(f"| Per-OS vCPUs | `{cfg.get('vcpus')}` |")
    lines.append(f"| Admission Policy | `{cfg.get('admission_policy')}` |")
    lines.append(f"| Concurrency Steps | `{cfg.get('concurrency_steps')}` |")
    if cfg.get("step_rounds"):
        lines.append(f"| Rounds per Step | `{cfg.get('step_rounds')}` (median + min–max spread) |")
    lines.append(f"| Single-OS Waves / Warmup | `{cfg.get('single_waves')}` waves / `{cfg.get('warmup')}` warmup |")
    lines.append(f"| Idle Hold Window | `{cfg.get('idle_hold_ms')} ms` |")
    lines.append(f"| Teardown Retention Probe | `{cfg.get('teardown_rounds')}` rounds x `{cfg.get('teardown_batch')}` OSes (clean Host, 1 warmup batch) |")
    lines.append(f"| Module Cache / Disk Cache | `{cfg.get('module_cache_mb')} MiB` / `{cfg.get('disk_cache_mb')} MiB` |")
    if first_rep and "config" in first_rep:
        hc = first_rep["config"]
        task_gib = hc.get("task_size_bytes", 0) / (1024 ** 3)
        fiber_mib = hc.get("fiber_stack_size_bytes", 0) / (1024 ** 2)
        admit_gib = (hc.get("admission_capacity_bytes") or 0) / (1024 ** 3)
        lines.append(f"| Admission Capacity | `{admit_gib:.2f} GiB` (`OS_OVERHEAD` = `{hc.get('os_overhead_bytes', 0) // (1024 * 1024)} MiB`) |")
        max_procs = hc.get("max_processes")
        va_note = f" (admits up to `{max_procs}` guest processes)" if max_procs else ""
        lines.append(f"| `TASK_SIZE` / Fiber Stack | `{task_gib:.0f} GiB`{va_note} / `{fiber_mib:.0f} MiB` |")
        lines.append(f"| Host `RLIMIT_NOFILE` / `max_map_count` | `{hc.get('host_open_files_limit')}` / `{hc.get('host_mapping_limit')}` |")
    lines.append("")
    if first_rep and "config" in first_rep:
        hc = first_rep["config"]
        task_gib = hc.get("task_size_bytes", 0) / (1024 ** 3)
        admit_gib = (hc.get("admission_capacity_bytes") or 0) / (1024 ** 3)
        max_procs = hc.get("max_processes")
        lines.append(
            f"**Settings reaching 1,000 concurrent OSes:** With `TASK_SIZE={task_gib:.0f} GiB` "
            f"(default since SUB-2945{f', admitting up to {max_procs} guest processes per Host' if max_procs else ''}), "
            f"1,000 concurrent `idle_shell` and `shell_pipeline` OSes (`32 MiB` limit + `2 MiB` overhead = `34 MiB` each, "
            f"`33.2 GiB` total) fit within both the `{admit_gib:.2f} GiB` memory admission cap and host address space. "
            f"`python_json` (`66 MiB`/OS) and `node_*` (`258 MiB`/OS) are bounded cleanly by `HostShare` memory admission "
            f"(`floor({admit_gib:.2f} GiB / cost)`)."
        )
        lines.append("")

    # Image digests
    digests = data.get("image_digests", {})
    if digests:
        lines.append("### Images & Manifest Digests")
        lines.append("")
        lines.append("| Workload(s) | Image Reference | Manifest Digest | Memory Limit |")
        lines.append("|---|---|---|---|")
        for key, info in digests.items():
            lines.append(
                f"| `{key}` | `{info.get('image')}` | `{info.get('digest') or 'local-archive'}` | `{info.get('memory_mb')} MiB` |"
            )
        lines.append("")

    # Separate provisioning section
    prov = data.get("provisioning", {})
    lines.append("## 2. Remote Provisioning (Separated from Execution)")
    lines.append("")
    if prov.get("performed"):
        lines.append(f"Provisioning pulled images separately before benchmark timing (`{prov.get('total_ms', 0):.1f} ms` total).")
    else:
        lines.append(f"No remote pull performed during benchmark execution (`{prov.get('note', 'used pre-existing local store')}`).")
    lines.append("")

    # Cache Mode Separation
    lines.append("## 3. Cache Mode Comparison (Concurrency = 1)")
    lines.append("")
    lines.append(
        "Separates **empty compilation cache** (cold compile from Wasm/ELF), "
        "**populated disk cache** (fresh `Host`, zero-copy `.cwasm` `mmap` load from disk), "
        "and **prepared in-memory host** (pre-loaded `BaseImage` + warm in-memory `ModuleCache`). "
        "All latency percentiles cover **succeeded OSes only**; multi-round rows report median `(min–max)` across rounds. "
        "For `idle_shell`, `Exit p50` is wake-to-exit latency and `Total p50` includes the idle hold window."
    )
    lines.append("")
    lines.append(
        "| Workload | Cache Mode | Image Load (ms) | Create p50 (ms) | Start p50 (ms) | "
        "First Output p50 (ms) | Exit p50 (ms) | Teardown p50 (ms) | Total p50 (ms) |"
    )
    lines.append("|---|---|---:|---:|---:|---:|---:|---:|---:|")
    wasmos = data.get("wasmos", {})
    for workload, modes in wasmos.items():
        for mode_name in ("empty_cache", "populated_disk_cache", "prepared_in_memory"):
            rep = modes.get(mode_name)
            if not rep:
                continue
            step1 = next((s for s in rep.get("steps", []) if s["concurrency"] == 1), None)
            if not step1:
                continue
            img_ms = rep.get("image_load", {}).get("load_ms")
            sp = step1.get("spread")
            first_str = _fmt_ms_spread(
                step1["first_output_ms"].get("p50_ms"),
                sp,
                "first_output_p50_min_ms",
                "first_output_p50_max_ms",
            )
            total_str = _fmt_ms_spread(
                step1["total_ms"].get("p50_ms"),
                sp,
                "total_p50_min_ms",
                "total_p50_max_ms",
            )
            lines.append(
                f"| `{workload}` | `{mode_name}` | {_ms(img_ms)} | "
                f"{_ms(step1['create_ms'].get('p50_ms'))} | {_ms(step1['start_ms'].get('p50_ms'))} | "
                f"{first_str} | {_ms(step1['exit_ms'].get('p50_ms'))} | "
                f"{_ms(step1['teardown_ms'].get('p50_ms'))} | {total_str} |"
            )
    lines.append("")

    # Concurrency Scaling (Prepared In-Memory Host)
    lines.append("## 4. Concurrency Scaling: Admitted vs. Idle vs. Concurrent Work (Prepared In-Memory Host)")
    lines.append("")
    lines.append(
        "Each concurrency step reports the median-throughput round across repeated runs, with "
        "`(min–max)` throughput spread across rounds. Latency percentiles are computed over succeeded OSes only."
    )
    lines.append("")
    lines.append(
        "| Workload | Target N | Admitted | Refused | Idle Live | Succeeded | Failed | "
        "Throughput (OS/s) | First Out p50/p95/p99 (ms) | Total p50/p95/p99 (ms) | "
        "Busy CPU (cores) | Idle CPU (cores) | Ceiling |"
    )
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|")
    for workload, modes in wasmos.items():
        rep = modes.get("prepared_in_memory")
        if not rep:
            continue
        for s in rep.get("steps", []):
            o = s["outcomes"]
            failed = (
                o["create_failed"]
                + o["start_failed"]
                + o["oom_killed"]
                + o["failed_exit"]
                + o["output_mismatch"]
                + o["timed_out"]
            )
            idle_live_str = str(o["idle_live"]) if workload == "idle_shell" else "-"
            idle_cpu_str = (
                f"{s['idle_cpu']['host_cores_used']:.3f}"
                if s.get("idle_cpu") and s["idle_cpu"].get("host_cores_used") is not None
                else "-"
            )
            busy_cpu_str = (
                f"{s['busy_cpu']['host_cores_used']:.2f}"
                if s.get("busy_cpu") and s["busy_cpu"].get("host_cores_used") is not None
                else "n/a"
            )
            ceil = "admission" if o["admission_refused"] > 0 else ("runtime" if o["ceiling_hit"] else "none")
            thr_str = _fmt_thr_spread(
                s["throughput_oses_per_sec"],
                s.get("spread"),
                "throughput_min_oses_per_sec",
                "throughput_max_oses_per_sec",
            )
            lines.append(
                f"| `{workload}` | {s['concurrency']} | {o['admitted']} | {o['admission_refused']} | "
                f"{idle_live_str} | {o['succeeded']} | {failed} | {thr_str} | "
                f"{_fmt_lat(s['first_output_ms'])} | {_fmt_lat(s['total_ms'])} | "
                f"{busy_cpu_str} | {idle_cpu_str} | {ceil} |"
            )
    lines.append("")

    # Resource ceilings & failure diagnostics
    ceiling_rows: list[str] = []
    for workload, modes in wasmos.items():
        rep = modes.get("prepared_in_memory")
        if not rep:
            continue
        task_gib = rep.get("config", {}).get("task_size_bytes", 0) / (1024 ** 3)
        for s in rep.get("steps", []):
            o = s["outcomes"]
            failed = (
                o["create_failed"]
                + o["start_failed"]
                + o["oom_killed"]
                + o["failed_exit"]
                + o["output_mismatch"]
                + o["timed_out"]
            )
            if not o["ceiling_hit"] and failed == 0:
                continue
            reasons: list[str] = []
            if o["admission_refused"] > 0:
                reasons.append(f"admission refused {o['admission_refused']} (`Oversubscribed`)")
            if o["start_failed"] > 0:
                reasons.append(f"start failed {o['start_failed']}")
            if o["failed_exit"] > 0:
                reasons.append(f"non-zero exit {o['failed_exit']}")
            if o["oom_killed"] > 0:
                reasons.append(f"OOM killed {o['oom_killed']}")
            if o["timed_out"] > 0:
                reasons.append(f"timed out {o['timed_out']}")
            sample = "; ".join(o.get("sample_errors", [])[:2]).replace("\n", " ").replace("|", "/")
            if len(sample) > 180:
                sample = sample[:177] + "..."
            ceiling_rows.append(
                f"| `{workload}` | {s['concurrency']} | {o['admitted']} | {o['succeeded']} | "
                f"{', '.join(reasons)} | `{sample}` (task_size={task_gib:.0f} GiB) |"
            )
    if ceiling_rows:
        lines.append("### Observed Ceilings & Failure Breakdown")
        lines.append("")
        lines.append(
            "| Workload | Target N | Admitted | Succeeded | Breakdown | First Error / Resource Ceiling |"
        )
        lines.append("|---|---:|---:|---:|---|---|")
        lines.extend(ceiling_rows)
        lines.append("")

    # Shared vs Incremental Memory
    lines.append("## 5. Shared Baseline vs. Incremental Resident Memory (Prepared In-Memory Host)")
    lines.append("")
    lines.append(
        "Distinguishes fixed **shared host baseline** (Engine, Linker, compiled `ModuleCache`, "
        "unpacked `BaseImage` after warmup) from **incremental memory** added per simultaneously live OS "
        "(`Peak Live` = peak booted OSes alive at once; for fast-exiting batches where earlier OSes "
        "complete before later ones start, `Peak Live` can be smaller than `Admitted`)."
    )
    lines.append("")
    lines.append(
        "| Workload | Target N | Admitted | Peak Live | Shared Base RSS | Peak RSS | "
        "Incremental RSS | Incr. RSS / Live OS | Incr. Private / Live OS | Committed / Live OS | Guest Budget Peak / OS |"
    )
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for workload, modes in wasmos.items():
        rep = modes.get("prepared_in_memory")
        if not rep:
            continue
        for s in rep.get("steps", []):
            m = s["memory"]
            o = s["outcomes"]
            denom = m.get("concurrent_oses_denominator")
            if denom is None:
                denom = o["idle_live"] if workload == "idle_shell" else o["admitted"]
            peak_live = m.get("peak_live_oses") or denom
            inc_rss_live = m.get("incremental_rss_per_live_os_bytes")
            if inc_rss_live is None:
                inc_rss_live = m.get("incremental_rss_per_os_bytes")
            inc_priv_live = m.get("incremental_private_per_live_os_bytes")
            if inc_priv_live is None:
                inc_priv_live = m.get("incremental_private_per_os_bytes")
            comm_live = m.get("committed_per_live_os_bytes")
            if comm_live is None:
                comm_live = m.get("committed_per_os_bytes")
            lines.append(
                f"| `{workload}` | {s['concurrency']} | {denom} | {peak_live} | "
                f"{_mib(m.get('shared_baseline_rss_bytes'))} | "
                f"{_mib(m['peak'].get('peak_rss_bytes'))} | "
                f"{_mib(m.get('incremental_rss_total_bytes'))} | "
                f"{_kib_or_mib(inc_rss_live)} | "
                f"{_kib_or_mib(inc_priv_live)} | "
                f"{_kib_or_mib(comm_live)} | "
                f"{_kib_or_mib(m.get('guest_budget_peak_per_os_bytes'))} |"
            )
    lines.append("")

    # Repeated Teardown Retention
    lines.append("## 6. Resources Retained After Repeated Teardown")
    lines.append("")
    lines.append(
        "| Workload | Rounds x Batch | Retained RSS Delta | Retained Private Delta | "
        "Live Addr Spaces | Committed Bytes | Live OSes | Admitted Memory | Open FDs Delta |"
    )
    lines.append("|---|---|---|---|---:|---:|---:|---:|---:|")
    for workload, modes in wasmos.items():
        rep = modes.get("prepared_in_memory")
        if not rep or not rep.get("teardown_retention"):
            continue
        tr = rep["teardown_retention"]
        lines.append(
            f"| `{workload}` | {tr['rounds_completed']} x {tr['batch_size']} | "
            f"{_kib_or_mib(tr.get('retained_rss_delta_bytes'))} | "
            f"{_kib_or_mib(tr.get('retained_private_delta_bytes'))} | "
            f"{tr['retained_live_address_spaces']} | {tr['retained_committed_bytes']} | "
            f"{tr['retained_os_count']} | {tr['retained_admitted_memory_bytes']} | "
            f"{tr.get('retained_open_fds_delta')} |"
        )
    lines.append("")

    # Baselines Comparison
    lines.append("## 7. Baselines: Native Processes, Containers & MicroVMs")
    lines.append("")
    native = data.get("baselines", {}).get("native", {})
    if native.get("status") == "available":
        lines.append("### Native Host Processes")
        lines.append("")
        nofile = native.get("rlimit_nofile_soft")
        n_rounds = native.get("step_rounds", 1)
        if nofile is not None:
            lines.append(
                f"Harness raised soft `RLIMIT_NOFILE` to `{nofile}` ({n_rounds} rounds per step; "
                f"median throughput with `(min–max)` spread)."
            )
            lines.append("")
        lines.append(
            "| Workload | Target N | Admitted | Refused | Succeeded | Throughput (proc/s) | "
            "First Out p50/p95/p99 (ms) | Total p50/p95/p99 (ms) | Ceiling |"
        )
        lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---|")
        for w, info in native.get("workloads", {}).items():
            if info.get("status") != "available":
                lines.append(f"| `{w}` | - | - | - | - | - | unavailable ({info.get('reason')}) | - | - |")
                continue
            for s in info.get("steps", []):
                ceil = s.get("ceiling_reason") or "none"
                thr_str = _fmt_thr_spread(
                    s["throughput_procs_per_sec"],
                    s.get("spread"),
                    "throughput_min_procs_per_sec",
                    "throughput_max_procs_per_sec",
                )
                lines.append(
                    f"| `{w}` | {s['concurrency']} | {s['admitted']} | {s['admission_refused']} | "
                    f"{s['succeeded']} | {thr_str} | "
                    f"{_fmt_lat(s['first_output_ms'])} | {_fmt_lat(s['total_ms'])} | {ceil} |"
                )
        lines.append("")

    docker = data.get("baselines", {}).get("container", {})
    lines.append("### Container Baseline (Docker)")
    lines.append("")
    if docker.get("status") != "available":
        lines.append(f"Unavailable: `{docker.get('reason', 'not run')}`.")
    else:
        lines.append(
            f"Docker `{docker.get('server_version')}` (`{docker.get('server_platform')}`). "
            f"{docker.get('note', '')}"
        )
        lines.append("")
        lines.append(
            "| Workload | Image | Target N | Succeeded | Throughput (c/s) | "
            "First Out p50/p95/p99 (ms) | Total p50/p95/p99 (ms) | Status |"
        )
        lines.append("|---|---|---:|---:|---:|---:|---:|---|")
        for w, info in docker.get("workloads", {}).items():
            if info.get("status") != "available":
                lines.append(f"| `{w}` | - | - | - | - | - | - | unavailable: {info.get('reason')} |")
                continue
            for s in info.get("steps", []):
                if s.get("status") == "capped":
                    lines.append(
                        f"| `{w}` | `{info['image']}` | {s['concurrency']} | - | - | - | - | "
                        f"capped: {s['reason']} |"
                    )
                else:
                    lines.append(
                        f"| `{w}` | `{info['image']}` | {s['concurrency']} | {s['succeeded']}/{s['requested']} | "
                        f"{s['throughput_containers_per_sec']:.2f} | "
                        f"{_fmt_lat(s['first_output_ms'])} | {_fmt_lat(s['total_ms'])} | ok |"
                    )
    lines.append("")

    microvm = data.get("baselines", {}).get("microvm", {})
    lines.append("### MicroVM Baseline")
    lines.append("")
    lines.append(
        f"**Status:** `{microvm.get('status', 'unavailable')}` — {microvm.get('reason', 'not available on this host').rstrip('.')}."
    )
    lines.append("")

    # Reproduction
    lines.append("## 8. Reproduction")
    lines.append("")
    lines.append("```sh")
    lines.append("# Fast CI smoke check (offline, committed busybox fixture):")
    lines.append("cargo build --release -p wasmos-cli --example capacity_bench")
    lines.append("python3 tests/bench/capacity_1000.py --smoke --bench target/release/examples/capacity_bench")
    lines.append("")
    lines.append("# Full 1..1,000 capacity suite (requires pulled WasmOS images in ~/.wasmos):")
    lines.append("python3 tests/bench/capacity_1000.py \\")
    lines.append("  --bench target/release/examples/capacity_bench \\")
    lines.append("  --store-dir ~/.wasmos \\")
    lines.append("  --json docs/benchmarks/sub-2761-capacity-results.json \\")
    lines.append("  --report docs/benchmarks/capacity-1000.md")
    lines.append("```")
    lines.append("")
    return "\n".join(lines)
