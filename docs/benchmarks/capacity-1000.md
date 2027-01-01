# WasmOS Embedded Capacity & Latency Benchmarks (SUB-2761)

Reproducible capacity, startup latency, CPU, shared-vs-incremental memory, admission ceiling, and repeated-teardown retention measurements for applications embedding `wasmos-vm` in a single host process.

## 1. Environment & Configuration

| Parameter | Value |
|---|---|
| CPU | `Apple M4 Pro` (14 logical cores) |
| Host RAM | 49152.00 MiB |
| Host OS / Arch | `Darwin 25.4.0 (arm64)` |
| Git Revision | `2c13de5e1031` (dirty: `True`) |
| Rust / Wasmtime | `rustc 1.98.1 (48a229cea 2026-09-01)` / Wasmtime `49.0.6` |
| Host Worker Threads | `14` |
| Per-OS vCPUs | `1` |
| Admission Policy | `host_share(80%)` |
| Concurrency Steps | `[1, 10, 100, 1000]` |
| Single-OS Waves / Warmup | `5` waves / `2` warmup |
| Idle Hold Window | `2000 ms` |
| Teardown Retention Probe | `5` rounds x `20` OSes |
| Module Cache / Disk Cache | `512 MiB` / `2048 MiB` |
| Admission Capacity | `38.40 GiB` (`OS_OVERHEAD` = `2 MiB`) |
| `TASK_SIZE` / Fiber Stack | `256 GiB` / `256 MiB` |
| Host `RLIMIT_NOFILE` / `max_map_count` | `2560` / `None` |

### Images & Manifest Digests

| Workload(s) | Image Reference | Manifest Digest | Memory Limit |
|---|---|---|---|
| `idle_shell` | `ghcr.io/wasmos-pkgs/wasmos:v2` | `sha256:ebf99314a4d7a3f46a086c2d4c6f1a6808467499ff8337b6e6575e35d15f2a77` | `32 MiB` |
| `shell_pipeline` | `ghcr.io/wasmos-pkgs/wasmos:v2` | `sha256:ebf99314a4d7a3f46a086c2d4c6f1a6808467499ff8337b6e6575e35d15f2a77` | `32 MiB` |
| `python_json` | `ghcr.io/wasmos-pkgs/wasmos-python:v2-3.13` | `sha256:e30ee0de514be7010ef1a680b624631c11bee4f085dffdea061025efa5fa5344` | `64 MiB` |
| `node_version` | `ghcr.io/wasmos-pkgs/wasmos-node:v2-26` | `sha256:17d062e2a38ce814d0872505cc8c0b01fbc61323a1093c6c178d924d99407eb7` | `256 MiB` |
| `node_script` | `ghcr.io/wasmos-pkgs/wasmos-node:v2-26` | `sha256:17d062e2a38ce814d0872505cc8c0b01fbc61323a1093c6c178d924d99407eb7` | `256 MiB` |

## 2. Remote Provisioning (Separated from Execution)

No remote pull performed during benchmark execution (`used pre-existing local OCI store at /Users/somdoron/.wasmos; no remote network pull during benchmark`).

## 3. Cache Mode Comparison (Concurrency = 1)

Separates **empty compilation cache** (cold compile from Wasm/ELF), **populated disk cache** (fresh `Host`, zero-copy `.cwasm` `mmap` load from disk), and **prepared in-memory host** (pre-loaded `BaseImage` + warm in-memory `ModuleCache`). For `idle_shell`, `Exit p50` is wake-to-exit latency and `Total p50` includes the idle hold window.

| Workload | Cache Mode | Image Load (ms) | Create p50 (ms) | Start p50 (ms) | First Output p50 (ms) | Exit p50 (ms) | Teardown p50 (ms) | Total p50 (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `idle_shell` | `empty_cache` | 7.56 | 4.10 | 101.94 | 108.33 | 3.56 | 0.52 | 363.88 |
| `idle_shell` | `populated_disk_cache` | 6.47 | 0.27 | 4.18 | 4.79 | 2.50 | 0.12 | 258.91 |
| `idle_shell` | `prepared_in_memory` | 5.64 | 0.17 | 0.48 | 0.76 | 2.47 | 0.13 | 2004.89 |
| `shell_pipeline` | `empty_cache` | 4.04 | 0.18 | 90.65 | 96.86 | 97.41 | 0.03 | 97.44 |
| `shell_pipeline` | `populated_disk_cache` | 3.98 | 0.16 | 2.57 | 7.82 | 8.36 | 0.03 | 8.39 |
| `shell_pipeline` | `prepared_in_memory` | 4.50 | 0.10 | 0.23 | 4.52 | 4.96 | 0.02 | 4.99 |
| `python_json` | `empty_cache` | 13.73 | 1.31 | 793.67 | 1006.98 | 1012.21 | 0.20 | 1012.40 |
| `python_json` | `populated_disk_cache` | 10.33 | 1.35 | 24.38 | 223.06 | 228.17 | 0.17 | 228.34 |
| `python_json` | `prepared_in_memory` | 10.60 | 1.15 | 4.57 | 200.49 | 205.46 | 0.19 | 205.64 |
| `node_version` | `empty_cache` | 137.71 | 7.65 | 12680.01 | 12689.78 | 12692.44 | 0.77 | 12693.21 |
| `node_version` | `populated_disk_cache` | 102.79 | 7.57 | 375.73 | 385.23 | 387.89 | 5.44 | 393.33 |
| `node_version` | `prepared_in_memory` | 103.27 | 7.20 | 26.97 | 34.94 | 36.95 | 0.72 | 37.69 |
| `node_script` | `empty_cache` | 104.83 | 7.58 | 12649.62 | 12923.82 | 12931.20 | 0.73 | 12931.94 |
| `node_script` | `populated_disk_cache` | 104.06 | 8.26 | 383.93 | 651.18 | 658.58 | 6.54 | 665.12 |
| `node_script` | `prepared_in_memory` | 108.38 | 6.91 | 26.79 | 268.19 | 274.21 | 0.72 | 274.92 |

## 4. Concurrency Scaling: Admitted vs. Idle vs. Concurrent Work (Prepared In-Memory Host)

| Workload | Target N | Admitted | Refused | Idle Live | Succeeded | Failed | Throughput (OS/s) | First Out p50/p95/p99 (ms) | Total p50/p95/p99 (ms) | Busy CPU (cores) | Idle CPU (cores) | Ceiling |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `idle_shell` | 1 | 1 | 0 | 1 | 1 | 0 | 1279.52 | 0.76 / 0.76 / 0.76 | 2004.89 / 2004.89 / 2004.89 | 1.03 | 0.015 | none |
| `idle_shell` | 10 | 10 | 0 | 10 | 10 | 0 | 869.17 | 10.23 / 11.08 / 11.08 | 2023.04 / 2025.97 / 2025.97 | 1.20 | 0.015 | none |
| `idle_shell` | 100 | 100 | 0 | 100 | 100 | 0 | 2034.24 | 40.81 / 47.66 / 48.12 | 2152.20 / 2225.16 / 2225.54 | 1.20 | 0.017 | none |
| `idle_shell` | 1000 | 1000 | 0 | 508 | 508 | 492 | 2285.11 | 203.92 / 218.15 / 219.27 | 2811.81 / 3026.03 / 3045.90 | 1.18 | 0.028 | runtime |
| `shell_pipeline` | 1 | 5 | 0 | - | 5 | 0 | 197.64 | 4.52 / 4.62 / 4.62 | 4.99 / 5.15 / 5.15 | 1.02 | - | none |
| `shell_pipeline` | 10 | 10 | 0 | - | 10 | 0 | 82.53 | 95.12 / 109.17 / 109.17 | 114.71 / 119.69 / 119.69 | 7.85 | - | none |
| `shell_pipeline` | 100 | 100 | 0 | - | 100 | 0 | 65.68 | 1218.43 / 1490.68 / 1514.95 | 1292.31 / 1513.42 / 1518.82 | 9.94 | - | none |
| `shell_pipeline` | 1000 | 1000 | 0 | - | 174 | 826 | 47.01 | 3082.68 / 3609.05 / 3673.38 | 654.26 / 3541.18 / 3666.63 | 9.95 | - | runtime |
| `python_json` | 1 | 5 | 0 | - | 5 | 0 | 4.86 | 200.49 / 200.82 / 200.82 | 205.64 / 206.00 / 206.00 | 1.00 | - | none |
| `python_json` | 10 | 10 | 0 | - | 10 | 0 | 1.57 | 6344.72 / 6361.38 / 6361.38 | 6355.93 / 6369.72 / 6369.72 | 9.88 | - | none |
| `python_json` | 100 | 100 | 0 | - | 100 | 0 | 1.80 | 54537.36 / 55500.04 / 55542.66 | 54711.78 / 55508.39 / 55554.38 | 12.07 | - | none |
| `python_json` | 1000 | 595 | 405 | - | 0 | 595 | 0.00 | n/a | 184503.32 / 189352.39 / 189783.38 | 12.11 | - | admission |
| `node_version` | 1 | 5 | 0 | - | 5 | 0 | 25.91 | 34.94 / 36.45 / 36.45 | 37.69 / 39.36 / 39.36 | 1.00 | - | none |
| `node_version` | 10 | 10 | 0 | - | 10 | 0 | 29.05 | 306.14 / 331.25 / 331.25 | 306.68 / 331.80 / 331.80 | 1.08 | - | none |
| `node_version` | 100 | 100 | 0 | - | 100 | 0 | 28.77 | 3057.99 / 3346.29 / 3371.44 | 3058.52 / 3346.84 / 3372.01 | 1.08 | - | none |
| `node_version` | 1000 | 152 | 848 | - | 152 | 0 | 27.14 | 4963.71 / 5407.25 / 5446.69 | 4964.26 / 5407.80 / 5447.26 | 1.07 | - | admission |
| `node_script` | 1 | 5 | 0 | - | 5 | 0 | 3.64 | 268.19 / 269.42 / 269.42 | 274.92 / 276.33 / 276.33 | 1.00 | - | none |
| `node_script` | 10 | 10 | 0 | - | 10 | 0 | 15.31 | 496.14 / 563.57 / 563.57 | 504.06 / 570.64 / 570.64 | 5.26 | - | none |
| `node_script` | 100 | 100 | 0 | - | 100 | 0 | 21.12 | 4083.04 / 4360.19 / 4385.38 | 4083.76 / 4360.81 / 4385.94 | 9.51 | - | none |
| `node_script` | 1000 | 152 | 848 | - | 152 | 0 | 20.21 | 6675.22 / 7080.81 / 7120.69 | 6675.78 / 7081.40 / 7121.27 | 9.43 | - | admission |

### Observed Ceilings & Failure Breakdown

| Workload | Target N | Admitted | Succeeded | Breakdown | First Error / Resource Ceiling |
|---|---:|---:|---:|---|---|
| `idle_shell` | 1000 | 1000 | 508 | start failed 492 | `start: OS memory budget exhausted: host reserve failed: Cannot allocate memory (os error 12)` (task_size=256 GiB) |
| `shell_pipeline` | 1000 | 1000 | 174 | start failed 639, non-zero exit 160 | `start: OS memory budget exhausted: host reserve failed: Cannot allocate memory (os error 12); unexpected outcome Exited(2) (stderr: /bin/sh: can't fork: Out of memory)` (task_size=256 GiB) |
| `python_json` | 1000 | 595 | 0 | admission refused 405 (`Oversubscribed`), start failed 87, timed out 508 | `Oversubscribed: the Host has no room for this OS: its memory limit plus 2 MiB of overhead is 66 MiB, but the Host's OSes already hold 38.3 GiB of the 38.3 GiB it admits (`HostCo...` (task_size=256 GiB) |
| `node_version` | 1000 | 152 | 152 | admission refused 848 (`Oversubscribed`) | `Oversubscribed: the Host has no room for this OS: its memory limit plus 2 MiB of overhead is 258 MiB, but the Host's OSes already hold 38.2 GiB of the 38.3 GiB it admits (`HostC...` (task_size=256 GiB) |
| `node_script` | 1000 | 152 | 152 | admission refused 848 (`Oversubscribed`) | `Oversubscribed: the Host has no room for this OS: its memory limit plus 2 MiB of overhead is 258 MiB, but the Host's OSes already hold 38.2 GiB of the 38.3 GiB it admits (`HostC...` (task_size=256 GiB) |

## 5. Shared Baseline vs. Incremental Resident Memory (Prepared In-Memory Host)

Distinguishes fixed **shared host baseline** (Engine, Linker, compiled `ModuleCache`, unpacked `BaseImage`) from **incremental memory** added per concurrent OS (total RSS, private footprint, hostmem committed bytes, and guest budget peak).

| Workload | Target N | Live/Admitted | Shared Base RSS | Peak RSS | Incremental RSS | Incr. RSS / OS | Incr. Private / OS | Committed / OS | Guest Budget Peak / OS |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `idle_shell` | 1 | 1 | 56.14 MiB | 56.50 MiB | 0.36 MiB | 368.0 KiB | 400.1 KiB | 1.38 MiB | 5.51 MiB |
| `idle_shell` | 10 | 10 | 56.14 MiB | 61.70 MiB | 5.56 MiB | 569.6 KiB | 636.9 KiB | 1.38 MiB | 5.51 MiB |
| `idle_shell` | 100 | 100 | 56.14 MiB | 110.86 MiB | 54.72 MiB | 560.3 KiB | 621.4 KiB | 1.38 MiB | 5.51 MiB |
| `idle_shell` | 1000 | 508 | 56.14 MiB | 418.50 MiB | 362.36 MiB | 730.4 KiB | 653.6 KiB | 1.38 MiB | 5.51 MiB |
| `shell_pipeline` | 1 | 1 | 57.33 MiB | 60.88 MiB | 3.55 MiB | 3.55 MiB | 3.67 MiB | 3.75 MiB | 17.42 MiB |
| `shell_pipeline` | 10 | 10 | 57.33 MiB | 98.58 MiB | 41.25 MiB | 4.12 MiB | 4.35 MiB | 4.51 MiB | 17.95 MiB |
| `shell_pipeline` | 100 | 100 | 57.33 MiB | 417.38 MiB | 360.05 MiB | 3.60 MiB | 3.80 MiB | 4.10 MiB | 20.51 MiB |
| `shell_pipeline` | 1000 | 1000 | 57.33 MiB | 1081.86 MiB | 1024.53 MiB | 1.02 MiB | 1007.9 KiB | 936.4 KiB | 6.15 MiB |
| `python_json` | 1 | 1 | 127.59 MiB | 138.61 MiB | 11.02 MiB | 11.02 MiB | 11.05 MiB | 21.19 MiB | 25.38 MiB |
| `python_json` | 10 | 10 | 127.59 MiB | 253.64 MiB | 126.05 MiB | 12.60 MiB | 12.68 MiB | 20.17 MiB | 25.38 MiB |
| `python_json` | 100 | 100 | 127.59 MiB | 1368.17 MiB | 1240.58 MiB | 12.41 MiB | 12.25 MiB | 19.88 MiB | 25.38 MiB |
| `python_json` | 1000 | 595 | 127.59 MiB | 6671.62 MiB | 6544.03 MiB | 11.00 MiB | 10.83 MiB | 17.01 MiB | 0.0 KiB |
| `node_version` | 1 | 1 | 1008.11 MiB | 1059.30 MiB | 51.19 MiB | 51.19 MiB | 51.25 MiB | 57.50 MiB | 62.38 MiB |
| `node_version` | 10 | 10 | 1008.11 MiB | 1064.62 MiB | 56.52 MiB | 5.65 MiB | 5.50 MiB | 0.0 KiB | 62.38 MiB |
| `node_version` | 100 | 100 | 1008.11 MiB | 1670.66 MiB | 662.55 MiB | 6.63 MiB | 6.37 MiB | 588.8 KiB | 62.38 MiB |
| `node_version` | 1000 | 152 | 1008.11 MiB | 1992.92 MiB | 984.81 MiB | 6.48 MiB | 3.53 MiB | 387.4 KiB | 62.38 MiB |
| `node_script` | 1 | 1 | 1018.20 MiB | 1080.70 MiB | 62.50 MiB | 62.50 MiB | 62.69 MiB | 116.75 MiB | 145.92 MiB |
| `node_script` | 10 | 10 | 1018.20 MiB | 1759.73 MiB | 741.53 MiB | 74.15 MiB | 74.42 MiB | 112.89 MiB | 145.92 MiB |
| `node_script` | 100 | 100 | 1018.20 MiB | 2513.14 MiB | 1494.94 MiB | 14.95 MiB | 13.78 MiB | 12.44 MiB | 145.91 MiB |
| `node_script` | 1000 | 152 | 1018.20 MiB | 2998.52 MiB | 1980.31 MiB | 13.03 MiB | 9.95 MiB | 9.34 MiB | 145.92 MiB |

## 6. Resources Retained After Repeated Teardown

| Workload | Rounds x Batch | Retained RSS Delta | Retained Private Delta | Live Addr Spaces | Committed Bytes | Live OSes | Admitted Memory | Open FDs Delta |
|---|---|---|---|---:|---:|---:|---:|---:|
| `idle_shell` | 5 x 20 | 32.0 KiB | 32.0 KiB | 0 | 0 | 0 | 0 | 0 |
| `shell_pipeline` | 5 x 20 | 0.0 KiB | 0.0 KiB | 0 | 0 | 0 | 0 | 0 |
| `python_json` | 5 x 20 | 464.0 KiB | 464.0 KiB | 0 | 0 | 0 | 0 | 0 |
| `node_version` | 5 x 20 | 400.0 KiB | 400.0 KiB | 0 | 0 | 0 | 0 | 0 |
| `node_script` | 5 x 20 | 640.0 KiB | 640.0 KiB | 0 | 0 | 0 | 0 | 0 |

## 7. Baselines: Native Processes, Containers & MicroVMs

### Native Host Processes

| Workload | Target N | Admitted | Refused | Succeeded | Throughput (proc/s) | First Out p50/p95/p99 (ms) | Total p50/p95/p99 (ms) | Ceiling |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `idle_shell` | 1 | 1 | 0 | 1 | 232.88 | 4.25 / 4.25 / 4.25 | 2032.51 / 2032.51 / 2032.51 | none |
| `idle_shell` | 10 | 10 | 0 | 10 | 402.02 | 9.12 / 19.11 / 19.11 | 2143.83 / 2153.82 / 2153.82 | none |
| `idle_shell` | 100 | 100 | 0 | 100 | 747.54 | 68.32 / 126.19 / 131.72 | 2203.89 / 2261.75 / 2267.28 | none |
| `idle_shell` | 1000 | 832 | 168 | 832 | 564.35 | 840.20 / 1414.66 / 1459.41 | 6460.04 / 7034.38 / 7079.11 | Host RLIMIT_NOFILE=2560 caps concurrent piped processes at 832 (3 FDs/process with 64-FD reserve) |
| `shell_pipeline` | 1 | 5 | 0 | 5 | 147.82 | 5.93 / 5.97 / 5.97 | 6.35 / 6.43 / 6.43 | none |
| `shell_pipeline` | 10 | 10 | 0 | 10 | 488.19 | 9.35 / 15.37 / 15.37 | 9.63 / 15.65 / 15.65 | none |
| `shell_pipeline` | 100 | 100 | 0 | 100 | 564.72 | 94.96 / 167.31 / 173.29 | 96.38 / 168.77 / 174.75 | none |
| `shell_pipeline` | 1000 | 1000 | 0 | 1000 | 527.45 | 1010.80 / 1788.66 / 1852.82 | 1025.03 / 1803.93 / 1868.12 | none |
| `python_json` | 1 | 5 | 0 | 5 | 49.42 | 16.31 / 16.94 / 16.94 | 17.68 / 18.39 / 18.39 | none |
| `python_json` | 10 | 10 | 0 | 10 | 308.22 | 17.73 / 18.82 / 18.82 | 19.13 / 20.49 / 20.49 | none |
| `python_json` | 100 | 100 | 0 | 100 | 454.17 | 110.85 / 203.00 / 208.76 | 112.17 / 204.35 / 210.11 | none |
| `python_json` | 1000 | 1000 | 0 | 1000 | 451.80 | 1149.33 / 2092.16 / 2176.28 | 1163.95 / 2107.88 / 2192.02 | none |
| `node_version` | 1 | 5 | 0 | 5 | 57.52 | 16.16 / 17.14 / 17.14 | 16.77 / 17.82 / 17.82 | none |
| `node_version` | 10 | 10 | 0 | 10 | 192.27 | 25.75 / 36.53 / 36.53 | 26.43 / 37.17 / 37.17 | none |
| `node_version` | 100 | 100 | 0 | 100 | 241.23 | 151.55 / 250.28 / 259.74 | 152.25 / 250.95 / 260.44 | none |
| `node_version` | 1000 | 1000 | 0 | 1000 | 245.14 | 1686.36 / 2542.51 / 2602.92 | 1697.52 / 2555.29 / 2615.70 | none |
| `node_script` | 1 | 5 | 0 | 5 | 35.23 | 26.75 / 26.82 / 26.82 | 28.18 / 28.54 / 28.54 | none |
| `node_script` | 10 | 10 | 0 | 10 | 150.78 | 39.27 / 49.04 / 49.04 | 41.10 / 50.56 / 50.56 | none |
| `node_script` | 100 | 100 | 0 | 100 | 222.14 | 170.49 / 264.46 / 274.09 | 171.88 / 266.19 / 275.61 | none |
| `node_script` | 1000 | 1000 | 0 | 1000 | 228.53 | 1817.30 / 2849.01 / 2919.69 | 1830.46 / 2863.93 / 2934.62 | none |

### Container Baseline (Docker)

Docker `29.7.2` (`linux/aarch64`). Docker on macOS runs containers inside a Linux VM; container steps are capped at 100 concurrent containers to stay within Docker VM limits.

| Workload | Image | Target N | Succeeded | Throughput (c/s) | First Out p50/p95/p99 (ms) | Total p50/p95/p99 (ms) | Status |
|---|---|---:|---:|---:|---:|---:|---|
| `idle_shell` | - | - | - | - | - | - | unavailable: Interactive stdin/stdout idle-hold benchmark is measured on WasmOS and native host processes; Docker container baseline covers short-lived execution steps. |
| `shell_pipeline` | `busybox:1.38-musl` | 1 | 5/5 | 2.97 | 70.80 / 79.21 / 79.21 | 95.34 / 103.42 / 103.42 | ok |
| `shell_pipeline` | `busybox:1.38-musl` | 10 | 10/10 | 25.41 | 249.20 / 299.75 / 299.75 | 304.42 / 358.58 / 358.58 | ok |
| `shell_pipeline` | `busybox:1.38-musl` | 100 | 100/100 | 24.81 | 2515.48 / 3598.17 / 3650.13 | 3481.64 / 3788.03 / 3861.01 | ok |
| `shell_pipeline` | `busybox:1.38-musl` | 1000 | - | - | - | - | capped: Skipped above container safety cap (100) |
| `python_json` | `python:3-alpine` | 1 | 5/5 | 6.07 | 137.00 / 151.67 / 151.67 | 166.15 / 181.84 / 181.84 | ok |
| `python_json` | `python:3-alpine` | 10 | 10/10 | 14.32 | 565.30 / 593.99 / 593.99 | 609.63 / 662.00 / 662.00 | ok |
| `python_json` | `python:3-alpine` | 100 | 100/100 | 12.21 | 6290.12 / 7730.27 / 7834.29 | 6947.63 / 7967.23 / 8075.77 | ok |
| `python_json` | `python:3-alpine` | 1000 | - | - | - | - | capped: Skipped above container safety cap (100) |
| `node_version` | - | - | - | - | - | - | unavailable: No local Docker image found among ['node:22-alpine', 'node:24-alpine', 'node:alpine']; run separate provisioning (`docker pull`) to include. |
| `node_script` | - | - | - | - | - | - | unavailable: No local Docker image found among ['node:22-alpine', 'node:24-alpine', 'node:alpine']; run separate provisioning (`docker pull`) to include. |

### MicroVM Baseline

**Status:** `unavailable` — No supported microVM runner installed on darwin/arm64 (e.g., Firecracker requires Linux KVM; none of firecracker, cloud-hypervisor, vfkit, tart, limactl, or Apple container CLI were found).

## 8. Reproduction

```sh
# Fast CI smoke check (offline, committed busybox fixture):
cargo build --release -p wasmos-cli --example capacity_bench
python3 tests/bench/capacity_1000.py --smoke --bench target/release/examples/capacity_bench

# Full 1..1,000 capacity suite (requires pulled WasmOS images in ~/.wasmos):
python3 tests/bench/capacity_1000.py \
  --bench target/release/examples/capacity_bench \
  --store-dir ~/.wasmos \
  --json docs/benchmarks/sub-2761-capacity-results.json \
  --report docs/benchmarks/capacity-1000.md
```
