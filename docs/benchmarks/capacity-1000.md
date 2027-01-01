# WasmOS Embedded Capacity & Latency Benchmarks (SUB-2761)

Reproducible capacity, startup latency, CPU, shared-vs-incremental memory, admission ceiling, and repeated-teardown retention measurements for applications embedding `wasmos-vm` in a single host process.

## 1. Environment & Configuration

| Parameter | Value |
|---|---|
| CPU | `Apple M4 Pro` (14 logical cores) |
| Host RAM | 49152.00 MiB |
| Host OS / Arch | `Darwin 25.4.0 (arm64)` |
| Git Revision | `ee08395c8561` (dirty: `True`) |
| Rust / Wasmtime | `rustc 1.98.1 (48a229cea 2026-09-01)` / Wasmtime `49.0.6` |
| Host Worker Threads | `14` |
| Caller Runtime Threads | `14` |
| Per-OS vCPUs | `1` |
| Admission Policy | `host_share(80%)` |
| Concurrency Steps | `[1, 10, 100, 1000]` |
| Single-OS Waves / Warmup | `5` waves / `2` warmup |
| Idle Hold Window | `2000 ms` |
| Teardown Retention Probe | `5` rounds x `20` OSes |
| Module Cache / Disk Cache | `512 MiB` / `2048 MiB` |
| Admission Capacity | `38.40 GiB` (`OS_OVERHEAD` = `2 MiB`) |
| `TASK_SIZE` / Fiber Stack | `32 GiB` / `256 MiB` |
| Host `RLIMIT_NOFILE` / `max_map_count` | `2560` / `None` |

### Images & Manifest Digests

| Workload(s) | Image Reference | Manifest Digest | Memory Limit |
|---|---|---|---|
| `idle_shell` | `ghcr.io/wasmos-pkgs/wasmos:v2` | `sha256:ebf99314a4d7a3f46a086c2d4c6f1a6808467499ff8337b6e6575e35d15f2a77` | `32 MiB` |
| `shell_pipeline` | `ghcr.io/wasmos-pkgs/wasmos:v2` | `sha256:ebf99314a4d7a3f46a086c2d4c6f1a6808467499ff8337b6e6575e35d15f2a77` | `32 MiB` |
| `python_json` | `ghcr.io/wasmos-pkgs/wasmos-python:v2-3.13` | `sha256:d8aa7dfca8079906fff893e11ea91ca1dda6221728aefa601a3461c9e03102fc` | `64 MiB` |
| `node_version` | `ghcr.io/wasmos-pkgs/wasmos-node:v2-26` | `sha256:17d062e2a38ce814d0872505cc8c0b01fbc61323a1093c6c178d924d99407eb7` | `256 MiB` |
| `node_script` | `ghcr.io/wasmos-pkgs/wasmos-node:v2-26` | `sha256:17d062e2a38ce814d0872505cc8c0b01fbc61323a1093c6c178d924d99407eb7` | `256 MiB` |

## 2. Remote Provisioning (Separated from Execution)

No remote pull performed during benchmark execution (`used pre-existing local OCI store at /Users/somdoron/.wasmos; no remote network pull during benchmark`).

## 3. Cache Mode Comparison (Concurrency = 1)

Separates **empty compilation cache** (cold compile from Wasm/ELF), **populated disk cache** (fresh `Host`, zero-copy `.cwasm` `mmap` load from disk), and **prepared in-memory host** (pre-loaded `BaseImage` + warm in-memory `ModuleCache`). For `idle_shell`, `Exit p50` is wake-to-exit latency and `Total p50` includes the idle hold window.

| Workload | Cache Mode | Image Load (ms) | Create p50 (ms) | Start p50 (ms) | First Output p50 (ms) | Exit p50 (ms) | Teardown p50 (ms) | Total p50 (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `idle_shell` | `empty_cache` | 7.86 | 3.60 | 100.71 | 106.34 | 1.69 | 0.14 | 359.96 |
| `idle_shell` | `populated_disk_cache` | 4.22 | 0.17 | 2.81 | 3.26 | 0.33 | 0.11 | 255.03 |
| `idle_shell` | `prepared_in_memory` | 4.56 | 0.13 | 0.19 | 0.41 | 0.30 | 0.11 | 2001.86 |
| `shell_pipeline` | `empty_cache` | 4.42 | 0.17 | 89.45 | 93.39 | 93.56 | 0.15 | 93.72 |
| `shell_pipeline` | `populated_disk_cache` | 4.17 | 0.18 | 2.50 | 4.93 | 5.05 | 0.12 | 5.17 |
| `shell_pipeline` | `prepared_in_memory` | 4.32 | 0.08 | 0.12 | 1.99 | 2.10 | 0.11 | 2.20 |
| `python_json` | `empty_cache` | 11.48 | 1.54 | 1809.28 | 2003.81 | 2009.08 | 0.61 | 2009.69 |
| `python_json` | `populated_disk_cache` | 11.60 | 1.41 | 45.72 | 209.31 | 214.40 | 0.28 | 214.67 |
| `python_json` | `prepared_in_memory` | 11.11 | 2.13 | 8.66 | 173.86 | 179.16 | 0.52 | 179.53 |
| `node_version` | `empty_cache` | 149.84 | 9.59 | 19141.43 | 19153.38 | 19155.83 | 0.81 | 19156.65 |
| `node_version` | `populated_disk_cache` | 128.54 | 7.97 | 399.92 | 409.83 | 412.02 | 4.74 | 416.76 |
| `node_version` | `prepared_in_memory` | 101.49 | 7.43 | 33.74 | 42.02 | 44.09 | 0.80 | 44.95 |
| `node_script` | `empty_cache` | 108.35 | 8.16 | 14795.41 | 15086.04 | 15093.45 | 0.83 | 15094.28 |
| `node_script` | `populated_disk_cache` | 101.37 | 7.97 | 407.58 | 683.14 | 690.50 | 6.41 | 696.91 |
| `node_script` | `prepared_in_memory` | 111.54 | 7.50 | 34.63 | 304.00 | 310.39 | 0.83 | 311.20 |

## 4. Concurrency Scaling: Admitted vs. Idle vs. Concurrent Work (Prepared In-Memory Host)

| Workload | Target N | Admitted | Refused | Idle Live | Succeeded | Failed | Throughput (OS/s) | First Out p50/p95/p99 (ms) | Total p50/p95/p99 (ms) | Busy CPU (cores) | Idle CPU (cores) | Ceiling |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `idle_shell` | 1 | 1 | 0 | 1 | 1 | 0 | 2396.89 | 0.41 / 0.41 / 0.41 | 2001.86 / 2001.86 / 2001.86 | 1.13 | 0.006 | none |
| `idle_shell` | 10 | 10 | 0 | 10 | 10 | 0 | 5277.39 | 1.66 / 1.76 / 1.76 | 2002.51 / 2002.63 / 2002.63 | 5.20 | 0.005 | none |
| `idle_shell` | 100 | 100 | 0 | 100 | 100 | 0 | 9240.33 | 6.41 / 8.63 / 8.82 | 2017.12 / 2027.69 / 2028.84 | 9.63 | 0.006 | none |
| `idle_shell` | 1000 | 1000 | 0 | 1000 | 1000 | 0 | 10181.90 | 52.78 / 83.54 / 85.97 | 2244.63 / 2306.09 / 2314.57 | 10.83 | 0.009 | none |
| `shell_pipeline` | 1 | 5 | 0 | - | 5 | 0 | 451.77 | 1.99 / 2.07 / 2.07 | 2.20 / 2.28 / 2.28 | 1.04 | - | none |
| `shell_pipeline` | 10 | 10 | 0 | - | 10 | 0 | 1122.74 | 7.00 / 7.22 / 7.22 | 7.30 / 7.64 / 7.64 | 7.37 | - | none |
| `shell_pipeline` | 100 | 100 | 0 | - | 100 | 0 | 838.12 | 78.06 / 112.44 / 114.82 | 90.76 / 114.48 / 117.23 | 10.14 | - | none |
| `shell_pipeline` | 1000 | 1000 | 0 | - | 1000 | 0 | 602.20 | 1270.21 / 1604.45 / 1633.64 | 1377.85 / 1623.72 / 1648.75 | 9.17 | - | none |
| `python_json` | 1 | 5 | 0 | - | 5 | 0 | 5.64 | 173.86 / 173.96 / 173.96 | 179.53 / 179.64 / 179.64 | 1.00 | - | none |
| `python_json` | 10 | 10 | 0 | - | 10 | 0 | 26.59 | 209.46 / 349.52 / 349.52 | 216.04 / 357.05 / 357.05 | 5.35 | - | none |
| `python_json` | 100 | 100 | 0 | - | 100 | 0 | 28.69 | 3274.11 / 3448.54 / 3472.74 | 3333.07 / 3468.07 / 3480.59 | 5.86 | - | none |
| `python_json` | 1000 | 595 | 405 | - | 595 | 0 | 30.84 | 17795.65 / 18973.75 / 19212.18 | 18293.93 / 19070.21 / 19218.38 | 6.61 | - | admission |
| `node_version` | 1 | 5 | 0 | - | 5 | 0 | 22.27 | 42.02 / 42.37 / 42.37 | 44.95 / 45.09 / 45.09 | 1.01 | - | none |
| `node_version` | 10 | 10 | 0 | - | 10 | 0 | 151.30 | 56.93 / 57.30 / 57.30 | 65.09 / 65.32 / 65.32 | 8.96 | - | none |
| `node_version` | 100 | 100 | 0 | - | 100 | 0 | 168.81 | 295.46 / 478.98 / 485.67 | 317.86 / 482.67 / 509.13 | 10.26 | - | none |
| `node_version` | 1000 | 152 | 848 | - | 152 | 0 | 153.37 | 540.73 / 800.22 / 853.24 | 545.47 / 804.33 / 857.84 | 10.57 | - | admission |
| `node_script` | 1 | 5 | 0 | - | 5 | 0 | 3.21 | 304.00 / 306.15 / 306.15 | 311.20 / 313.10 / 313.10 | 1.01 | - | none |
| `node_script` | 10 | 10 | 0 | - | 10 | 0 | 20.46 | 456.57 / 479.90 / 479.90 | 465.00 / 487.70 / 487.70 | 9.16 | - | none |
| `node_script` | 100 | 100 | 0 | - | 100 | 0 | 16.50 | 5388.31 / 5898.82 / 5936.60 | 5509.70 / 5933.63 / 5967.89 | 8.14 | - | none |
| `node_script` | 1000 | 152 | 848 | - | 152 | 0 | 16.74 | 8504.08 / 8947.15 / 8994.67 | 8636.37 / 8980.56 / 9007.59 | 8.25 | - | admission |

### Observed Ceilings & Failure Breakdown

| Workload | Target N | Admitted | Succeeded | Breakdown | First Error / Resource Ceiling |
|---|---:|---:|---:|---|---|
| `python_json` | 1000 | 595 | 595 | admission refused 405 (`Oversubscribed`) | `Oversubscribed: the Host has no room for this OS: its memory limit plus 2 MiB of overhead is 66 MiB, but the Host's OSes already hold 38.3 GiB of the 38.3 GiB it admits (`HostCo...` (task_size=32 GiB) |
| `node_version` | 1000 | 152 | 152 | admission refused 848 (`Oversubscribed`) | `Oversubscribed: the Host has no room for this OS: its memory limit plus 2 MiB of overhead is 258 MiB, but the Host's OSes already hold 38.2 GiB of the 38.3 GiB it admits (`HostC...` (task_size=32 GiB) |
| `node_script` | 1000 | 152 | 152 | admission refused 848 (`Oversubscribed`) | `Oversubscribed: the Host has no room for this OS: its memory limit plus 2 MiB of overhead is 258 MiB, but the Host's OSes already hold 38.2 GiB of the 38.3 GiB it admits (`HostC...` (task_size=32 GiB) |

## 5. Shared Baseline vs. Incremental Resident Memory (Prepared In-Memory Host)

Distinguishes fixed **shared host baseline** (Engine, Linker, compiled `ModuleCache`, unpacked `BaseImage`) from **incremental memory** added per concurrent OS (total RSS, private footprint, hostmem committed bytes, and guest budget peak).

| Workload | Target N | Live/Admitted | Shared Base RSS | Peak RSS | Incremental RSS | Incr. RSS / OS | Incr. Private / OS | Committed / OS | Guest Budget Peak / OS |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `idle_shell` | 1 | 1 | 56.94 MiB | 57.45 MiB | 0.52 MiB | 528.0 KiB | 560.1 KiB | 1.38 MiB | 5.51 MiB |
| `idle_shell` | 10 | 10 | 56.94 MiB | 64.61 MiB | 7.67 MiB | 785.6 KiB | 840.1 KiB | 1.38 MiB | 5.51 MiB |
| `idle_shell` | 100 | 100 | 56.94 MiB | 114.23 MiB | 57.30 MiB | 586.7 KiB | 645.4 KiB | 1.38 MiB | 5.51 MiB |
| `idle_shell` | 1000 | 1000 | 56.94 MiB | 608.11 MiB | 551.17 MiB | 564.4 KiB | 623.8 KiB | 1.38 MiB | 5.51 MiB |
| `shell_pipeline` | 1 | 1 | 57.91 MiB | 61.66 MiB | 3.75 MiB | 3.75 MiB | 3.91 MiB | 5.12 MiB | 17.42 MiB |
| `shell_pipeline` | 10 | 10 | 57.91 MiB | 96.50 MiB | 38.59 MiB | 3.86 MiB | 4.06 MiB | 4.70 MiB | 17.94 MiB |
| `shell_pipeline` | 100 | 100 | 57.91 MiB | 414.09 MiB | 356.19 MiB | 3.56 MiB | 3.72 MiB | 4.10 MiB | 19.47 MiB |
| `shell_pipeline` | 1000 | 1000 | 57.91 MiB | 3909.56 MiB | 3851.66 MiB | 3.85 MiB | 3.99 MiB | 4.34 MiB | 19.21 MiB |
| `python_json` | 1 | 1 | 137.17 MiB | 148.47 MiB | 11.30 MiB | 11.30 MiB | 11.33 MiB | 20.88 MiB | 25.38 MiB |
| `python_json` | 10 | 10 | 137.17 MiB | 260.78 MiB | 123.61 MiB | 12.36 MiB | 12.42 MiB | 19.12 MiB | 25.38 MiB |
| `python_json` | 100 | 100 | 137.17 MiB | 1282.28 MiB | 1145.11 MiB | 11.45 MiB | 11.28 MiB | 19.09 MiB | 25.38 MiB |
| `python_json` | 1000 | 595 | 137.17 MiB | 6164.81 MiB | 6027.64 MiB | 10.13 MiB | 11.66 MiB | 19.03 MiB | 25.38 MiB |
| `node_version` | 1 | 1 | 1021.00 MiB | 1072.83 MiB | 51.83 MiB | 51.83 MiB | 51.86 MiB | 58.06 MiB | 62.38 MiB |
| `node_version` | 10 | 10 | 1021.00 MiB | 1734.42 MiB | 713.42 MiB | 71.34 MiB | 71.42 MiB | 57.64 MiB | 62.38 MiB |
| `node_version` | 100 | 100 | 1021.00 MiB | 2573.59 MiB | 1552.59 MiB | 15.53 MiB | 14.04 MiB | 9.22 MiB | 62.38 MiB |
| `node_version` | 1000 | 152 | 1021.00 MiB | 2890.55 MiB | 1869.55 MiB | 12.30 MiB | 6.87 MiB | 6.82 MiB | 62.38 MiB |
| `node_script` | 1 | 1 | 1025.98 MiB | 1089.84 MiB | 63.86 MiB | 63.86 MiB | 64.11 MiB | 116.75 MiB | 145.92 MiB |
| `node_script` | 10 | 10 | 1025.98 MiB | 1867.77 MiB | 841.78 MiB | 84.18 MiB | 80.79 MiB | 115.96 MiB | 145.92 MiB |
| `node_script` | 100 | 100 | 1025.98 MiB | 6317.36 MiB | 5291.38 MiB | 52.91 MiB | 79.04 MiB | 114.26 MiB | 145.91 MiB |
| `node_script` | 1000 | 152 | 1025.98 MiB | 9386.39 MiB | 8360.41 MiB | 55.00 MiB | 70.24 MiB | 113.60 MiB | 145.90 MiB |

## 6. Resources Retained After Repeated Teardown

| Workload | Rounds x Batch | Retained RSS Delta | Retained Private Delta | Live Addr Spaces | Committed Bytes | Live OSes | Admitted Memory | Open FDs Delta |
|---|---|---|---|---:|---:|---:|---:|---:|
| `idle_shell` | 5 x 20 | 32.0 KiB | 32.0 KiB | 0 | 0 | 0 | 0 | 0 |
| `shell_pipeline` | 5 x 20 | 400.0 KiB | 400.0 KiB | 0 | 0 | 0 | 0 | 0 |
| `python_json` | 5 x 20 | 7.20 MiB | 5.86 MiB | 0 | 0 | 0 | 0 | 0 |
| `node_version` | 5 x 20 | 1.81 MiB | 1.81 MiB | 0 | 0 | 0 | 0 | 0 |
| `node_script` | 5 x 20 | 21.94 MiB | -837.06 MiB | 0 | 0 | 0 | 0 | 0 |

## 7. Baselines: Native Processes, Containers & MicroVMs

### Native Host Processes

| Workload | Target N | Admitted | Refused | Succeeded | Throughput (proc/s) | First Out p50/p95/p99 (ms) | Total p50/p95/p99 (ms) | Ceiling |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `idle_shell` | 1 | 1 | 0 | 1 | 149.77 | 6.57 / 6.57 / 6.57 | 2023.22 / 2023.22 / 2023.22 | none |
| `idle_shell` | 10 | 10 | 0 | 10 | 244.38 | 14.23 / 31.92 / 31.92 | 2146.11 / 2163.88 / 2163.88 | none |
| `idle_shell` | 100 | 100 | 0 | 100 | 528.51 | 96.78 / 180.77 / 186.99 | 2223.41 / 2307.39 / 2313.60 | none |
| `idle_shell` | 1000 | 832 | 168 | 832 | 409.03 | 1218.51 / 1953.43 / 2014.24 | 7190.25 / 7925.75 / 7986.47 | Host RLIMIT_NOFILE=2560 caps concurrent piped processes at 832 (3 FDs/process with 64-FD reserve) |
| `shell_pipeline` | 1 | 5 | 0 | 5 | 124.37 | 7.16 / 7.33 / 7.33 | 7.70 / 7.81 / 7.81 | none |
| `shell_pipeline` | 10 | 10 | 0 | 10 | 406.24 | 11.32 / 18.15 / 18.15 | 11.71 / 18.54 / 18.54 | none |
| `shell_pipeline` | 100 | 100 | 0 | 100 | 500.91 | 98.93 / 187.59 / 195.34 | 100.38 / 189.10 / 196.84 | none |
| `shell_pipeline` | 1000 | 1000 | 0 | 1000 | 477.52 | 1092.95 / 1966.93 / 2042.23 | 1118.73 / 1994.22 / 2069.55 | none |
| `python_json` | 1 | 5 | 0 | 5 | 49.65 | 17.70 / 18.41 / 18.41 | 19.27 / 19.95 / 19.95 | none |
| `python_json` | 10 | 10 | 0 | 10 | 221.99 | 25.54 / 27.23 / 27.23 | 25.99 / 27.76 / 27.76 | none |
| `python_json` | 100 | 100 | 0 | 100 | 351.08 | 147.84 / 265.55 / 271.99 | 150.33 / 268.63 / 275.16 | none |
| `python_json` | 1000 | 1000 | 0 | 1000 | 333.99 | 1557.26 / 2834.35 / 2945.01 | 1575.44 / 2853.87 / 2964.55 | none |
| `node_version` | 1 | 5 | 0 | 5 | 56.78 | 16.71 / 16.89 / 16.89 | 17.61 / 17.72 / 17.72 | none |
| `node_version` | 10 | 10 | 0 | 10 | 187.15 | 25.55 / 35.41 / 35.41 | 26.41 / 36.11 / 36.11 | none |
| `node_version` | 100 | 100 | 0 | 100 | 222.86 | 174.73 / 259.51 / 266.98 | 175.72 / 260.34 / 267.85 | none |
| `node_version` | 1000 | 1000 | 0 | 1000 | 237.12 | 1911.60 / 2893.59 / 2957.44 | 1926.77 / 2910.63 / 2974.55 | none |
| `node_script` | 1 | 5 | 0 | 5 | 33.55 | 27.70 / 28.59 / 28.59 | 29.41 / 30.38 / 30.38 | none |
| `node_script` | 10 | 10 | 0 | 10 | 151.52 | 37.95 / 48.15 / 48.15 | 39.70 / 49.96 / 49.96 | none |
| `node_script` | 100 | 100 | 0 | 100 | 216.53 | 192.71 / 243.87 / 248.91 | 193.97 / 245.97 / 250.74 | none |
| `node_script` | 1000 | 1000 | 0 | 1000 | 188.88 | 3873.44 / 5132.54 / 5217.48 | 3912.07 / 5178.40 / 5263.42 | none |

### Container Baseline (Docker)

Docker `29.7.2` (`linux/aarch64`). Docker on macOS runs containers inside a Linux VM; container steps are capped at 10 concurrent containers to stay within Docker VM limits.

| Workload | Image | Target N | Succeeded | Throughput (c/s) | First Out p50/p95/p99 (ms) | Total p50/p95/p99 (ms) | Status |
|---|---|---:|---:|---:|---:|---:|---|
| `idle_shell` | - | - | - | - | - | - | unavailable: Interactive stdin/stdout idle-hold benchmark is measured on WasmOS and native host processes; Docker container baseline covers short-lived execution steps. |
| `shell_pipeline` | `busybox:1.38-musl` | 1 | 5/5 | 2.75 | 83.34 / 87.03 / 87.03 | 110.19 / 113.83 / 113.83 | ok |
| `shell_pipeline` | `busybox:1.38-musl` | 10 | 10/10 | 22.33 | 315.12 / 358.99 / 358.99 | 392.11 / 434.18 / 434.18 | ok |
| `shell_pipeline` | `busybox:1.38-musl` | 100 | - | - | - | - | capped: Skipped above container safety cap (10) |
| `shell_pipeline` | `busybox:1.38-musl` | 1000 | - | - | - | - | capped: Skipped above container safety cap (10) |
| `python_json` | `python:3-alpine` | 1 | 5/5 | 5.84 | 142.60 / 148.54 / 148.54 | 172.25 / 178.43 / 178.43 | ok |
| `python_json` | `python:3-alpine` | 10 | 10/10 | 13.28 | 577.18 / 680.30 / 680.30 | 620.14 / 738.36 / 738.36 | ok |
| `python_json` | `python:3-alpine` | 100 | - | - | - | - | capped: Skipped above container safety cap (10) |
| `python_json` | `python:3-alpine` | 1000 | - | - | - | - | capped: Skipped above container safety cap (10) |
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
