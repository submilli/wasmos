# WasmOS Embedded Capacity & Latency Benchmarks (SUB-2761)

Reproducible capacity, startup latency, CPU, shared-vs-incremental memory, admission ceiling, and repeated-teardown retention measurements for applications embedding `wasmos-vm` in a single host process.

## 1. Environment & Configuration

| Parameter | Value |
|---|---|
| CPU | `Apple M4 Pro` (14 logical cores) |
| Host RAM | 49152.00 MiB |
| Host OS / Arch | `Darwin 25.4.0 (arm64)` |
| Git Revision | `8fd35e812ff8` (dirty: `True`) |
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
| `python_json` | `ghcr.io/wasmos-pkgs/wasmos-python:v2-3.13` | `sha256:e30ee0de514be7010ef1a680b624631c11bee4f085dffdea061025efa5fa5344` | `64 MiB` |
| `node_version` | `ghcr.io/wasmos-pkgs/wasmos-node:v2-26` | `sha256:17d062e2a38ce814d0872505cc8c0b01fbc61323a1093c6c178d924d99407eb7` | `256 MiB` |
| `node_script` | `ghcr.io/wasmos-pkgs/wasmos-node:v2-26` | `sha256:17d062e2a38ce814d0872505cc8c0b01fbc61323a1093c6c178d924d99407eb7` | `256 MiB` |

## 2. Remote Provisioning (Separated from Execution)

No remote pull performed during benchmark execution (`used pre-existing local OCI store at /Users/somdoron/.wasmos; no remote network pull during benchmark`).

## 3. Cache Mode Comparison (Concurrency = 1)

Separates **empty compilation cache** (cold compile from Wasm/ELF), **populated disk cache** (fresh `Host`, zero-copy `.cwasm` `mmap` load from disk), and **prepared in-memory host** (pre-loaded `BaseImage` + warm in-memory `ModuleCache`). For `idle_shell`, `Exit p50` is wake-to-exit latency and `Total p50` includes the idle hold window.

| Workload | Cache Mode | Image Load (ms) | Create p50 (ms) | Start p50 (ms) | First Output p50 (ms) | Exit p50 (ms) | Teardown p50 (ms) | Total p50 (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `idle_shell` | `empty_cache` | 6.01 | 0.19 | 130.17 | 130.72 | 0.34 | 0.13 | 381.46 |
| `idle_shell` | `populated_disk_cache` | 5.01 | 0.20 | 3.14 | 3.68 | 0.42 | 0.15 | 254.45 |
| `idle_shell` | `prepared_in_memory` | 5.12 | 0.14 | 0.25 | 0.53 | 0.34 | 0.14 | 2002.02 |
| `shell_pipeline` | `empty_cache` | 5.68 | 0.19 | 120.66 | 123.64 | 123.85 | 0.25 | 124.10 |
| `shell_pipeline` | `populated_disk_cache` | 5.05 | 0.18 | 2.62 | 5.58 | 5.82 | 0.17 | 6.00 |
| `shell_pipeline` | `prepared_in_memory` | 5.21 | 0.12 | 0.17 | 2.32 | 2.45 | 0.15 | 2.60 |
| `python_json` | `empty_cache` | 12.85 | 1.84 | 886.12 | 1038.70 | 1044.02 | 0.37 | 1044.39 |
| `python_json` | `populated_disk_cache` | 11.65 | 1.66 | 33.86 | 175.51 | 180.84 | 0.49 | 181.34 |
| `python_json` | `prepared_in_memory` | 11.15 | 1.30 | 4.90 | 141.78 | 146.93 | 0.27 | 147.17 |
| `node_version` | `empty_cache` | 148.43 | 9.17 | 17320.73 | 17332.17 | 17335.20 | 1.00 | 17336.20 |
| `node_version` | `populated_disk_cache` | 146.19 | 8.69 | 425.79 | 436.93 | 440.16 | 9.71 | 449.87 |
| `node_version` | `prepared_in_memory` | 125.21 | 7.72 | 35.02 | 43.49 | 46.03 | 0.88 | 46.91 |
| `node_script` | `empty_cache` | 131.23 | 9.93 | 16167.90 | 16507.74 | 16516.64 | 1.21 | 16517.85 |
| `node_script` | `populated_disk_cache` | 124.65 | 11.24 | 428.06 | 908.82 | 922.95 | 9.10 | 932.04 |
| `node_script` | `prepared_in_memory` | 156.34 | 12.38 | 45.50 | 440.90 | 448.54 | 1.02 | 450.20 |

## 4. Concurrency Scaling: Admitted vs. Idle vs. Concurrent Work (Prepared In-Memory Host)

| Workload | Target N | Admitted | Refused | Idle Live | Succeeded | Failed | Throughput (OS/s) | First Out p50/p95/p99 (ms) | Total p50/p95/p99 (ms) | Busy CPU (cores) | Idle CPU (cores) | Ceiling |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `idle_shell` | 1 | 1 | 0 | 1 | 1 | 0 | 1860.75 | 0.53 / 0.53 / 0.53 | 2002.02 / 2002.02 / 2002.02 | 1.12 | 0.010 | none |
| `idle_shell` | 10 | 10 | 0 | 10 | 10 | 0 | 4813.67 | 1.38 / 1.73 / 1.73 | 2002.99 / 2003.41 / 2003.41 | 3.85 | 0.009 | none |
| `idle_shell` | 100 | 100 | 0 | 100 | 100 | 0 | 6006.76 | 10.89 / 13.80 / 14.48 | 2020.18 / 2030.36 / 2031.90 | 6.03 | 0.006 | none |
| `idle_shell` | 1000 | 1000 | 0 | 1000 | 1000 | 0 | 6620.20 | 93.93 / 120.21 / 130.43 | 2257.83 / 2311.23 / 2332.45 | 6.01 | 0.013 | none |
| `shell_pipeline` | 1 | 5 | 0 | - | 5 | 0 | 364.30 | 2.32 / 2.67 / 2.67 | 2.60 / 2.99 / 2.99 | 1.04 | - | none |
| `shell_pipeline` | 10 | 10 | 0 | - | 10 | 0 | 980.69 | 7.27 / 8.08 / 8.08 | 7.63 / 8.42 / 8.42 | 6.11 | - | none |
| `shell_pipeline` | 100 | 100 | 0 | - | 100 | 0 | 804.27 | 88.91 / 114.40 / 115.17 | 98.60 / 116.93 / 118.83 | 7.66 | - | none |
| `shell_pipeline` | 1000 | 1000 | 0 | - | 1000 | 0 | 680.57 | 1076.88 / 1370.50 / 1405.23 | 1165.53 / 1395.59 / 1423.60 | 9.47 | - | none |
| `python_json` | 1 | 5 | 0 | - | 5 | 0 | 6.78 | 141.78 / 143.20 / 143.20 | 147.17 / 148.49 / 148.49 | 1.01 | - | none |
| `python_json` | 10 | 10 | 0 | - | 10 | 0 | 44.24 | 182.91 / 209.63 / 209.63 | 188.09 / 215.53 / 215.53 | 8.21 | - | none |
| `python_json` | 100 | 100 | 0 | - | 100 | 0 | 55.23 | 1639.41 / 1744.36 / 1751.28 | 1668.44 / 1756.35 / 1764.08 | 11.36 | - | none |
| `python_json` | 1000 | 595 | 405 | - | 595 | 0 | 47.60 | 11329.99 / 12103.24 / 12297.83 | 11576.07 / 12184.10 / 12334.62 | 10.31 | - | admission |
| `node_version` | 1 | 5 | 0 | - | 5 | 0 | 21.11 | 43.49 / 44.62 / 44.62 | 46.91 / 48.06 / 48.06 | 1.01 | - | none |
| `node_version` | 10 | 10 | 0 | - | 10 | 0 | 71.26 | 85.18 / 117.03 / 117.03 | 95.66 / 124.48 / 124.48 | 4.30 | - | none |
| `node_version` | 100 | 100 | 0 | - | 100 | 0 | 80.98 | 767.82 / 1092.60 / 1137.08 | 768.92 / 1093.43 / 1138.05 | 4.97 | - | none |
| `node_version` | 1000 | 152 | 848 | - | 152 | 0 | 63.24 | 1594.76 / 2079.96 / 2119.36 | 1595.69 / 2080.84 / 2120.03 | 4.08 | - | admission |
| `node_script` | 1 | 5 | 0 | - | 5 | 0 | 2.13 | 440.90 / 472.87 / 472.87 | 450.20 / 484.92 / 484.92 | 0.95 | - | none |
| `node_script` | 10 | 10 | 0 | - | 10 | 0 | 10.11 | 864.50 / 912.51 / 912.51 | 874.39 / 922.97 / 922.97 | 4.93 | - | none |
| `node_script` | 100 | 100 | 0 | - | 100 | 0 | 11.32 | 7582.26 / 8361.54 / 8619.99 | 7714.42 / 8466.99 / 8636.23 | 5.95 | - | none |
| `node_script` | 1000 | 152 | 848 | - | 152 | 0 | 10.88 | 12163.63 / 13358.34 / 13599.59 | 12378.53 / 13426.67 / 13740.36 | 5.86 | - | admission |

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
| `idle_shell` | 1 | 1 | 56.77 MiB | 57.23 MiB | 0.47 MiB | 480.0 KiB | 512.1 KiB | 1.38 MiB | 5.51 MiB |
| `idle_shell` | 10 | 10 | 56.77 MiB | 63.17 MiB | 6.41 MiB | 656.0 KiB | 708.9 KiB | 1.38 MiB | 5.51 MiB |
| `idle_shell` | 100 | 100 | 56.77 MiB | 113.19 MiB | 56.42 MiB | 577.8 KiB | 636.2 KiB | 1.38 MiB | 5.51 MiB |
| `idle_shell` | 1000 | 1000 | 56.77 MiB | 615.17 MiB | 558.41 MiB | 571.8 KiB | 629.2 KiB | 1.38 MiB | 5.51 MiB |
| `shell_pipeline` | 1 | 1 | 57.77 MiB | 61.94 MiB | 4.17 MiB | 4.17 MiB | 4.36 MiB | 5.00 MiB | 17.42 MiB |
| `shell_pipeline` | 10 | 10 | 57.77 MiB | 95.72 MiB | 37.95 MiB | 3.80 MiB | 3.92 MiB | 4.51 MiB | 19.05 MiB |
| `shell_pipeline` | 100 | 100 | 57.77 MiB | 422.98 MiB | 365.22 MiB | 3.65 MiB | 3.81 MiB | 4.06 MiB | 19.07 MiB |
| `shell_pipeline` | 1000 | 1000 | 57.77 MiB | 3938.39 MiB | 3880.62 MiB | 3.88 MiB | 4.02 MiB | 4.40 MiB | 19.08 MiB |
| `python_json` | 1 | 1 | 137.12 MiB | 148.70 MiB | 11.58 MiB | 11.58 MiB | 11.63 MiB | 20.81 MiB | 25.38 MiB |
| `python_json` | 10 | 10 | 137.12 MiB | 259.22 MiB | 122.09 MiB | 12.21 MiB | 12.27 MiB | 19.59 MiB | 25.38 MiB |
| `python_json` | 100 | 100 | 137.12 MiB | 1290.28 MiB | 1153.16 MiB | 11.53 MiB | 11.36 MiB | 19.20 MiB | 25.38 MiB |
| `python_json` | 1000 | 595 | 137.12 MiB | 7050.80 MiB | 6913.67 MiB | 11.62 MiB | 11.44 MiB | 19.07 MiB | 25.38 MiB |
| `node_version` | 1 | 1 | 1020.62 MiB | 1070.94 MiB | 50.31 MiB | 50.31 MiB | 50.38 MiB | 58.06 MiB | 62.38 MiB |
| `node_version` | 10 | 10 | 1020.62 MiB | 1714.59 MiB | 693.97 MiB | 69.40 MiB | 69.48 MiB | 57.64 MiB | 62.38 MiB |
| `node_version` | 100 | 100 | 1020.62 MiB | 2281.30 MiB | 1260.67 MiB | 12.61 MiB | 7.76 MiB | 6.33 MiB | 62.38 MiB |
| `node_version` | 1000 | 152 | 1020.62 MiB | 2761.84 MiB | 1741.22 MiB | 11.46 MiB | 8.14 MiB | 5.68 MiB | 62.38 MiB |
| `node_script` | 1 | 1 | 1027.48 MiB | 1092.28 MiB | 64.80 MiB | 64.80 MiB | 65.05 MiB | 116.81 MiB | 145.92 MiB |
| `node_script` | 10 | 10 | 1027.48 MiB | 1846.12 MiB | 818.64 MiB | 81.86 MiB | 78.78 MiB | 115.42 MiB | 145.92 MiB |
| `node_script` | 100 | 100 | 1027.48 MiB | 8092.86 MiB | 7065.38 MiB | 70.65 MiB | 77.95 MiB | 114.09 MiB | 145.91 MiB |
| `node_script` | 1000 | 152 | 1027.48 MiB | 6035.84 MiB | 5008.36 MiB | 32.95 MiB | 73.12 MiB | 112.92 MiB | 145.88 MiB |

## 6. Resources Retained After Repeated Teardown

| Workload | Rounds x Batch | Retained RSS Delta | Retained Private Delta | Live Addr Spaces | Committed Bytes | Live OSes | Admitted Memory | Open FDs Delta |
|---|---|---|---|---:|---:|---:|---:|---:|
| `idle_shell` | 5 x 20 | 176.0 KiB | 176.0 KiB | 0 | 0 | 0 | 0 | 0 |
| `shell_pipeline` | 5 x 20 | 640.0 KiB | 640.0 KiB | 0 | 0 | 0 | 0 | 0 |
| `python_json` | 5 x 20 | 800.0 KiB | 800.0 KiB | 0 | 0 | 0 | 0 | 0 |
| `node_version` | 5 x 20 | 7.38 MiB | 7.38 MiB | 0 | 0 | 0 | 0 | 0 |
| `node_script` | 5 x 20 | 10.19 MiB | -1125.39 MiB | 0 | 0 | 0 | 0 | 0 |

## 7. Baselines: Native Processes, Containers & MicroVMs

### Native Host Processes

| Workload | Target N | Admitted | Refused | Succeeded | Throughput (proc/s) | First Out p50/p95/p99 (ms) | Total p50/p95/p99 (ms) | Ceiling |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `idle_shell` | 1 | 1 | 0 | 1 | 212.34 | 4.67 / 4.67 / 4.67 | 2012.38 / 2012.38 / 2012.38 | none |
| `idle_shell` | 10 | 10 | 0 | 10 | 651.50 | 6.71 / 12.25 / 12.25 | 2105.92 / 2111.43 / 2111.43 | none |
| `idle_shell` | 100 | 100 | 0 | 100 | 695.37 | 72.76 / 135.56 / 141.59 | 2182.73 / 2245.51 / 2251.54 | none |
| `idle_shell` | 1000 | 832 | 168 | 832 | 494.64 | 977.58 / 1618.84 / 1666.77 | 6719.82 / 7360.94 / 7408.85 | Host RLIMIT_NOFILE=2560 caps concurrent piped processes at 832 (3 FDs/process with 64-FD reserve) |
| `shell_pipeline` | 1 | 5 | 0 | 5 | 140.08 | 6.16 / 6.49 / 6.49 | 6.62 / 7.02 / 7.02 | none |
| `shell_pipeline` | 10 | 10 | 0 | 10 | 500.93 | 8.80 / 14.56 / 14.56 | 9.03 / 14.79 / 14.79 | none |
| `shell_pipeline` | 100 | 100 | 0 | 100 | 594.22 | 88.22 / 158.98 / 164.69 | 89.63 / 160.42 / 166.12 | none |
| `shell_pipeline` | 1000 | 1000 | 0 | 1000 | 507.48 | 1069.11 / 1855.56 / 1923.30 | 1084.70 / 1872.33 / 1940.08 | none |
| `python_json` | 1 | 5 | 0 | 5 | 49.97 | 17.10 / 17.44 / 17.44 | 18.71 / 18.98 / 18.98 | none |
| `python_json` | 10 | 10 | 0 | 10 | 294.45 | 18.59 / 19.53 / 19.53 | 20.20 / 21.18 / 21.18 | none |
| `python_json` | 100 | 100 | 0 | 100 | 415.74 | 122.99 / 223.89 / 229.71 | 124.80 / 225.72 / 231.56 | none |
| `python_json` | 1000 | 1000 | 0 | 1000 | 398.45 | 1318.21 / 2368.93 / 2467.68 | 1334.65 / 2386.51 / 2485.26 | none |
| `node_version` | 1 | 5 | 0 | 5 | 53.38 | 17.26 / 17.58 / 17.58 | 18.01 / 18.29 / 18.29 | none |
| `node_version` | 10 | 10 | 0 | 10 | 188.67 | 26.36 / 36.28 / 36.28 | 27.09 / 37.08 / 37.08 | none |
| `node_version` | 100 | 100 | 0 | 100 | 244.15 | 156.33 / 240.47 / 248.38 | 156.99 / 241.27 / 249.05 | none |
| `node_version` | 1000 | 1000 | 0 | 1000 | 245.29 | 1770.05 / 2727.23 / 2787.03 | 1781.15 / 2740.61 / 2800.45 | none |
| `node_script` | 1 | 5 | 0 | 5 | 32.99 | 28.28 / 28.76 / 28.76 | 30.09 / 30.56 / 30.56 | none |
| `node_script` | 10 | 10 | 0 | 10 | 154.11 | 38.52 / 47.35 / 47.35 | 40.28 / 49.10 / 49.10 | none |
| `node_script` | 100 | 100 | 0 | 100 | 229.43 | 165.89 / 256.31 / 263.67 | 167.22 / 258.02 / 265.37 | none |
| `node_script` | 1000 | 1000 | 0 | 1000 | 234.71 | 1921.77 / 2973.07 / 3041.43 | 1935.41 / 2989.48 / 3057.85 | none |

### Container Baseline (Docker)

Docker `29.7.2` (`linux/aarch64`). Docker on macOS runs containers inside a Linux VM; container steps are capped at 10 concurrent containers to stay within Docker VM limits.

| Workload | Image | Target N | Succeeded | Throughput (c/s) | First Out p50/p95/p99 (ms) | Total p50/p95/p99 (ms) | Status |
|---|---|---:|---:|---:|---:|---:|---|
| `idle_shell` | - | - | - | - | - | - | unavailable: Interactive stdin/stdout idle-hold benchmark is measured on WasmOS and native host processes; Docker container baseline covers short-lived execution steps. |
| `shell_pipeline` | `busybox:1.38-musl` | 1 | 5/5 | 9.98 | 73.64 / 74.44 / 74.44 | 97.95 / 99.70 / 99.70 | ok |
| `shell_pipeline` | `busybox:1.38-musl` | 10 | 10/10 | 23.60 | 282.88 / 353.96 / 353.96 | 360.08 / 409.62 / 409.62 | ok |
| `shell_pipeline` | `busybox:1.38-musl` | 100 | - | - | - | - | capped: Skipped above container safety cap (10) |
| `shell_pipeline` | `busybox:1.38-musl` | 1000 | - | - | - | - | capped: Skipped above container safety cap (10) |
| `python_json` | `python:3-alpine` | 1 | 5/5 | 6.46 | 126.15 / 128.33 / 128.33 | 152.40 / 157.33 / 157.33 | ok |
| `python_json` | `python:3-alpine` | 10 | 10/10 | 13.15 | 622.45 / 692.93 / 692.93 | 657.81 / 741.00 / 741.00 | ok |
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
