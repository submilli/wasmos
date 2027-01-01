# WasmOS Embedded Capacity & Latency Benchmarks (SUB-2761)

Reproducible capacity, startup latency, CPU, shared-vs-incremental memory, admission ceiling, and repeated-teardown retention measurements for applications embedding `wasmos-vm` in a single host process.

## 1. Environment & Configuration

| Parameter | Value |
|---|---|
| CPU | `Apple M4 Pro` (14 logical cores) |
| Host RAM | 49152.00 MiB |
| Host OS / Arch | `Darwin 25.4.0 (arm64)` |
| Git Revision | `4a7a494ae1bf` (dirty: `False`) |
| Rust / Wasmtime | `rustc 1.98.1 (48a229cea 2026-09-01)` / Wasmtime `49.0.6` |
| Host Worker Threads | `14` |
| Caller Runtime Threads | `14` |
| Per-OS vCPUs | `1` |
| Admission Policy | `host_share(80%)` |
| Concurrency Steps | `[1, 10, 100, 1000]` |
| Rounds per Step | `5` (median + min–max spread) |
| Single-OS Waves / Warmup | `5` waves / `2` warmup |
| Idle Hold Window | `2000 ms` |
| Teardown Retention Probe | `5` rounds x `20` OSes (clean Host, 1 warmup batch) |
| Module Cache / Disk Cache | `512 MiB` / `2048 MiB` |
| Admission Capacity | `38.40 GiB` (`OS_OVERHEAD` = `2 MiB`) |
| `TASK_SIZE` / Fiber Stack | `32 GiB` (admits up to `3679` guest processes) / `256 MiB` |
| Host `RLIMIT_NOFILE` / `max_map_count` | `2560` / `None` |

**Settings reaching 1,000 concurrent OSes:** With `TASK_SIZE=32 GiB` (default since SUB-2945, admitting up to 3679 guest processes per Host), 1,000 concurrent `idle_shell` and `shell_pipeline` OSes (`32 MiB` limit + `2 MiB` overhead = `34 MiB` each, `33.2 GiB` total) fit within both the `38.40 GiB` memory admission cap and host address space. `python_json` (`66 MiB`/OS) and `node_*` (`258 MiB`/OS) are bounded cleanly by `HostShare` memory admission (`floor(38.40 GiB / cost)`).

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

Separates **empty compilation cache** (cold compile from Wasm/ELF), **populated disk cache** (fresh `Host`, zero-copy `.cwasm` `mmap` load from disk), and **prepared in-memory host** (pre-loaded `BaseImage` + warm in-memory `ModuleCache`). All latency percentiles cover **succeeded OSes only**; multi-round rows report median `(min–max)` across rounds. For `idle_shell`, `Exit p50` is wake-to-exit latency and `Total p50` includes the idle hold window.

| Workload | Cache Mode | Image Load (ms) | Create p50 (ms) | Start p50 (ms) | First Output p50 (ms) | Exit p50 (ms) | Teardown p50 (ms) | Total p50 (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `idle_shell` | `empty_cache` | 8.51 | 0.17 | 118.29 | 118.76 | 0.30 | 0.12 | 369.54 |
| `idle_shell` | `populated_disk_cache` | 6.05 | 0.35 | 4.01 | 4.63 (3.06–5.00) | 0.49 | 0.15 | 256.28 (254.70–256.68) |
| `idle_shell` | `prepared_in_memory` | 6.72 | 0.24 | 0.33 | 0.75 (0.57–1.75) | 0.39 | 0.11 | 2002.81 (2001.83–2003.52) |
| `shell_pipeline` | `empty_cache` | 4.28 | 0.18 | 123.11 | 127.15 | 127.30 | 0.15 | 127.45 |
| `shell_pipeline` | `populated_disk_cache` | 4.23 | 0.17 | 2.52 | 5.04 (4.99–5.34) | 5.17 | 0.13 | 5.29 (5.24–5.60) |
| `shell_pipeline` | `prepared_in_memory` | 4.50 | 0.09 | 0.12 | 2.06 (2.06–2.23) | 2.15 | 0.10 | 2.25 (2.25–2.44) |
| `python_json` | `empty_cache` | 16.60 | 1.71 | 1248.97 | 1416.51 | 1421.73 | 0.29 | 1422.02 |
| `python_json` | `populated_disk_cache` | 11.80 | 1.59 | 34.97 | 187.04 (185.85–187.65) | 192.67 | 0.49 | 193.16 (191.57–193.47) |
| `python_json` | `prepared_in_memory` | 12.20 | 1.38 | 5.53 | 165.80 (157.76–186.62) | 171.34 | 0.26 | 171.59 (163.19–191.36) |
| `node_version` | `empty_cache` | 148.39 | 8.34 | 17850.24 | 17860.81 | 17863.33 | 0.88 | 17864.21 |
| `node_version` | `populated_disk_cache` | 111.36 | 8.56 | 417.61 | 428.31 (420.75–494.60) | 430.89 | 6.30 | 437.19 (430.25–507.78) |
| `node_version` | `prepared_in_memory` | 115.39 | 7.62 | 34.59 | 43.00 (42.88–43.28) | 44.91 | 0.88 | 45.79 (45.65–46.23) |
| `node_script` | `empty_cache` | 127.47 | 9.21 | 17621.73 | 17923.44 | 17930.80 | 2.73 | 17933.53 |
| `node_script` | `populated_disk_cache` | 111.57 | 9.24 | 423.38 | 726.43 (703.18–731.10) | 733.92 | 7.02 | 740.94 (719.77–746.93) |
| `node_script` | `prepared_in_memory` | 116.76 | 7.45 | 34.80 | 298.43 (297.71–299.52) | 304.49 | 0.84 | 305.36 (304.36–306.90) |

## 4. Concurrency Scaling: Admitted vs. Idle vs. Concurrent Work (Prepared In-Memory Host)

Each concurrency step reports the median-throughput round across repeated runs, with `(min–max)` throughput spread across rounds. Latency percentiles are computed over succeeded OSes only.

| Workload | Target N | Admitted | Refused | Idle Live | Succeeded | Failed | Throughput (OS/s) | First Out p50/p95/p99 (ms) | Total p50/p95/p99 (ms) | Busy CPU (cores) | Idle CPU (cores) | Ceiling |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `idle_shell` | 1 | 1 | 0 | 1 | 1 | 0 | 1316.95 (554.76–1726.50) | 0.75 / 0.75 / 0.75 | 2002.81 / 2002.81 / 2002.81 | 0.94 | 0.011 | none |
| `idle_shell` | 10 | 10 | 0 | 10 | 10 | 0 | 4711.24 (4450.13–5395.08) | 1.76 / 1.89 / 1.89 | 2003.12 / 2003.23 / 2003.23 | 4.59 | 0.010 | none |
| `idle_shell` | 100 | 100 | 0 | 100 | 100 | 0 | 6230.50 (4523.94–8103.18) | 10.30 / 12.57 / 12.70 | 2023.47 / 2032.96 / 2034.10 | 9.58 | 0.018 | none |
| `idle_shell` | 1000 | 1000 | 0 | 1000 | 1000 | 0 | 8236.21 (7018.29–8564.85) | 60.17 / 99.37 / 101.64 | 2189.72 / 2237.88 / 2243.05 | 10.23 | 0.032 | none |
| `shell_pipeline` | 1 | 5 | 0 | - | 5 | 0 | 423.84 (402.53–427.44) | 2.06 / 2.12 / 2.12 | 2.25 / 2.33 / 2.33 | 1.05 | - | none |
| `shell_pipeline` | 10 | 10 | 0 | - | 10 | 0 | 978.14 (769.40–1011.06) | 7.17 / 8.06 / 8.06 | 7.47 / 8.26 / 8.26 | 4.63 | - | none |
| `shell_pipeline` | 100 | 100 | 0 | - | 100 | 0 | 903.80 (806.47–912.82) | 77.07 / 105.25 / 107.60 | 86.14 / 106.93 / 107.88 | 8.44 | - | none |
| `shell_pipeline` | 1000 | 1000 | 0 | - | 1000 | 0 | 684.31 (662.71–716.29) | 1118.07 / 1411.56 / 1440.58 | 1219.12 / 1431.22 / 1448.79 | 8.20 | - | none |
| `python_json` | 1 | 5 | 0 | - | 5 | 0 | 5.80 (5.28–6.15) | 165.80 / 169.35 / 169.35 | 171.59 / 172.42 / 172.42 | 0.99 | - | none |
| `python_json` | 10 | 10 | 0 | - | 10 | 0 | 30.75 (28.47–32.28) | 283.92 / 304.26 / 304.26 | 295.34 / 313.24 / 313.24 | 5.77 | - | none |
| `python_json` | 100 | 100 | 0 | - | 100 | 0 | 24.69 (22.50–34.05) | 3738.33 / 3968.09 / 4024.33 | 3828.75 / 3997.00 / 4032.93 | 5.21 | - | none |
| `python_json` | 1000 | 595 | 405 | - | 595 | 0 | 32.36 (31.58–44.48) | 16636.78 / 18040.10 / 18272.23 | 17147.26 / 18084.26 / 18281.69 | 6.79 | - | admission |
| `node_version` | 1 | 5 | 0 | - | 5 | 0 | 21.64 (21.41–21.97) | 43.00 / 44.40 / 44.40 | 45.79 / 47.21 / 47.21 | 1.01 | - | none |
| `node_version` | 10 | 10 | 0 | - | 10 | 0 | 114.88 (108.55–124.24) | 72.10 / 81.67 / 81.67 | 75.00 / 84.65 / 84.65 | 7.01 | - | none |
| `node_version` | 100 | 100 | 0 | - | 100 | 0 | 156.83 (150.70–169.41) | 333.82 / 518.69 / 535.08 | 339.85 / 523.39 / 540.45 | 9.78 | - | none |
| `node_version` | 1000 | 152 | 848 | - | 152 | 0 | 135.53 (94.25–140.09) | 610.30 / 922.00 / 944.27 | 615.92 / 928.71 / 949.73 | 9.61 | - | admission |
| `node_script` | 1 | 5 | 0 | - | 5 | 0 | 3.26 (3.23–3.28) | 298.43 / 301.08 / 301.08 | 305.36 / 308.17 / 308.17 | 1.01 | - | none |
| `node_script` | 10 | 10 | 0 | - | 10 | 0 | 18.11 (18.00–19.01) | 484.63 / 505.97 / 505.97 | 493.31 / 513.84 / 513.84 | 7.91 | - | none |
| `node_script` | 100 | 100 | 0 | - | 100 | 0 | 19.44 (16.09–20.19) | 4760.09 / 5032.68 / 5064.17 | 4862.09 / 5050.71 / 5071.95 | 9.57 | - | none |
| `node_script` | 1000 | 152 | 848 | - | 152 | 0 | 19.12 (16.57–19.84) | 7424.82 / 7777.69 / 7823.32 | 7558.24 / 7793.51 / 7836.34 | 9.80 | - | admission |

### Observed Ceilings & Failure Breakdown

| Workload | Target N | Admitted | Succeeded | Breakdown | First Error / Resource Ceiling |
|---|---:|---:|---:|---|---|
| `python_json` | 1000 | 595 | 595 | admission refused 405 (`Oversubscribed`) | `Oversubscribed: the Host has no room for this OS: its memory limit plus 2 MiB of overhead is 66 MiB, but the Host's OSes already hold 38.3 GiB of the 38.3 GiB it admits (`HostCo...` (task_size=32 GiB) |
| `node_version` | 1000 | 152 | 152 | admission refused 848 (`Oversubscribed`) | `Oversubscribed: the Host has no room for this OS: its memory limit plus 2 MiB of overhead is 258 MiB, but the Host's OSes already hold 38.2 GiB of the 38.3 GiB it admits (`HostC...` (task_size=32 GiB) |
| `node_script` | 1000 | 152 | 152 | admission refused 848 (`Oversubscribed`) | `Oversubscribed: the Host has no room for this OS: its memory limit plus 2 MiB of overhead is 258 MiB, but the Host's OSes already hold 38.2 GiB of the 38.3 GiB it admits (`HostC...` (task_size=32 GiB) |

## 5. Shared Baseline vs. Incremental Resident Memory (Prepared In-Memory Host)

Distinguishes fixed **shared host baseline** (Engine, Linker, compiled `ModuleCache`, unpacked `BaseImage` after warmup) from **incremental memory** added across the step. `Peak Addr Spaces` counts simultaneously live hostmem reservations (`2` per single-process Wasmtime OS: guest memory + GC heap); for fast-exiting batches such as `node_version` at N>=100, earlier OSes exit while later ones wait for a boot slot, capping simultaneously live OSes (~15 at 14 workers) and keeping `Peak Committed` flat (~980 MiB).

| Workload | Target N | Admitted | Peak Addr Spaces | Shared Base RSS | Peak RSS | Incremental RSS | Incr. RSS / OS | Incr. Private / OS | Peak Committed | Committed / OS | Guest Budget Peak / OS |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `idle_shell` | 1 | 1 | 2 | 56.75 MiB | 57.22 MiB | 0.47 MiB | 480.0 KiB | 496.1 KiB | 1.38 MiB | 1.38 MiB | 5.51 MiB |
| `idle_shell` | 10 | 10 | 20 | 56.75 MiB | 63.75 MiB | 7.00 MiB | 716.8 KiB | 769.7 KiB | 13.75 MiB | 1.38 MiB | 5.51 MiB |
| `idle_shell` | 100 | 100 | 200 | 56.75 MiB | 108.97 MiB | 52.22 MiB | 534.7 KiB | 582.3 KiB | 137.50 MiB | 1.38 MiB | 5.51 MiB |
| `idle_shell` | 1000 | 1000 | 2000 | 56.75 MiB | 611.02 MiB | 554.27 MiB | 567.6 KiB | 436.6 KiB | 1375.00 MiB | 1.38 MiB | 5.51 MiB |
| `shell_pipeline` | 1 | 1 | 6 | 57.77 MiB | 62.12 MiB | 4.36 MiB | 4.36 MiB | 4.52 MiB | 5.00 MiB | 5.00 MiB | 17.42 MiB |
| `shell_pipeline` | 10 | 10 | 45 | 57.77 MiB | 92.67 MiB | 34.91 MiB | 3.49 MiB | 3.54 MiB | 36.88 MiB | 3.69 MiB | 17.99 MiB |
| `shell_pipeline` | 100 | 100 | 451 | 57.77 MiB | 408.55 MiB | 350.78 MiB | 3.51 MiB | 3.25 MiB | 391.75 MiB | 3.92 MiB | 19.11 MiB |
| `shell_pipeline` | 1000 | 1000 | 5186 | 57.77 MiB | 4040.59 MiB | 3982.83 MiB | 3.98 MiB | 3.67 MiB | 4383.19 MiB | 4.38 MiB | 18.83 MiB |
| `python_json` | 1 | 1 | 2 | 138.70 MiB | 150.48 MiB | 11.78 MiB | 11.78 MiB | 11.83 MiB | 21.19 MiB | 21.19 MiB | 25.38 MiB |
| `python_json` | 10 | 10 | 20 | 138.70 MiB | 229.83 MiB | 91.12 MiB | 9.11 MiB | 6.87 MiB | 187.75 MiB | 18.77 MiB | 25.38 MiB |
| `python_json` | 100 | 100 | 200 | 138.70 MiB | 1327.09 MiB | 1188.39 MiB | 11.88 MiB | 9.56 MiB | 1906.06 MiB | 19.06 MiB | 25.38 MiB |
| `python_json` | 1000 | 595 | 1190 | 138.70 MiB | 6065.78 MiB | 5927.08 MiB | 9.96 MiB | 11.60 MiB | 11277.62 MiB | 18.95 MiB | 25.38 MiB |
| `node_version` | 1 | 1 | 2 | 1020.83 MiB | 1072.36 MiB | 51.53 MiB | 51.53 MiB | 51.58 MiB | 58.06 MiB | 58.06 MiB | 62.38 MiB |
| `node_version` | 10 | 10 | 20 | 1020.83 MiB | 1737.34 MiB | 716.52 MiB | 71.65 MiB | 54.40 MiB | 575.94 MiB | 57.59 MiB | 62.38 MiB |
| `node_version` | 100 | 100 | 31 | 1020.83 MiB | 2623.28 MiB | 1602.45 MiB | 16.02 MiB | 8.02 MiB | 979.44 MiB | 9.79 MiB | 62.38 MiB |
| `node_version` | 1000 | 152 | 30 | 1020.83 MiB | 2952.44 MiB | 1931.61 MiB | 12.71 MiB | 5.08 MiB | 979.69 MiB | 6.45 MiB | 62.38 MiB |
| `node_script` | 1 | 1 | 2 | 1028.81 MiB | 1092.28 MiB | 63.47 MiB | 63.47 MiB | 63.67 MiB | 116.75 MiB | 116.75 MiB | 145.92 MiB |
| `node_script` | 10 | 10 | 20 | 1028.81 MiB | 1880.83 MiB | 852.02 MiB | 85.20 MiB | 67.74 MiB | 1157.69 MiB | 115.77 MiB | 145.92 MiB |
| `node_script` | 100 | 100 | 200 | 1028.81 MiB | 9051.69 MiB | 8022.88 MiB | 80.23 MiB | 65.00 MiB | 11513.88 MiB | 115.14 MiB | 145.91 MiB |
| `node_script` | 1000 | 152 | 304 | 1028.81 MiB | 12583.00 MiB | 11554.19 MiB | 76.01 MiB | 63.92 MiB | 17401.19 MiB | 114.48 MiB | 145.91 MiB |

## 6. Resources Retained After Repeated Teardown

| Workload | Rounds x Batch | Retained RSS Delta | Retained Private Delta | Live Addr Spaces | Committed Bytes | Live OSes | Admitted Memory | Open FDs Delta |
|---|---|---|---|---:|---:|---:|---:|---:|
| `idle_shell` | 5 x 20 | 1.48 MiB | 1.47 MiB | 0 | 0 | 0 | 0 | 0 |
| `shell_pipeline` | 5 x 20 | 1.70 MiB | 1.70 MiB | 0 | 0 | 0 | 0 | 0 |
| `python_json` | 5 x 20 | 13.61 MiB | -10.81 MiB | 0 | 0 | 0 | 0 | 0 |
| `node_version` | 5 x 20 | 31.89 MiB | -43.09 MiB | 0 | 0 | 0 | 0 | 0 |
| `node_script` | 5 x 20 | 53.52 MiB | -50.41 MiB | 0 | 0 | 0 | 0 | 0 |

## 7. Baselines: Native Processes, Containers & MicroVMs

### Native Host Processes

Harness raised soft `RLIMIT_NOFILE` to `16384` (5 rounds per step; median throughput with `(min–max)` spread).

| Workload | Target N | Admitted | Refused | Succeeded | Throughput (proc/s) | First Out p50/p95/p99 (ms) | Total p50/p95/p99 (ms) | Ceiling |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `idle_shell` | 1 | 1 | 0 | 1 | 212.80 (208.84–251.97) | 4.66 / 4.66 / 4.66 | 2014.15 / 2014.15 / 2014.15 | none |
| `idle_shell` | 10 | 10 | 0 | 10 | 655.44 (602.82–674.79) | 6.97 / 12.38 / 12.38 | 2122.71 / 2128.15 / 2128.15 | none |
| `idle_shell` | 100 | 100 | 0 | 100 | 692.37 (670.17–718.94) | 73.62 / 136.12 / 141.57 | 2206.72 / 2269.21 / 2274.65 | none |
| `idle_shell` | 1000 | 1000 | 0 | 1000 | 373.56 (269.80–478.35) | 1491.41 / 2591.11 / 2658.14 | 12412.97 / 13508.69 / 13572.14 | none |
| `shell_pipeline` | 1 | 5 | 0 | 5 | 148.82 (140.69–149.65) | 6.11 / 6.26 / 6.26 | 6.61 / 6.73 / 6.73 | none |
| `shell_pipeline` | 10 | 10 | 0 | 10 | 431.80 (365.06–448.75) | 11.54 / 18.07 / 18.07 | 11.97 / 18.51 / 18.51 | none |
| `shell_pipeline` | 100 | 100 | 0 | 100 | 487.59 (474.23–501.95) | 110.51 / 194.08 / 200.93 | 112.12 / 195.72 / 202.56 | none |
| `shell_pipeline` | 1000 | 1000 | 0 | 1000 | 414.11 (391.05–452.41) | 1384.26 / 2293.45 / 2367.77 | 1401.83 / 2312.30 / 2386.60 | none |
| `python_json` | 1 | 5 | 0 | 5 | 52.91 (51.40–53.20) | 17.12 / 17.24 / 17.24 | 18.68 / 19.01 / 19.01 | none |
| `python_json` | 10 | 10 | 0 | 10 | 236.25 (222.07–261.74) | 19.33 / 22.57 / 22.57 | 21.36 / 23.22 / 23.22 | none |
| `python_json` | 100 | 100 | 0 | 100 | 313.03 (247.65–334.02) | 164.47 / 297.19 / 304.69 | 166.16 / 298.92 / 306.42 | none |
| `python_json` | 1000 | 1000 | 0 | 1000 | 287.71 (278.69–314.69) | 1924.98 / 3295.90 / 3429.36 | 1942.45 / 3314.55 / 3448.04 | none |
| `node_version` | 1 | 5 | 0 | 5 | 58.14 (55.94–58.81) | 15.99 / 16.89 / 16.89 | 16.78 / 17.65 / 17.65 | none |
| `node_version` | 10 | 10 | 0 | 10 | 192.13 (190.74–193.38) | 27.24 / 36.02 / 36.02 | 27.92 / 36.73 / 36.73 | none |
| `node_version` | 100 | 100 | 0 | 100 | 241.86 (235.21–250.08) | 162.62 / 223.85 / 231.85 | 163.50 / 224.58 / 232.62 | none |
| `node_version` | 1000 | 1000 | 0 | 1000 | 257.23 (227.77–258.94) | 1756.08 / 2717.97 / 2781.07 | 1769.61 / 2733.86 / 2796.94 | none |
| `node_script` | 1 | 5 | 0 | 5 | 34.22 (33.04–35.10) | 27.43 / 28.05 / 28.05 | 29.03 / 29.68 / 29.68 | none |
| `node_script` | 10 | 10 | 0 | 10 | 155.98 (153.88–161.41) | 42.06 / 46.34 / 46.34 | 45.52 / 47.69 / 47.69 | none |
| `node_script` | 100 | 100 | 0 | 100 | 236.12 (232.37–239.24) | 169.91 / 292.95 / 298.68 | 172.07 / 294.81 / 300.54 | none |
| `node_script` | 1000 | 1000 | 0 | 1000 | 244.89 (240.40–245.36) | 2294.05 / 3898.71 / 4007.92 | 2322.60 / 3928.67 / 4037.75 | none |

### Container Baseline (Docker)

Docker `29.7.2` (`linux/aarch64`). Docker on macOS runs containers inside a Linux VM; container steps are capped at 10 concurrent containers to stay within Docker VM limits.

| Workload | Image | Target N | Succeeded | Throughput (c/s) | First Out p50/p95/p99 (ms) | Total p50/p95/p99 (ms) | Status |
|---|---|---:|---:|---:|---:|---:|---|
| `idle_shell` | - | - | - | - | - | - | unavailable: Interactive stdin/stdout idle-hold benchmark is measured on WasmOS and native host processes; Docker container baseline covers short-lived execution steps. |
| `shell_pipeline` | `busybox:1.38-musl` | 1 | 5/5 | 2.87 | 69.13 / 77.68 / 77.68 | 94.94 / 110.13 / 110.13 | ok |
| `shell_pipeline` | `busybox:1.38-musl` | 10 | 10/10 | 25.04 | 277.56 / 304.85 / 304.85 | 369.98 / 395.15 / 395.15 | ok |
| `shell_pipeline` | `busybox:1.38-musl` | 100 | - | - | - | - | capped: Skipped above container safety cap (10) |
| `shell_pipeline` | `busybox:1.38-musl` | 1000 | - | - | - | - | capped: Skipped above container safety cap (10) |
| `python_json` | `python:3-alpine` | 1 | 5/5 | 6.53 | 124.56 / 129.13 / 129.13 | 152.59 / 153.79 / 153.79 | ok |
| `python_json` | `python:3-alpine` | 10 | 10/10 | 13.85 | 566.96 / 641.56 / 641.56 | 644.04 / 691.59 / 691.59 | ok |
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
