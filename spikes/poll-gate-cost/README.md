# Cost of the v2 loop poll and indirect-call gate

Measures what ABI v2's signal polls (`docs/abi.md` §10.2) and dynamic-call gates (§12.1) cost, before
the v2 toolchain exists. Existing v1 binaries are rewritten in text form to add them, and each variant
is run under the kernel. The results are evidence P1 in `docs/arch.md` and the basis of plan issue M0-20.

## Result (2026-11-28, macOS arm64, Wasmtime 49.0.6)

Extra instructions executed, compared with the unmodified binary. Averages are over nine busybox
workloads and six Python workloads; "worst" is the worst single workload.

| Variant | busybox, average | busybox, worst | Python, average |
|---|---|---|---|
| Poll, flag in the kernel block in memory, block reached through an imported global (as specified) | +15.1% | +24.7% | +1.5% |
| Poll, flag at a fixed address | +6.6% | +12.2% | not run |
| Poll, flag in an imported Wasm global | +6.0% | +11.7% | +0.6% |
| Poll, flag in a global the module defines | +3.8% | +8.0% | +0.7% |
| **Engine safepoint (M0-20, chosen)** | **−4.5%** | **+0.4%** (`awk`) | **+0.6%** |
| Gate | +1.2% | +9.4% (`sort`) | +2.2% |

- Instruction counts varied by less than 0.5% between runs.
- Cycle counts, which track time more closely, came out at about two thirds of these figures. They
  were measured while other builds loaded the machine and varied by several percent between runs, so
  they are not tabulated. Raw output is in `results/`.
- The polls call an empty function when the flag is set; it never is. The gates end in `unreachable`
  for a dynamic target, since no RV64 bridge exists yet. Both measure the fast path only.
- Not measured: Linux, x86-64, and binaries built by a real v2 toolchain. Plan issue M5-09 measured
  those with `tests/bench/signal_poll.py`; the figures are in `docs/abi.md` §10.2.

## How it works

- `rewrite.py` edits the text form of a module (`wasm-tools print`): it inserts a poll after every
  `loop`, replaces every `call_indirect` with a call to a per-signature gate, or adds an exported /
  imported `__submilli_signal_poll` stub (`--safepoint export|import`) with zero loop instructions for
  the engine-safepoint variant (`results/safepoint.txt`, `results/bb-safepoint.json`,
  `results/py-safepoint.json`).
- `build.sh` builds all variants of busybox and of the Python launcher, `libpython` and `libc.so`.
- `hostbench.py` runs each (variant, workload) as its own `wasmos run` under `/usr/bin/time -l` and
  reports retired instructions, cycles and wall time, with a start-up baseline subtracted.
- `bench.py` is the Python workload, run inside the guest.

```
export POLLS_WORK=/some/scratch/dir      # needs $POLLS_WORK/in/{busybox,python3.13,libpython3.13.so.1.0,libc.so}
export WASMOS_HOME=/copy/of/the/image/store
./build.sh
./hostbench.py busybox 2 bb.json base poll-imp poll-gimp poll-gdef gate both-imp
./hostbench.py python 2 py.json py-base py-poll py-gimp py-gdef py-gate py-both
```

## Two things the run needs

1. **Statically linked variants that import a global** (`poll-imp`, `poll-gimp`, `both-imp`) need the
   kernel to provide it. The measurement used this temporary change in `instantiate_with_memory`
   (`crates/kernel/src/os.rs`), which is not committed:

   ```rust
   let kb = Global::new(&mut *store, GlobalType::new(ValType::I64, Mutability::Var), Val::I64(160_000))?;
   linker.define(&*store, "submilli", "__kernel_block", kb)?;
   let pending = Global::new(&mut *store, GlobalType::new(ValType::I32, Mutability::Var), Val::I32(0))?;
   linker.define(&*store, "submilli", "__signal_pending", pending)?;
   ```

   The dynamically linked Python modules need no kernel change: they already import
   `submilli.__kernel_block`, and the loader gives an unknown global import a zero global.

2. **Input data is generated inside the guest.** Reading a large file through a bind mount re-reads
   the whole host file on every `read()` (plan issue X-06), which made a 2-second workload take
   20 minutes.
