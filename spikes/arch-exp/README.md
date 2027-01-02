# Architecture experiments

Small programs that tested the Wasmtime behaviour `docs/arch.md` depended on while WasmOS ran
on a patched Wasmtime 49.0.6. Results are recorded in Appendix A of that document.

WasmOS runs on its own engine since SUB-2938, and the patched Wasmtime these programs were
built against is no longer in the repository, so neither are they: the last commit that has
them (`Cargo.toml`, `src/main.rs`, `src/e9.rs`) and the patches is `53bbfcd`. What they showed
of the engine is now tested in `crates/wasm-engine/tests/` and `crates/vm/tests/`. How they
were run:

```
cargo build --release
./target/release/arch-exp e1                              # atomics on an unshared memory64
./target/release/arch-exp e2                              # host page protection inside a linear memory
./target/release/arch-exp e5                              # patched task fibers moved between host threads
./target/release/arch-exp e6 per-process 20000 <busybox>  # one Store per process: cost and reclamation
./target/release/arch-exp e6 one-store 9000 <busybox>     # same work in one Store, for comparison
./target/release/arch-exp e7                              # Send/Sync facts (compile-time)
./target/release/arch-exp e9                              # unbounded Wasm -> host -> Wasm recursion
```

`<busybox>` is a static `wasm64-submilli-linux-musl` busybox binary, for example `bin/busybox`
extracted from the base image layer.

`e2` and `e9` run each case in a child process, because some cases kill the process.
