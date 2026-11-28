# Architecture experiments

Small programs that test the Wasmtime behaviour `docs/arch.md` depends on. Results are
recorded in Appendix A of that document. Needs `../../vendor/wasmtime-49.0.6` (the patched
Wasmtime).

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
