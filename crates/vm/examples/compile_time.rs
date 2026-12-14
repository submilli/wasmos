//! Times what turns a program into machine code, for the benchmark of `docs/arch-plan.md`
//! M4-21 (`tests/bench/rv64_exe.py`).
//!
//! ```text
//! cargo run --release -p wasmos-vm --example compile_time -- FILE [OUT]
//! ```
//!
//! `FILE` is a `linux/riscv64` or `linux/aarch64` executable or a WebAssembly module. Prints
//! one line: `analyse_ns=... compile_ns=... compiled_bytes=...`. For an executable `analyse_ns`
//! is its translator's `translate`: decoding, function and block recovery, the register dataflow
//! and the module's description. The translator lowers each function to Cranelift IR only
//! when the engine asks for it, so that part is in `compile_ns`, with the engine's own work.
//! For a module `analyse_ns` is 0. No cache is used, in memory or on disk, and
//! `compiled_bytes` is the size of the serialized module, as the disk cache would store it.
//! With `OUT`, the serialized module is written there: an ELF file `llvm-objdump -d` reads.

#![forbid(unsafe_code)]

use std::error::Error;
use std::time::Instant;

use wasmos_abi::image::ImageFormat;
use wasmos_vm::{Host, HostConfig};

fn main() -> Result<(), Box<dyn Error>> {
    let path = std::env::args().nth(1).ok_or("usage: compile_time FILE")?;
    let bytes = std::fs::read(&path)?;
    let format = ImageFormat::sniff(&bytes);
    let start = Instant::now();
    match format {
        Some(ImageFormat::Riscv64Elf) => drop(wasmos_rv64_aot::translate(&bytes).map_err(|e| e.to_string())?),
        Some(ImageFormat::Aarch64Elf) => drop(wasmos_aarch64_aot::translate(&bytes).map_err(|e| e.to_string())?),
        _ => {}
    }
    let analyse_ns = if format.is_some_and(ImageFormat::is_elf) { start.elapsed().as_nanos() } else { 0 };
    // A new Host has an empty module cache and, made this way, no disk cache.
    let host = Host::new(HostConfig::default()).map_err(|e| format!("{e:?}"))?;
    let start = Instant::now();
    let (module, _) = host.compile(&bytes).map_err(|e| format!("{e:?}"))?;
    let total_ns = start.elapsed().as_nanos();
    let compiled = module.serialize()?;
    if let Some(out) = std::env::args().nth(2) {
        std::fs::write(out, &compiled)?;
    }
    let compiled_bytes = compiled.len();
    println!(
        "analyse_ns={analyse_ns} compile_ns={} compiled_bytes={compiled_bytes}",
        total_ns.saturating_sub(analyse_ns)
    );
    Ok(())
}
