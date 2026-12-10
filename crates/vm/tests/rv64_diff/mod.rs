//! Generated RV64GCV differential test suite (`arch-plan.md` M4-13, `docs/arch.md` §8.10):
//! generates multi-function RV64IMAFDCV programs and compares their architectural outputs
//! bit for bit across the interpreter (`run`), the cached interpreter (`run_cached`), the
//! ahead-of-time translator (`wasmos-rv64-aot` in a WasmOS `Os`), and the Sail (`sail_riscv_sim`)
//! and Spike (`riscv-isa-sim`) reference models.

pub mod asm;
pub mod elf;
pub mod gen;
pub mod gen_scalar;
pub mod gen_vec;
pub mod models;
pub mod state;
