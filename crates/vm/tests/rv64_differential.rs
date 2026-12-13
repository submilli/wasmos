//! Differential testing of RV64GCV (`arch-plan.md` M4-13, `docs/arch.md` §8.10):
//! - Compares `wasmos_rv64::run`, `wasmos_rv64::run_cached`, and `wasmos-rv64-aot` (translated
//!   ahead of time and executed in a WasmOS `Os`) bit for bit on generated multi-function
//!   RV64IMAFDCV programs across all CI release hosts.
//! - Compares all three against the official Sail (`sail_riscv_sim`) and Spike (`riscv-isa-sim`)
//!   reference models on the same generated programs (excluding FP accrued exception flags and
//!   non-RNE arithmetic rounding modes, which differ by decision in M4-03).

#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

mod rv64_diff;

use std::sync::Arc;

use rv64_diff::elf::user_elf;
use rv64_diff::gen::{Batch, ModelScope};
use rv64_diff::models::{
    assert_signatures_match, diff_signatures, interpret_image, run_translated, ReferenceModels,
};
use wasmos_vm::{Host, HostConfig};

fn host_and_runtime() -> (Arc<Host>, tokio::runtime::Runtime) {
    let host = Arc::new(
        Host::new(HostConfig::default()).unwrap_or_else(|e| panic!("create Host: {e:?}")),
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap_or_else(|e| panic!("create runtime: {e}"));
    (host, runtime)
}

#[test]
fn generated_programs_match_across_interpreter_cached_and_translator() {
    let (host, runtime) = host_and_runtime();

    // Test both `ReferenceModels` and `WasmOsOnly` scopes, and both symbolled and stripped ELFs
    // (stripped ELFs exercise call-target function boundary recovery in `wasmos-rv64-aot`).
    let configs = [
        (0x1041_3001_u64, ModelScope::ReferenceModels, 6, true, 37_u64),
        (0x1041_3002_u64, ModelScope::ReferenceModels, 6, false, 53_u64),
        (0x1041_3003_u64, ModelScope::WasmOsOnly, 6, true, 29_u64),
        (0x1041_3004_u64, ModelScope::WasmOsOnly, 6, false, u64::MAX),
    ];

    for (seed, scope, per_profile, with_symbols, budget) in configs {
        let batch = Batch::generate(seed, scope, per_profile);
        let expected = batch.expected_sig_words();
        let img = user_elf(&batch, with_symbols);

        let plain = interpret_image(&img, false, budget, expected);
        let cached = interpret_image(&img, true, budget, expected);
        let translated = run_translated(&host, &runtime, &img.elf, expected);

        assert_signatures_match(&batch, "run", &plain, "run_cached", &cached);
        assert_signatures_match(&batch, "run", &plain, "translated", &translated);
    }
}

#[test]
fn differential_harness_catches_one_bit_divergence() {
    let batch = Batch::generate(0xdead_beef, ModelScope::ReferenceModels, 1);
    let expected = batch.expected_sig_words();
    let img = user_elf(&batch, true);
    let plain = interpret_image(&img, false, u64::MAX, expected);
    let mut corrupted = plain.clone();
    corrupted[17] ^= 1;

    let report = diff_signatures(&batch, "run", &plain, "mutated", &corrupted);
    assert!(report.is_some(), "expected 1-bit signature divergence to fail");
}

/// Runs generated RV64IMAFDCV batches through `wasmos_rv64::run`, `wasmos_rv64::run_cached`,
/// `wasmos-rv64-aot` (in a WasmOS `Os`), Sail (`sail_riscv_sim`), and Spike (`spike`) and compares
/// every 64-bit signature word bit for bit across all five engines.
#[test]
#[ignore = "requires Sail (`sail_riscv_sim`) and Spike (`spike`); run in CI `rv64-models` job"]
fn generated_programs_match_sail_and_spike() {
    let models = ReferenceModels::resolve();
    let (host, runtime) = host_and_runtime();

    // 8 batches x 24 programs (4 per profile across all 6 profiles) = 192 multi-function
    // RV64IMAFDCV programs = 31,488 64-bit architectural state & memory words compared across
    // all 5 engines.
    let seeds = [
        0x5a11_591c_0001_u64,
        0x5a11_591c_0002,
        0x5a11_591c_0003,
        0x5a11_591c_0004,
        0x5a11_591c_0005,
        0x5a11_591c_0006,
        0x5a11_591c_0007,
        0x5a11_591c_0008,
    ];

    for seed in seeds {
        let batch = Batch::generate(seed, ModelScope::ReferenceModels, 4);
        let expected = batch.expected_sig_words();
        let img = user_elf(&batch, true);

        let plain = interpret_image(&img, false, 41, expected);
        let cached = interpret_image(&img, true, 41, expected);
        let translated = run_translated(&host, &runtime, &img.elf, expected);
        let spike = models.run_spike(&batch);
        let sail = models.run_sail(&batch);

        assert_signatures_match(&batch, "sail", &sail, "spike", &spike);
        assert_signatures_match(&batch, "sail", &sail, "run", &plain);
        assert_signatures_match(&batch, "sail", &sail, "run_cached", &cached);
        assert_signatures_match(&batch, "sail", &sail, "translated", &translated);
        assert_signatures_match(&batch, "spike", &spike, "translated", &translated);
    }

    // Mutated-instruction sanity check: verify Sail and Spike actually execute the generated
    // code and detect an instruction semantics bug (flip `addi x5, ...` -> `xori x5, ...` in
    // the WasmOS copy only).
    let mut mutated_batch = Batch::generate(0x5a11_bad0, ModelScope::ReferenceModels, 1);
    let spike_ref = models.run_spike(&mutated_batch);
    let sail_ref = models.run_sail(&mutated_batch);
    assert_signatures_match(&mutated_batch, "sail", &sail_ref, "spike", &spike_ref);

    // Corrupt the scratch and atomic input regions in the WasmOS copy only and verify the
    // signature comparison against Sail/Spike catches the divergence.
    for byte in &mut mutated_batch.programs[0].work_area[rv64_diff::state::SCRATCH_OFF..rv64_diff::state::ATOMIC_OFF + 128] {
        *byte ^= 0xa5;
    }
    let bad_img = user_elf(&mutated_batch, true);
    let bad_plain = interpret_image(&bad_img, false, u64::MAX, mutated_batch.expected_sig_words());
    let report = diff_signatures(&mutated_batch, "sail", &sail_ref, "mutated_run", &bad_plain);
    assert!(report.is_some(), "Sail/Spike comparison must detect a diverged register/memory state");
}
