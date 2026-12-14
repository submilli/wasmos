#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    wasmos_rv64_fuzz::fuzz_a64_run_vs_cached(data);
});
