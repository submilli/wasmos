//! `linux/aarch64` executables as machine code made of their own instructions
//! (`docs/arch.md` section 8.17).
//!
//! Every test here asks for that code before it makes a host. On an arm64 host the programs
//! of `aarch64_elf.rs` and the vectors of `aarch64_differential.rs` then run as it, and are
//! held to what they give as compiled code: the same output, the same exit status, the same
//! registers. On any other host the request changes nothing and compiled code runs again.

// A failed step in a test should stop it with a message.
#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

mod aarch64_diff;
mod support;

use std::path::PathBuf;
use std::sync::{Arc, Once};

use aarch64_diff::cases::cases;
use aarch64_diff::run::compare_on_the_processor;
use support::{BaseImage, OsConfig, new_host, run_os_blocking, strs, wasm_config};
use wasmos_abi::signal::{SIGILL, SIGSEGV, SIGTRAP};
use wasmos_vm::{A64_NATIVE_ENV, CrashReason, CrashReport, Host, HostConfig, a64_native};

const HOW: &str = "in native code";

/// Asks for native code, before the first host of this process reads the answer.
fn ask() {
    static ASKED: Once = Once::new();
    ASKED.call_once(|| std::env::set_var(A64_NATIVE_ENV, "1"));
}

fn host() -> Arc<Host> {
    ask();
    new_host()
}

fn fixture(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../kernel/tests/fixtures").join(rel)
}

fn read(rel: &str) -> Vec<u8> {
    std::fs::read(fixture(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

fn expected(name: &str) -> String {
    let rel = format!("aarch64/{name}.expected");
    std::fs::read_to_string(fixture(&rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

/// Runs `argv` in an OS of 256 MiB that has each of `programs` under `/bin`, beside the
/// WebAssembly busybox as `/bin/sh`, and returns its output followed by a `status N` line.
fn run(programs: &[&str], argv: &[&str], env: &[&str]) -> String {
    run_on(&host(), programs, argv, env)
}

/// [`run`] on `host`.
fn run_on(host: &Arc<Host>, programs: &[&str], argv: &[&str], env: &[&str]) -> String {
    let mut rootfs = BaseImage::new();
    let busybox: Arc<[u8]> = Arc::from(read("dyncall/busybox-v2.wasm"));
    for path in ["/bin/busybox", "/bin/sh", "/bin/echo"] {
        rootfs.insert_file(path, 0o755, Arc::clone(&busybox));
    }
    for name in programs {
        rootfs.insert_file(&format!("/bin/{name}"), 0o755, read(&format!("aarch64/{name}.elf")));
    }
    let cfg = OsConfig { rootfs, argv: strs(argv), env: strs(env), memory_max: 256 << 20, ..OsConfig::default() };
    let out = run_os_blocking(host, cfg).unwrap_or_else(|e| panic!("{argv:?} failed to run: {e:?}"));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.is_empty(), "{argv:?} wrote to stderr:\n{stderr}");
    format!("{}status {}\n", String::from_utf8_lossy(&out.stdout), out.exit_code)
}

/// What [`run`] gives for a program that writes `name`'s expected output and exits with 0.
fn passes(name: &str) -> String {
    format!("{}status 0\n", expected(name))
}

/// The code runs on any arm64 host, with or without Armv8.1 LSE atomics (`SUB-2744`).
#[test]
fn native_code_is_what_runs_on_an_arm64_host() {
    ask();
    #[cfg(target_arch = "aarch64")]
    assert!(a64_native());
    #[cfg(not(target_arch = "aarch64"))]
    assert!(!a64_native());
}

/// Compiling through Wasmtime for a baseline Armv8.0 target (`has_lse=false`) builds own
/// code for programs without LSE and leaves only LSE blocks to compiled code (`SUB-2744`).
#[cfg(target_arch = "aarch64")]
#[test]
fn wasmtime_arm64_without_lse_builds_own_code_per_program() {
    use wasmos_aarch64_aot::{Options, native::Skip, translate_with};
    use wasmtime::{CodeBuilder, Config, Engine, Inlining, OptLevel};

    let mut cfg = Config::new();
    cfg.cranelift_opt_level(OptLevel::Speed)
        .memory_reservation(wasmos_vm::DEFAULT_TASK_SIZE)
        .memory_guard_size(1 << 20)
        .memory_may_move(false)
        .compiler_inlining(Inlining::No)
        .epoch_interruption(true);
    // An explicit triple uses Cranelift's baseline Armv8.0 flags (`has_lse = false`)
    // instead of probing the host CPU's features.
    let triple = if cfg!(target_os = "macos") {
        "aarch64-apple-darwin"
    } else {
        "aarch64-unknown-linux-gnu"
    };
    cfg.target(triple).expect("target");
    let engine = Engine::new(&cfg).expect("Engine::new");
    let compile_with = |engine: &Engine, name: &str| {
        let elf = read(&format!("aarch64/{name}.elf"));
        let tr = translate_with(&elf, Options { native: true }).expect("translate_with");
        let mut b = CodeBuilder::new(engine);
        b.wasm_binary(&tr.envelope, None).expect("wasm_binary");
        let _ = b.compile_module_with_foreign_code(&*tr.code).expect("compile");
        tr.native_report()
    };
    let torture = compile_with(&engine, "torture");
    assert!(torture.is_built(), "{torture:?}");
    assert_eq!(torture.skip_reasons.get(Skip::LseAtomics), 0, "{torture:?}");
    let threads = compile_with(&engine, "threads");
    assert!(threads.is_built(), "{threads:?}");
    assert!(threads.skip_reasons.get(Skip::LseAtomics) > 0, "{threads:?}");
    if wasmos_vm::a64_host_lse() {
        let mut native_cfg = Config::new();
        native_cfg
            .cranelift_opt_level(OptLevel::Speed)
            .memory_reservation(wasmos_vm::DEFAULT_TASK_SIZE)
            .memory_guard_size(1 << 20)
            .memory_may_move(false)
            .compiler_inlining(Inlining::No)
            .epoch_interruption(true);
        let native_engine = Engine::new(&native_cfg).expect("native Engine::new");
        let threads_lse = compile_with(&native_engine, "threads");
        assert!(threads_lse.is_built(), "{threads_lse:?}");
        assert_eq!(threads_lse.skip_reasons.get(Skip::LseAtomics), 0, "{threads_lse:?}");
    }
}

#[test]
fn arithmetic_control_flow_memory_and_tls() {
    let actual = run(&["torture"], &["/bin/torture", "one", "two"], &["A64_MODE=fixture"]);
    assert_eq!(actual, passes("torture"));
}

#[test]
fn cxx_exceptions_unwind() {
    assert_eq!(run(&["exceptions"], &["/bin/exceptions"], &[]), passes("exceptions"));
}

/// A child goes on in the code its parent was in, a new program starts in its own, and a
/// stack that overflows is the signal it is in compiled code.
#[test]
fn fork_clone_spawn_exec_and_stack_overflow() {
    assert_eq!(run(&["process"], &["/bin/process"], &["PATH=/bin"]), expected("process"));
}

#[test]
fn signal_handlers_run() {
    assert_eq!(run(&["signals"], &["/bin/signals"], &[]), passes("signals"));
}

#[test]
fn brk_and_udf_raise_sigtrap_and_sigill() {
    assert_eq!(run(&["traps"], &["/bin/traps"], &[]), passes("traps"));

    let elf = read("aarch64/traps.elf");
    for (arg, sig, line, offset) in [("brk", SIGTRAP, "about to brk\n", 1892), ("udf", SIGILL, "about to udf\n", 1924)] {
        let cfg = OsConfig {
            memory_max: 64 << 20,
            ..wasm_config(&elf, &["/bin/traps", arg], &[], b"")
        };
        let out = run_os_blocking(&host(), cfg).unwrap_or_else(|e| panic!("{arg}: {e:?}"));
        assert_eq!(String::from_utf8_lossy(&out.stdout), line, "{arg}");
        assert_eq!(out.exit_code, 128 + i32::from(sig), "{arg}");
        let crash = out.main_crash().unwrap_or_else(|| panic!("{arg}: expected crash report"));
        assert_eq!(crash.signal, sig, "{arg}");
        // `main`, at the instruction, and libc's start code that called it.
        assert_eq!(frames(crash), [("sub_1011a8c", offset), ("sub_10127d0", 44), ("__a64_enter", 0)], "{arg}");
    }
}

/// Exclusive loads and stores are the host's, between threads that run at the same time.
#[test]
fn threads_run() {
    assert_eq!(run(&["threads"], &["/bin/threads"], &[]), passes("threads"));
}

/// The vector instructions are the host's as well.
#[test]
fn simd_instructions_run() {
    assert_eq!(run(&["simd"], &["/bin/simd"], &[]), passes("simd"));
}

#[test]
fn what_the_go_runtime_needs() {
    assert_eq!(run(&["goruntime"], &["/bin/goruntime"], &[]), passes("goruntime"));
}

#[test]
fn fault_handler_can_skip_faulting_instructions() {
    assert_eq!(
        run(&["goruntime"], &["/bin/goruntime", "skip"], &[]),
        "about to skip\nskipped: 2 faults at 0x28 and 0x30, pc and registers right 2, returned 0x777\nstatus 0\n"
    );
}

#[test]
fn fault_handler_can_fix_and_retry_faulting_instructions() {
    assert_eq!(
        run(&["goruntime"], &["/bin/goruntime", "retry"], &[]),
        "retried: 2 faults at 0x10 and 0x18, pc and registers right 2, returned 0x5533, stored 0x5533\n\
         resethand: ran 1, signaled 1, signal 11\nstatus 0\n"
    );
}

/// Calls and jumps through pointers go through the code's own tables, one per contiguous
/// code span; `tablesfar` has 64 MiB between two parts of its code, and the hole costs
/// nothing (`SUB-2745`).
#[test]
fn calls_through_pointers_reach_their_functions() {
    let h = host();
    assert_eq!(run_on(&h, &["tables"], &["/bin/tables"], &[]), passes("tables"));
    assert_eq!(run_on(&h, &["tablesfar"], &["/bin/tablesfar"], &[]), format!("{}status 0\n", expected("tables")));
    let near = h.compile(&read("aarch64/tables.elf")).expect("compile tables").0.serialize().expect("serialize");
    let far = h.compile(&read("aarch64/tablesfar.elf")).expect("compile tablesfar").0.serialize().expect("serialize");
    assert!(far.len() < near.len() * 2, "tablesfar ({} B) should be near tables ({} B)", far.len(), near.len());
}

/// The record a function keeps on the host's stack is taken off when it returns: 25.6
/// million calls, which would use the stack up if one stayed behind.
#[test]
fn calls_leave_nothing_on_the_host_stack() {
    assert_eq!(run(&["records"], &["/bin/records"], &[]), passes("records"));
}

/// The records of calls left by `longjmp` and by a handler's `siglongjmp` stay on the host
/// stack until the code's share of it is used up, and then go all at once: a thread with a
/// small stack fills it many times over here, and goes on each time (SUB-2736).
#[test]
fn records_left_many_times_do_not_use_up_a_small_host_stack() {
    ask();
    let config = HostConfig { fiber_stack_size: 1 << 20, ..HostConfig::default() };
    let host = Arc::new(Host::new(config).unwrap_or_else(|e| panic!("Host::new: {e:?}")));
    assert_eq!(run_on(&host, &["records"], &["/bin/records"], &[]), passes("records"));
}

#[test]
fn a_call_of_an_address_that_is_no_code_is_a_segfault() {
    for name in ["tables", "tablesfar"] {
        let elf = read(&format!("aarch64/{name}.elf"));
        let cfg = OsConfig { memory_max: 256 << 20, ..wasm_config(&elf, &["/bin/tables", "wild"], &[], b"") };
        let out = run_os_blocking(&host(), cfg).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(String::from_utf8_lossy(&out.stdout), "about to jump\n", "{name}");
        assert_eq!(out.exit_code, 128 + i32::from(SIGSEGV), "{name}");
    }
}

/// The functions a crash report names, and where in each, the youngest first.
fn frames(crash: &CrashReport) -> Vec<(&str, u64)> {
    crash.frames.iter().map(|f| (f.func_name.as_deref().unwrap_or("?"), f.func_offset.unwrap_or(u64::MAX))).collect()
}

/// A store to an address of no mapping is the same signal at the same address, and the
/// report has the same frames: the code is one function to the engine, but it says which
/// instruction each of its addresses is, and its records on the host stack say which
/// calls it is in (`docs/arch.md` §8.17).
#[test]
fn a_wild_store_is_a_segfault() {
    let cfg = OsConfig { memory_max: 64 << 20, ..wasm_config(&read("aarch64/crash.elf"), &["/bin/crash"], &[], b"") };
    let out = run_os_blocking(&host(), cfg).unwrap_or_else(|e| panic!("run: {e:?}"));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "about to crash\n");
    assert_eq!(out.exit_code, 128 + i32::from(SIGSEGV));

    let crash = out.main_crash().unwrap_or_else(|| panic!("expected a crash report"));
    assert_eq!(crash.signal, SIGSEGV);
    assert_eq!(crash.reason, CrashReason::MemoryOutOfBounds);
    assert_eq!(crash.fault_address, Some(0x3000_0000));
    // `store` at the store, `middle`, `main`, libc's start code, then the module's entry.
    let expected = [("sub_1010418", 8), ("sub_10103f0", 20), ("sub_10103c0", 36), ("sub_1010660", 44), ("__a64_enter", 0)];
    assert_eq!(frames(crash), expected);
}

/// One vector in sixteen, as in `aarch64_differential.rs`: what the host's processor does
/// with an instruction between this code's own is what the recorded one did.
#[test]
fn native_code_matches_the_processor() {
    ask();
    let cases = cases(16, 0);
    assert!(cases.len() > 8000, "{} vectors", cases.len());
    compare_on_the_processor(&cases, HOW);
}

/// A program that crosses between compiled code and own code millions of times finishes
/// without growing the host stack (`SUB-2769`): each loop has an unpaired `stxr`
/// (`Skip::ExclusiveAlone`) right after its call into `own`, so the loop's continuation
/// runs as compiled code while `own` runs as own code. On a 1 MiB host fiber stack, leaking
/// a frame per crossing would hit `unwind_if_deep` after ~1,000 crossings and spin.
#[test]
fn millions_of_crossings_between_compiled_and_own_code_finish() {
    use wasmos_aarch64::encode::asm::{self, Index};
    use wasmos_aarch64_aot::native::Host as NativeHost;
    use wasmos_aarch64_aot::native_code;

    const CODE_ADDR: u64 = 0x41_0000;
    const ALIGN: u64 = 0x1_0000;
    const COUNT: u32 = 1_000_000;
    // `stxr w22, x22, [sp]`: unpaired exclusive store -> `Skip::ExclusiveAlone`, fails
    // immediately without touching memory.
    const STXR_ALONE: u32 = 0xc816_7ff6;
    const SVC: u32 = 0xd400_0001;
    let b = |delta: i32| 0x1400_0000 | ((delta as u32) & 0x03ff_ffff);
    let bl = |from: usize, to: usize| 0x9400_0000 | (((to as i32 - from as i32) as u32) & 0x03ff_ffff);
    let cbz = |reg: u32, delta: i32| 0xb400_0000 | (((delta as u32) & 0x0007_ffff) << 5) | reg;
    let cbnz = |reg: u32, delta: i32| 0xb500_0000 | (((delta as u32) & 0x0007_ffff) << 5) | reg;

    let mut words: Vec<u32> = Vec::new();
    // `own(x0) -> x0 + 1`: pure own code.
    let own = words.len();
    words.extend([asm::add_imm(0, 0, 1, false), asm::RET]);

    // `each_direct(n)` and `each_indirect(n, fn)`: compiled because `stxr` starts the
    // return block right after `bl` / `blr`.
    let emit_loop = |words: &mut Vec<u32>, indirect: bool| -> usize {
        let start = words.len();
        words.extend([
            asm::stp(Index::Pre, 29, 30, 31, -48),
            asm::stp(Index::Offset, 19, 20, 31, 16),
            asm::stp(Index::Offset, 21, 22, 31, 32),
            asm::mov_reg(19, 0),
            asm::mov_reg(20, 31),
            asm::mov_reg(21, 1),
            asm::add_imm(22, 31, 0, false),
        ]);
        let head = words.len();
        words.extend([cbz(19, 7), asm::mov_reg(0, 20)]);
        if indirect {
            words.push(asm::blr(21));
        } else {
            let at = words.len();
            words.push(bl(at, own));
        }
        words.extend([STXR_ALONE, asm::mov_reg(20, 0), asm::sub_imm(19, 19, 1, false)]);
        let back = words.len();
        words.push(b(head as i32 - back as i32));
        words.extend([
            asm::mov_reg(0, 20),
            asm::ldp(Index::Offset, 21, 22, 31, 32),
            asm::ldp(Index::Offset, 19, 20, 31, 16),
            asm::ldp(Index::Post, 29, 30, 31, 48),
            asm::RET,
        ]);
        start
    };
    let each_direct = emit_loop(&mut words, false);
    let each_indirect = emit_loop(&mut words, true);

    let entry_word = words.len();
    words.extend([
        asm::movz(19, (COUNT & 0xffff) as u16, 0),
        asm::movk(19, (COUNT >> 16) as u16, 1),
        asm::mov_reg(0, 19),
    ]);
    let at = words.len();
    words.push(bl(at, each_direct));
    words.extend([
        asm::sub_reg(0, 0, 19),
        cbnz(0, 10),
        asm::mov_reg(0, 19),
        asm::movz(1, (CODE_ADDR & 0xffff) as u16, 0),
        asm::movk(1, ((CODE_ADDR >> 16) & 0xffff) as u16, 1),
    ]);
    let at = words.len();
    words.push(bl(at, each_indirect));
    words.extend([
        asm::sub_reg(0, 0, 19),
        cbnz(0, 4),
        asm::movz(0, 0, 0),
        asm::movz(8, 94, 0),
        SVC,
        asm::movz(0, 1, 0),
        asm::movz(8, 94, 0),
        SVC,
    ]);

    let entry = CODE_ADDR + 4 * entry_word as u64;
    let code_len = 4 * words.len() as u64;
    let mut elf = b"\x7fELF\x02\x01\x01".to_vec();
    elf.resize(16, 0);
    elf.extend(2_u16.to_le_bytes()); // ET_EXEC
    elf.extend(183_u16.to_le_bytes()); // EM_AARCH64
    elf.extend(1_u32.to_le_bytes());
    elf.extend(entry.to_le_bytes());
    elf.extend(64_u64.to_le_bytes()); // e_phoff
    elf.extend(0_u64.to_le_bytes());
    elf.extend(0_u32.to_le_bytes());
    for value in [64_u16, 56, 1, 0, 0, 0] {
        elf.extend(value.to_le_bytes());
    }
    elf.extend(1_u32.to_le_bytes()); // PT_LOAD
    elf.extend(5_u32.to_le_bytes()); // PF_R | PF_X
    for value in [ALIGN, CODE_ADDR, CODE_ADDR, code_len, code_len, ALIGN] {
        elf.extend(value.to_le_bytes());
    }
    elf.resize(ALIGN as usize, 0);
    elf.extend(words.iter().flat_map(|word| word.to_le_bytes()));

    // Confirm the binary really mixes own code (`own`) and skipped/compiled blocks.
    let built = native_code(&elf, NativeHost { address_bits: 38, lse: true }).unwrap_or_else(|e| panic!("native_code: {e}"));
    assert!(built.is_built(), "expected own code to be built");
    assert!(built.stats.skipped >= 2 && built.stats.blocks > built.stats.skipped, "{:?}", built.stats);

    ask();
    let config = HostConfig { fiber_stack_size: 1 << 20, ..HostConfig::default() };
    let host = Arc::new(Host::new(config).unwrap_or_else(|e| panic!("Host::new: {e:?}")));
    let cfg = OsConfig { memory_max: 64 << 20, ..wasm_config(&elf, &["/bin/cross"], &[], b"") };
    let out = run_os_blocking(&host, cfg).unwrap_or_else(|e| panic!("run: {e:?}"));
    assert_eq!(out.exit_code, 0, "stderr: {}, crashes: {:#?}", String::from_utf8_lossy(&out.stderr), out.crashes);
}

/// `Host::inspect_aarch64_native` reports own-code status and counts, and the disk cache
/// stores a `.a64` metadata sidecar alongside `.cwasm` so warm hits retain the report (`SUB-2739`).
#[test]
fn inspect_and_warm_cache_report_own_code_status() {
    ask();
    let elf = read("aarch64/torture.elf");
    let cache_dir = std::env::temp_dir().join(format!("wasmos-a64-sidecar-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cache_dir);

    let cfg = HostConfig { cache_dir: Some(&cache_dir), ..HostConfig::default() };
    let host1 = Host::new(cfg).unwrap_or_else(|e| panic!("host1: {e:?}"));
    let inspected = host1
        .inspect_aarch64_native(&elf)
        .unwrap_or_else(|e| panic!("inspect: {e:?}"))
        .unwrap_or_else(|| panic!("expected AArch64 native inspection"));
    assert!(inspected.report.is_built(), "{inspected:?}");
    assert!(inspected.report.blocks_built > 0, "{inspected:?}");
    assert_eq!(inspected.mode(), if a64_native() { "own" } else { "compiled" });
    if a64_native() {
        assert_eq!(inspected.reason(), None);
        assert!(inspected.effective_compiled_functions() < inspected.report.functions);
    } else {
        assert!(inspected.reason().is_some());
        assert_eq!(inspected.effective_compiled_functions(), inspected.report.functions);
    }

    // Cold compile populates both `.cwasm` and `.a64` sidecar on disk.
    let _ = host1.compile(&elf).unwrap_or_else(|e| panic!("compile1: {e:?}"));
    assert_eq!(host1.cache_stats(), Some((0, 1)));
    let mut sidecars = 0_usize;
    let mut stack = vec![cache_dir.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("read_dir: {e}")).flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("a64") {
                sidecars += 1;
            }
        }
    }
    assert_eq!(sidecars, 1, "expected one .a64 sidecar file in disk cache");

    // Second Host hits the warm disk cache.
    let host2 = Host::new(HostConfig { cache_dir: Some(&cache_dir), ..HostConfig::default() })
        .unwrap_or_else(|e| panic!("host2: {e:?}"));
    let _ = host2.compile(&elf).unwrap_or_else(|e| panic!("compile2: {e:?}"));
    assert_eq!(host2.cache_stats(), Some((1, 0)));

    let _ = std::fs::remove_dir_all(&cache_dir);
}

#[test]
fn fault_handlers_outside_the_null_page() {
    assert_eq!(run(&["faults"], &["/bin/faults"], &[]), passes("faults"));
    let repro = run(&["faults"], &["/bin/faults", "repro"], &[]);
    assert!(repro.starts_with("recovered after ") && repro.ends_with(" calls\nstatus 0\n"), "{repro}");
}

#[test]
fn stack_overflow_recovers_on_a_small_host_stack() {
    ask();
    let config = HostConfig { fiber_stack_size: 256 << 10, ..HostConfig::default() };
    let host = Arc::new(Host::new(config).unwrap_or_else(|e| panic!("Host::new: {e:?}")));
    let repro = run_on(&host, &["faults"], &["/bin/faults", "repro"], &[]);
    assert!(repro.starts_with("recovered after ") && repro.ends_with(" calls\nstatus 0\n"), "{repro}");
}

#[test]
fn fault_handlers_work_from_warm_disk_cache() {
    ask();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let cache_dir = std::env::temp_dir().join(format!("wasmos-a64-native-faults-{}-{nanos}", std::process::id()));
    let elf = read("aarch64/faults.elf");
    for (pass, expect_hits) in [(1_u8, 0_usize), (2, 1)] {
        let host = Arc::new(
            Host::new(HostConfig { cache_dir: Some(&cache_dir), ..HostConfig::default() })
                .unwrap_or_else(|e| panic!("pass {pass}: {e:?}")),
        );
        host.compile(&elf).unwrap_or_else(|e| panic!("pass {pass}: compile: {e:?}"));
        assert_eq!(host.cache_stats().map(|(hits, _)| hits), Some(expect_hits), "pass {pass}");
        assert_eq!(run_on(&host, &["faults"], &["/bin/faults"], &[]), passes("faults"), "pass {pass}");
    }
    let _ = std::fs::remove_dir_all(&cache_dir);
}

/// Every vector. `A64_DIFF_PART=n/m` runs the `n`th of `m` parts.
#[test]
#[ignore = "about 170,000 vectors; run in release (CI, on the arm64 hosts)"]
fn every_vector_matches_the_processor_in_native_code() {
    ask();
    let all = cases(1, 0);
    let (part, parts) = std::env::var("A64_DIFF_PART")
        .ok()
        .and_then(|value| value.split_once('/').and_then(|(n, m)| Some((n.parse::<usize>().ok()?, m.parse::<usize>().ok()?))))
        .unwrap_or((0, 1));
    assert!(part < parts, "A64_DIFF_PART={part}/{parts}");
    let len = all.len().div_ceil(parts);
    compare_on_the_processor(all.chunks(len).nth(part).unwrap_or_default(), HOW);
}
