//! The specification's test suite, run from its `.wast` scripts
//! (`docs/wasm-engine.md` §9.1).
//!
//! `tests/testsuite/` is a copy of `WebAssembly/testsuite` at the commit `manifest.txt`
//! names, never edited. The manifest says which features the engine has and which each
//! script needs (`tests/spec/README.md`):
//!
//! * a script that needs only what the engine has runs, and every directive of it has to
//!   pass: the ones that run code and the ones that say a module is malformed, invalid or
//!   cannot be linked;
//! * a script that needs more is waiting for the issue that adds it, or is outside the
//!   engine's profile. Either way each of its modules that needs what the engine lacks has
//!   to be refused.
//!
//! No script is left out: one the manifest does not list fails the test. The counts are
//! printed, and `cargo test -p wasmos-wasm-engine --test spec -- --nocapture` shows them;
//! with `WASM_SPEC_SCRIPTS=1` in the environment, so is a line for each script.
//!
//! `tests/testsuite-1.0/` is the same suite as it was for WebAssembly 1.0, run the same
//! way with a manifest of its own. It is there because today's scripts mix a few later
//! instructions into most of the MVP's (`i32.wast` has `i32.extend8_s`), so they wait for
//! the issue that adds those, and the 1.0 scripts test the same MVP instructions now.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::arithmetic_side_effects)]

mod expect;
mod manifest;
mod partial;
mod probe;
mod read;
mod retired;
mod script;
mod spectest;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use manifest::{Manifest, Verdict};
use wasmos_wasm_engine::{Capture, Config, Engine, Error, Module};

/// A copy of a suite, and the manifest that goes with it.
struct Suite {
    dir: &'static str,
    manifest: &'static str,
    /// Whether its scripts use the two directives of `retired.rs`.
    retired_directives: bool,
}

/// `WebAssembly/testsuite`: the specification's suite as it is today, every merged
/// proposal included, and the proposals that are not merged yet.
const TESTSUITE: Suite =
    Suite { dir: "tests/testsuite", manifest: "tests/spec/manifest.txt", retired_directives: false };

/// The suite as it was when WebAssembly 1.0 became a W3C Recommendation. Nothing in it
/// needs a later proposal, so it tests the MVP where today's scripts mix it with more.
const TESTSUITE_1_0: Suite = Suite {
    dir: "tests/testsuite-1.0",
    manifest: "tests/spec/manifest-1.0.txt",
    retired_directives: true,
};

impl Suite {
    fn path(&self) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join(self.dir)
    }

    fn manifest(&self) -> Manifest {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(self.manifest);
        Manifest::parse(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    /// Every script of the suite, by its path in it with `/` between the parts.
    fn scripts(&self) -> Vec<String> {
        fn walk(dir: &Path, prefix: &str, found: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let name = entry.file_name().into_string().unwrap();
                let path = format!("{prefix}{name}");
                if entry.file_type().unwrap().is_dir() {
                    walk(&entry.path(), &format!("{path}/"), found);
                } else if name.ends_with(".wast") {
                    found.push(path);
                }
            }
        }
        let mut found = Vec::new();
        walk(&self.path(), "", &mut found);
        found.sort();
        found
    }

    /// The text of a script, as the runner reads it.
    fn read(&self, path: &str) -> String {
        let text = std::fs::read_to_string(self.path().join(path)).unwrap();
        if self.retired_directives {
            retired::rewrite(&text)
        } else {
            text
        }
    }
}

/// What one script did: what to count it as, and what went wrong.
struct Report {
    verdict: Verdict,
    passed: usize,
    skipped: usize,
    /// Directives about modules outside the profile, in a script that ran.
    outside: usize,
    /// Directives the restriction on references to exceptions kept from running.
    restricted: usize,
    refused: usize,
    failures: Vec<String>,
}

/// A script the engine cannot run yet: each module of it that needs a feature the engine
/// lacks has to be refused as a module.
fn refusals(
    engine: &Engine,
    path: &str,
    text: &str,
    has: wasmparser::WasmFeatures,
) -> (usize, Vec<String>) {
    let Ok(modules) = read::modules(text) else {
        // A script the parser cannot read holds no module the engine could be given. The
        // manifest says which these are, and `unreadable` checks that it is right.
        return (0, Vec::new());
    };
    let mut refused = 0;
    let mut failures = Vec::new();
    for (line, wasm) in modules {
        if probe::valid(&wasm, has) {
            continue;
        }
        match Module::new(engine, &wasm) {
            Err(Error::Compile(_)) => refused += 1,
            Err(other) => failures.push(format!("{path}:{line}: refused oddly: {other}")),
            Ok(_) => failures.push(format!("{path}:{line}: accepted a module it has to refuse")),
        }
    }
    (refused, failures)
}

fn run(engine: &Engine, suite: &Suite, manifest: &Manifest, path: &str) -> Report {
    let verdict = manifest.verdict(path).unwrap();
    let mut report = Report {
        verdict,
        passed: 0,
        skipped: 0,
        outside: 0,
        restricted: 0,
        refused: 0,
        failures: Vec::new(),
    };
    let text = suite.read(path);
    let readable = read::modules(&text).is_ok();
    if readable == manifest.unreadable.contains_key(path) {
        let found = if readable { "can be read" } else { "cannot be read" };
        report.failures.push(format!("{path}: {found}, and the manifest says otherwise"));
    }
    if report.verdict == Verdict::Runs {
        let said = |line: usize| {
            let place = (path.to_string(), line);
            if manifest.skips.contains_key(&place) {
                script::Said::Skip
            } else if manifest.restricted.contains_key(&place) {
                script::Said::Restricted
            } else {
                script::Said::Runs
            }
        };
        // A module that is valid, and is not with everything the engine has or will have.
        let profile = probe::features(&manifest.profile());
        let is_outside = |wasm: &[u8]| {
            if probe::valid(wasm, profile) {
                return Ok(false);
            }
            probe::needs(wasm).map_or(Ok(false), |needs| manifest.outside(path, &needs))
        };
        let outcome = script::run(engine, &text, &said, &is_outside);
        report.passed = outcome.passed;
        report.skipped = outcome.skipped;
        report.outside = outcome.outside;
        report.restricted = outcome.restricted;
        // A script that ran and tested nothing is not one that passed.
        if outcome.passed == 0 && outcome.failed.is_empty() {
            let why = "no directive of it ran: its `file` line has to say what keeps it out";
            report.failures.push(format!("{path}: {why}"));
        }
        let failed = outcome.failed.into_iter();
        report.failures.extend(failed.map(|(line, why)| format!("{path}:{line}: {why}")));
    } else {
        let has = probe::features(&manifest.has());
        let (refused, failures) = refusals(engine, path, &text, has);
        report.refused = refused;
        report.failures.extend(failures);
    }
    report
}

fn run_suite(suite: &Suite, config: &Config) {
    let manifest = suite.manifest();
    let scripts = suite.scripts();
    let unlisted: Vec<&String> =
        scripts.iter().filter(|path| !manifest.files.contains_key(*path)).collect();
    assert!(unlisted.is_empty(), "scripts the manifest does not list: {unlisted:?}");
    let gone: Vec<&String> =
        manifest.files.keys().filter(|path| !scripts.contains(path)).collect();
    assert!(gone.is_empty(), "scripts the manifest lists and the suite lacks: {gone:?}");

    let engine = Engine::new(config).unwrap();
    let next = AtomicUsize::new(0);
    let reports: Mutex<BTreeMap<String, Report>> = Mutex::new(BTreeMap::new());
    let workers = std::thread::available_parallelism().map_or(4, usize::from);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                while let Some(path) = scripts.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let report = run(&engine, suite, &manifest, path);
                    reports.lock().unwrap().insert(path.clone(), report);
                }
            });
        }
    });
    let reports = reports.into_inner().unwrap();

    let count = |wanted: fn(&Verdict) -> bool| {
        reports.values().filter(|report| wanted(&report.verdict)).count()
    };
    let passed = count(|verdict| *verdict == Verdict::Runs);
    let waiting = count(|verdict| matches!(verdict, Verdict::Waits(_)));
    let outside = count(|verdict| *verdict == Verdict::Outside);
    let directives: usize = reports.values().map(|report| report.passed).sum();
    let skipped: usize = reports.values().map(|report| report.skipped).sum();
    let beyond: usize = reports.values().map(|report| report.outside).sum();
    let restricted: usize = reports.values().map(|report| report.restricted).sum();
    // Every line of the manifest's list is a directive of a script that runs.
    let listed = manifest.restricted.len();
    assert_eq!(restricted, listed, "the manifest's list of what the restriction keeps out");
    let refused: usize = reports.values().map(|report| report.refused).sum();
    let mut waits: BTreeMap<String, usize> = BTreeMap::new();
    for report in reports.values() {
        if let Verdict::Waits(issues) = &report.verdict {
            *waits.entry(issues.join("+")).or_default() += 1;
        }
    }
    let failures: Vec<&String> = reports.values().flat_map(|report| &report.failures).collect();

    // One `println!`, so that two suites running at once do not interleave.
    let mut summary = format!(
        "specification test suite: {} at {}\n  passed: {passed} scripts ({directives} \
         directives; {skipped} skipped by the manifest; {beyond} about modules outside the \
         profile, which were refused; {restricted} about modules refused because a reference \
         to an exception leaves its function)\n  waiting: {waiting} scripts",
        manifest.suite.0, manifest.suite.1
    );
    for (issues, scripts) in &waits {
        summary.push_str(&format!("\n    for {issues}: {scripts}"));
    }
    summary.push_str(&format!(
        "\n  outside the profile: {outside} scripts\n  modules refused in scripts that do \
         not run: {refused}\n  scripts the runner's parser cannot read: {}",
        manifest.unreadable.len()
    ));
    // One line for each script, for whoever asks.
    if std::env::var_os("WASM_SPEC_SCRIPTS").is_some() {
        for (path, report) in &reports {
            let (verdict, passed, outside, refused) =
                (&report.verdict, report.passed, report.outside, report.refused);
            summary.push_str(&format!(
                "\n  {path}: {verdict:?}, {passed} directives passed, {outside} about modules \
                 outside the profile, {refused} modules refused"
            ));
        }
    }
    for failure in &failures {
        summary.push_str(&format!("\n  FAILED {failure}"));
    }
    println!("{summary}");
    assert!(failures.is_empty(), "{} failures in {}", failures.len(), suite.dir);
}

#[test]
fn testsuite() {
    run_suite(&TESTSUITE, &Config::default());
}

#[test]
fn testsuite_1_0() {
    run_suite(&TESTSUITE_1_0, &Config::default());
}

/// What an embedder switches on changes nothing of what a module does
/// (`docs/wasm-engine.md` §2.1): the suite again, with safepoints in every function and
/// loop, a safepoint page for every thread, source locations, and traps that capture.
#[test]
fn testsuite_with_the_embedders_mechanisms_on() {
    let capture = Capture { registers: true, frames: 8, stack_words: 64, top_words: 4 };
    let config =
        Config { safepoints: true, safepoint_page: true, locations: true, capture, ..Config::default() };
    run_suite(&TESTSUITE, &config);
}

/// A module of more than 128 MiB of code runs as a small one does (`docs/wasm-engine.md`
/// §5.2): the suite again, with every call between two functions through a veneer. Only
/// arm64 has veneers.
#[cfg(target_arch = "aarch64")]
#[test]
fn testsuite_with_every_call_through_a_veneer() {
    run_suite(&TESTSUITE, &Config { force_veneers: true, ..Config::default() });
}

/// Prints, for every script, the features its modules need, in the manifest's form. Not a
/// test: the start of a manifest for a new commit of the suite. What a script needs beyond
/// what its modules show (a change of behaviour, not of syntax) is added by hand.
#[test]
#[ignore = "a tool: prints what each script's modules need"]
fn suggest() {
    for suite in [&TESTSUITE, &TESTSUITE_1_0] {
        println!("# {}", suite.dir);
        for path in suite.scripts() {
            let mut needs: Vec<&str> = Vec::new();
            match read::modules(&suite.read(&path)) {
                Ok(modules) => {
                    for (line, wasm) in modules {
                        match probe::needs(&wasm) {
                            Some(names) => needs.extend(names),
                            None => println!("# {path}:{line}: {}", probe::why_invalid(&wasm)),
                        }
                    }
                }
                Err(why) => println!("unreadable {path} {}", why.lines().next().unwrap_or("")),
            }
            needs.sort_unstable();
            needs.dedup();
            println!("file {path} mvp {}", needs.join(" "));
        }
    }
}

/// Prints, for every script an out-of-profile feature keeps from running, how many of its
/// modules need such a feature. Not a test: it shows which scripts are about such a
/// feature and which only touch one.
#[test]
#[ignore = "a tool: prints how much of each script is outside the profile"]
fn parts() {
    let manifest = TESTSUITE.manifest();
    let outside = |name: &str| manifest.features.get(name) == Some(&manifest::State::Outside);
    for path in TESTSUITE.scripts() {
        if manifest.verdict(&path) != Some(Verdict::Outside) {
            continue;
        }
        let Ok(modules) = read::modules(&TESTSUITE.read(&path)) else { continue };
        let needs: Vec<Vec<&str>> =
            modules.iter().filter_map(|(_, wasm)| probe::needs(wasm)).collect();
        let out = needs.iter().filter(|names| names.iter().any(|name| outside(name))).count();
        println!("parts {path} {out} of {} modules", needs.len());
    }
}
