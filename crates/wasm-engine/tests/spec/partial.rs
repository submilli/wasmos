//! Scripts of the suite that wait, run for the part of them the engine has
//! (`docs/wasm-engine.md` §9.1).
//!
//! Three scripts are about what the engine has and cannot run as they are, because the
//! module everything in them is invoked on also uses something the engine lacks. The
//! manifest keeps each waiting, as its rules say. These tests run them all the same,
//! without that something: the text is changed **in memory**, the files are as upstream
//! has them, and what is taken out is named here, cut by cut.
//!
//! * `proposals/threads/atomic.wast` declares its memory `shared` (SUB-2939). The atomic
//!   instructions are the same on a memory that is not, so the word is taken out of the
//!   first module. The second module, which expects a `wait` on a shared memory to time
//!   out, is left out with its directives; what a `wait` does on a memory that is not
//!   shared is in `tests/atomics.rs`.
//! * `return_call.wast` and `return_call_indirect.wast` have, among the functions of their
//!   one module, some with two results and a second table (SUB-2933) and one that returns
//!   a typed function reference (outside the profile). Those functions are taken out, with
//!   the directives that invoke them.
//!
//! **Every cut has to be needed.** Each script is also run with one cut at a time left in,
//! and that run has to fail. So on the day the engine has what a cut was made for, the test
//! fails and says which cut to take out, and the part that runs grows by itself.

use wasmos_wasm_engine::{Config, Engine};

use super::script::{self, Outcome};
use super::TESTSUITE;

/// Lines taken out of a script: from the first line that starts with `from` up to, and not
/// including, the next line that starts with `until`. With them go the directives that
/// invoke the exports of what was there.
struct Cut {
    from: &'static str,
    until: &'static str,
    invokes: &'static [&'static str],
}

/// The script without the lines of `cuts`. The lines are emptied, so that every other
/// directive stays on its line.
fn without(script: &str, cuts: &[&Cut]) -> String {
    let upstream = TESTSUITE.read(script);
    let mut lines: Vec<&str> = upstream.lines().collect();
    for Cut { from, until, .. } in cuts {
        let start = lines.iter().position(|line| line.starts_with(from));
        let start = start.unwrap_or_else(|| panic!("{script}: no line starts with `{from}`"));
        let len = lines[start..].iter().position(|line| line.starts_with(until));
        let len = len.unwrap_or_else(|| panic!("{script}: no `{until}` after `{from}`"));
        lines[start..start + len].fill("");
    }
    lines.join("\n")
}

fn run(text: &str, skip: &dyn Fn(usize) -> bool) -> Outcome {
    let engine = Engine::new(&Config::default()).unwrap();
    script::run(&engine, text, skip, &|_| Ok(false))
}

/// The script with `cuts` made, and without the directives that invoke what they held.
fn run_without(script: &str, cuts: &[&Cut]) -> Outcome {
    let text = without(script, cuts);
    let lines: Vec<&str> = text.lines().collect();
    let gone = |line: usize| {
        let exports = cuts.iter().flat_map(|cut| cut.invokes);
        exports.into_iter().any(|export| lines[line - 1].contains(&format!("(invoke \"{export}\"")))
    };
    run(&text, &gone)
}

/// What has to be true of a part that ran: nothing failed, and it was a part.
fn passed(script: &str, outcome: &Outcome, skipped: usize, at_least: usize) {
    let Outcome { passed, skipped: left_out, .. } = outcome;
    println!("{script}, the part the engine has: {passed} directives passed, {left_out} left out");
    assert!(outcome.failed.is_empty(), "{script}: {:?}", outcome.failed);
    assert_eq!((outcome.outside, *left_out), (0, skipped), "{script}");
    assert!(*passed >= at_least, "{script}: only {passed} directives");
}

fn part(script: &str, cuts: &[Cut], skipped: usize, at_least: usize) {
    for (index, needed) in cuts.iter().enumerate() {
        let others: Vec<&Cut> =
            cuts.iter().enumerate().filter(|(other, _)| *other != index).map(|(_, cut)| cut).collect();
        let fails = !run_without(script, &others).failed.is_empty();
        assert!(fails, "{script} runs with `{}` left in: take that cut out", needed.from.trim());
    }
    let all: Vec<&Cut> = cuts.iter().collect();
    passed(script, &run_without(script, &all), skipped, at_least);
}

#[test]
fn atomics_of_the_threads_proposal_on_a_memory_that_is_not_shared() {
    const SCRIPT: &str = "proposals/threads/atomic.wast";
    const SHARED: &str = "(memory 1 1 shared)";
    // The comment that follows the last directive about the second module.
    const AFTER: &str = ";; unshared memory is OK";

    let upstream = TESTSUITE.read(SCRIPT);
    // As it is, the engine refuses its first module, and nothing after that can pass.
    assert!(!run(&upstream, &|_| false).failed.is_empty(), "{SCRIPT} runs whole now");

    let line_of = |at: usize| upstream[..at].matches('\n').count() + 1;
    let declared: Vec<usize> = upstream.match_indices(SHARED).map(|(at, _)| at).collect();
    let [first, second] = declared[..] else { panic!("{} shared memories", declared.len()) };
    // Replaced by as many bytes, so that every directive stays on its line.
    let unshared = format!("{:<width$}", "(memory 1 1)", width = SHARED.len());
    let mut text = upstream.clone();
    text.replace_range(first..first + SHARED.len(), &unshared);

    // The module is the line before its memory. It and the four directives about it.
    let left_out = line_of(second) - 1..line_of(upstream.find(AFTER).unwrap());
    let outcome = run(&text, &|line| left_out.contains(&line));
    passed(SCRIPT, &outcome, 5, 290);
}

#[test]
fn tail_calls_of_the_suite_without_two_results_and_typed_references() {
    let cuts = [
        // `$swizzle`, which has two results, and the function that tail-calls it.
        Cut {
            from: "  (func $swizzle ",
            until: "  ;; Result subtyping",
            invokes: &["type-f64-i64-to-i32-f32"],
        },
        // A function that returns a typed function reference, and one that tail-calls it:
        // up to the line that closes the module.
        Cut { from: "  ;; Result subtyping", until: ")", invokes: &["type-funcref"] },
    ];
    part("return_call.wast", &cuts, 2, 50);
}

#[test]
fn indirect_tail_calls_of_the_suite_without_two_results_and_more_tables() {
    let cuts = [
        // `$swizzle`, which has two results, and the function that tail-calls it.
        Cut { from: "  (func $swizzle ", until: "  (table funcref", invokes: &[] },
        // The second and third table, and the function that calls through each.
        Cut { from: "  ;; Multiple tables", until: "  ;; Recursion", invokes: &["call-tab"] },
        // A fourth table, which holds the function with two results.
        Cut {
            from: "  ;; Multiple parameters / multiple results",
            until: "  ;; Result subtyping",
            invokes: &["call_tailprint", "call_mpmr"],
        },
        // A fifth, for a function that returns a typed function reference: up to the line
        // that closes the module.
        Cut { from: "  ;; Result subtyping", until: ")", invokes: &["type-funcref"] },
    ];
    part("return_call_indirect.wast", &cuts, 6, 75);
}
