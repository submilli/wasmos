//! Guardrails for the machine code built from an AArch64 executable's own instructions
//! (`docs/arch.md` §8.17).

#![allow(clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| panic!("failed to locate workspace root"))
        .to_path_buf()
}

fn rs_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display())) {
        let path = entry.unwrap_or_else(|e| panic!("dir entry: {e}")).path();
        if path.is_dir() {
            out.extend(rs_files(&path));
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    out.sort();
    out
}

/// The lines of a file that are code, without what follows `//` in them.
fn code(path: &Path) -> String {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    text.lines().map(|line| line.split("//").next().unwrap_or_default()).collect::<Vec<_>>().join("\n")
}

/// Whether `text` has `module` as a segment of a path.
fn names_module(text: &str, module: &str) -> bool {
    let is_ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices(module).any(|(at, _)| {
        let before = text.get(..at).unwrap_or_default();
        let after = text.get(at..).and_then(|rest| rest.strip_prefix(module)).unwrap_or_default();
        let whole = !before.ends_with(is_ident) && !after.starts_with(is_ident);
        whole && (after.starts_with("::") || before.ends_with("::"))
    })
}

/// The verifier is what an error of the emitter's is caught by, so it is written apart from
/// it: an encoder, a template or a register plan the two had in common would be wrong in
/// both in the same way. It reads instructions with the decoder and takes from the rest of
/// the crate only what describes the code it is given.
#[test]
fn the_verifier_shares_only_the_decoder_with_the_emitter() {
    let native = workspace_root().join("crates/aarch64-aot/src/native");
    let mut verifier = vec![native.join("verify.rs")];
    // Its tests write the code they give it, as the emitter would.
    let tests = |path: &PathBuf| path.file_name().is_some_and(|name| name.to_string_lossy().ends_with("tests.rs"));
    verifier.extend(rs_files(&native.join("verify")).into_iter().filter(|path| !tests(path)));
    assert!(verifier.len() >= 3, "expected the verifier's files, found {verifier:?}");

    let emitter: Vec<String> = rs_files(&native)
        .iter()
        .filter(|path| path.parent() == Some(native.as_path()))
        .filter_map(|path| path.file_stem().and_then(|stem| stem.to_str()).map(String::from))
        .filter(|module| !["mod", "verify", "buffer"].contains(&module.as_str()))
        .collect();
    assert!(emitter.iter().any(|module| module == "emit") && emitter.len() > 8, "{emitter:?}");

    for path in &verifier {
        let text = code(path);
        let name = path.display();
        for module in emitter.iter().map(String::as_str).chain(["encode", "asm"]) {
            assert!(!names_module(&text, module), "{name} must not use `{module}`: the verifier shares only the decoder");
        }
        // Where the registers are is told to it in four numbers (`Owned`).
        assert!(!text.contains("Regs"), "{name} must not know the emitter's register plan");
        // Of the buffer it knows the finished code, not what assembles it.
        for what in text.split("buffer::").skip(1) {
            assert!(
                what.starts_with("Blob") || what.starts_with("Trap") || what.starts_with("{Blob, Trap}"),
                "{name} takes more of `buffer` than the finished code"
            );
        }
    }
    assert!(code(&native.join("verify.rs")).contains("wasmos_aarch64::decode::"));

    // And the emitter does not ask the verifier what it would accept.
    for path in rs_files(&native) {
        let own = path.starts_with(native.join("verify")) || path.ends_with("verify.rs") || path.ends_with("mod.rs");
        assert!(own || !names_module(&code(&path), "verify"), "{} must not use the verifier", path.display());
    }
}

/// The emitter and the verifier turn bytes into bytes: they build and are tested on every
/// host. Whether the code is used is decided from the engine's target (`machine::host`);
/// the one `cfg` is where the engine's own buffer of code exists only for its target.
#[test]
fn native_code_is_built_without_regard_to_the_host() {
    let root = workspace_root();
    for dir in ["crates/aarch64-aot/src/native", "crates/aarch64/src/encode"] {
        for path in rs_files(&root.join(dir)) {
            let text = code(&path);
            assert!(!text.contains("target_arch") && !text.contains("target_os"), "{} must build the same on every host", path.display());
        }
    }
    for path in rs_files(&root.join("crates/aarch64-aot/src")) {
        let allowed = path.ends_with("machine.rs");
        assert!(allowed || !code(&path).contains("target_arch"), "{} must not depend on the host", path.display());
    }
}

/// The code runs only on an arm64 host, so that is where CI has to run it.
#[test]
fn ci_runs_native_code_on_an_arm64_host() {
    let ci = fs::read_to_string(workspace_root().join(".github/workflows/ci.yml")).unwrap_or_else(|e| panic!("read ci.yml: {e}"));
    for needed in ["ubuntu-24.04-arm", "--test aarch64_native", "every_vector_matches_the_processor_in_native_code"] {
        assert!(ci.contains(needed), "CI must run native AArch64 code where it runs (`{needed}`)");
    }
}
