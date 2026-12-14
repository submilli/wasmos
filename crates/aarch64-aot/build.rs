//! Fingerprints everything that decides what native code an executable is translated to, so
//! the compiled-module cache can never serve the output of a different translator.
//!
//! The engine's version, Cranelift settings and configuration are covered separately by the
//! engine's own compatibility hash. What that hash cannot see is hashed here: this crate's
//! sources, the instruction decoder it shares with the reference executor, which also runs some instructions for translated code (`wasmos-aarch64`), the ABI crate
//! (the syscall table the imports are chosen from, the kernel block layout), and the patches to
//! the vendored engine, which keep its version number.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// Relative to this crate. All but the first are absent when the crate is built outside the
/// repository; then the crate's own sources are all there is to hash.
const INPUTS: [&str; 4] = ["src", "../aarch64/src", "../abi/src", "../../patches"];

fn collect(path: &Path, out: &mut Vec<PathBuf>) {
    match std::fs::read_dir(path) {
        Ok(entries) => entries.flatten().for_each(|entry| collect(&entry.path(), out)),
        Err(_) if path.is_file() => out.push(path.to_path_buf()),
        Err(_) => {}
    }
}

fn main() -> std::io::Result<()> {
    let mut files = Vec::new();
    for input in INPUTS {
        println!("cargo:rerun-if-changed={input}");
        collect(Path::new(input), &mut files);
    }
    files.sort();
    let mut hasher = Sha256::new();
    for file in &files {
        let bytes = std::fs::read(file)?;
        hasher.update(file.to_string_lossy().as_bytes());
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(&bytes);
    }
    let digest: String = hasher.finalize().iter().take(16).map(|byte| format!("{byte:02x}")).collect();
    println!("cargo:rustc-env=WASMOS_AARCH64_AOT_FINGERPRINT={digest}");
    Ok(())
}
