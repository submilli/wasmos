//! Fingerprints this crate's sources, so that code stored by one build of the compiler is
//! never loaded by another (`docs/wasm-engine.md` §5.4). The settings a compiler is made
//! with are hashed at run time, on top of this (`Compiler::fingerprint`).

use std::path::{Path, PathBuf};

fn collect(path: &Path, out: &mut Vec<PathBuf>) {
    match std::fs::read_dir(path) {
        Ok(entries) => entries.flatten().for_each(|entry| collect(&entry.path(), out)),
        Err(_) if path.is_file() => out.push(path.to_path_buf()),
        Err(_) => {}
    }
}

/// FNV-1a, 64 bits.
fn hash(state: u64, bytes: &[u8]) -> u64 {
    bytes.iter().fold(state, |state, byte| (state ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3))
}

fn main() -> std::io::Result<()> {
    let mut files = Vec::new();
    for input in ["src", "Cargo.toml"] {
        println!("cargo:rerun-if-changed={input}");
        collect(Path::new(input), &mut files);
    }
    files.sort();
    let mut state = 0xcbf2_9ce4_8422_2325;
    for file in &files {
        let bytes = std::fs::read(file)?;
        state = hash(state, file.to_string_lossy().replace('\\', "/").as_bytes());
        state = hash(state, &(bytes.len() as u64).to_le_bytes());
        state = hash(state, &bytes);
    }
    println!("cargo:rustc-env=WASMOS_WASM_COMPILE_FINGERPRINT={state:016x}");
    Ok(())
}
