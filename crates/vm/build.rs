//! Fingerprints `patches/` into `WASMOS_ENGINE_PATCH_FINGERPRINT` so on-disk compiled `.cwasm`
//! caches automatically invalidate whenever the vendored Wasmtime/Cranelift patches change while
//! keeping Wasmtime's upstream version string unchanged.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

fn collect(path: &Path, out: &mut Vec<PathBuf>) {
    match std::fs::read_dir(path) {
        Ok(entries) => entries
            .flatten()
            .for_each(|entry| collect(&entry.path(), out)),
        Err(_) if path.is_file() => out.push(path.to_path_buf()),
        Err(_) => {}
    }
}

fn main() -> std::io::Result<()> {
    let patch_dir = Path::new("../../patches");
    println!("cargo:rerun-if-changed=../../patches");
    let mut files = Vec::new();
    collect(patch_dir, &mut files);
    files.sort();
    let mut hasher = Sha256::new();
    for file in &files {
        let bytes = std::fs::read(file)?;
        hasher.update(file.to_string_lossy().as_bytes());
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(&bytes);
    }
    let digest: String = hasher
        .finalize()
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    println!("cargo:rustc-env=WASMOS_ENGINE_PATCH_FINGERPRINT={digest}");
    Ok(())
}
