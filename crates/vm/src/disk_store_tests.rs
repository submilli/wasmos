//! Tests of the on-disk module cache ([`super::DiskModuleCache`]) through a [`Host`] that
//! compiles into it.

use wasmos_abi::{
    DEFAULT_TASK_SIZE, TARGET_ABI_MAJOR, TARGET_ABI_MINOR, TARGET_SECTION_NAME, TargetHeader,
};

use super::*;
use crate::disk_cache::DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES;
use crate::host::Host;
use crate::module_cache::DEFAULT_MODULE_CACHE_BYTES;

fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    let mut len = payload.len();
    loop {
        let mut b = (len & 0x7f) as u8;
        len >>= 7;
        if len != 0 {
            b |= 0x80;
        }
        out.push(b);
        if len == 0 {
            break;
        }
    }
    out.extend_from_slice(payload);
}

fn minimal_v2_wasm64(tag: u8) -> Vec<u8> {
    let mut out = b"\0asm\x01\0\0\0".to_vec();
    push_section(&mut out, 1, &[1, 0x60, 0, 0]);
    let mut imp = vec![1, 8];
    imp.extend_from_slice(b"submilli");
    imp.push(6);
    imp.extend_from_slice(b"memory");
    imp.extend_from_slice(&[0x02, 0x04, 4]);
    push_section(&mut out, 2, &imp);
    push_section(&mut out, 3, &[1, 0]);
    push_section(
        &mut out,
        6,
        &[
            2, 0x7e, 1, 0x42, 0x80, 0x80, 0x0c, 0x0b, 0x7e, 1, 0x42, 0x80, 0x80, 0x04, 0x0b,
        ],
    );
    let mut exp = vec![3];
    for (name, kind, idx) in [
        ("_start", 0x00_u8, 0_u8),
        ("__stack_pointer", 0x03, 0),
        ("__tls_base", 0x03, 1),
    ] {
        exp.push(u8::try_from(name.len()).unwrap_or(0));
        exp.extend_from_slice(name.as_bytes());
        exp.push(kind);
        exp.push(idx);
    }
    push_section(&mut out, 7, &exp);
    // Unique body per `tag`: i32.const <tag>; drop; end
    push_section(&mut out, 10, &[1, 5, 0, 0x41, tag & 0x3f, 0x1a, 0x0b]);
    let hdr = TargetHeader {
        major: TARGET_ABI_MAJOR,
        minor: TARGET_ABI_MINOR,
        profile: 0,
        flags: 0,
    };
    let mut custom = vec![u8::try_from(TARGET_SECTION_NAME.len()).unwrap_or(0)];
    custom.extend_from_slice(TARGET_SECTION_NAME.as_bytes());
    custom.extend_from_slice(&hdr.encode());
    push_section(&mut out, 0, &custom);
    out
}

fn temp_submilli_cache_dir(tag: &str) -> (PathBuf, PathBuf) {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root = std::env::temp_dir().join(format!(
        "wasmos-cwasm-{tag}-{}-{nanos}",
        std::process::id()
    ));
    let cache = root.join("wasmos").join("cache");
    (root, cache)
}

fn find_cwasm_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut total = 0_u64;
    collect_cwasm_files(dir, SystemTime::now(), &mut out, &mut total);
    out.into_iter().map(|(_, _, p)| p).collect()
}

#[test]
fn cwasm_disk_cache_is_private_and_keys_by_version_abi_and_task_size() {
    let wasm = minimal_v2_wasm64(1);
    let (root, cache_dir) = temp_submilli_cache_dir("ver");
    let base_ver = "wasmos-0.2.5-abi-2.0";
    let bumped_wasmos_ver = "wasmos-0.2.6-abi-2.0";
    let bumped_abi_ver = "wasmos-0.2.5-abi-2.1";

    // 1. Cold compile writes one `.cwasm`, the engine's own file, inside owner-only cache dir.
    let h1 = Host::build_for_test(
        Some(&cache_dir),
        DEFAULT_MODULE_CACHE_BYTES,
        DEFAULT_TASK_SIZE,
        base_ver,
        DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES,
    )
    .unwrap_or_else(|e| panic!("cold host: {e:?}"));
    assert!(h1.compile(&wasm).is_ok());
    assert_eq!(h1.cache_stats(), Some((0, 1)));
    drop(h1);

    let files = find_cwasm_files(&cache_dir);
    assert_eq!(files.len(), 1, "expected 1 .cwasm file on disk");
    assert!(
        files.first().is_some_and(|p| p.starts_with(cache_dir.join(CACHE_FORMAT_SUBDIR))),
        "the artifact belongs under this format's directory: {files:?}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(&cache_dir)
            .unwrap_or_else(|e| panic!("dir meta: {e}"))
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        if let Some(f) = files.first() {
            let file_mode = fs::metadata(f)
                .unwrap_or_else(|e| panic!("file meta: {e}"))
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600);
        }
    }

    // 2. Fresh Host with same version & task_size hits.
    let h2 = Host::build_for_test(
        Some(&cache_dir),
        DEFAULT_MODULE_CACHE_BYTES,
        DEFAULT_TASK_SIZE,
        base_ver,
        DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES,
    )
    .unwrap_or_else(|e| panic!("warm host: {e:?}"));
    assert!(h2.compile(&wasm).is_ok());
    assert_eq!(h2.cache_stats(), Some((1, 0)));
    drop(h2);

    // 3. Bumped wasmos version, bumped ABI version, and different TASK_SIZE all miss.
    for (ver, ts, label) in [
        (bumped_wasmos_ver, DEFAULT_TASK_SIZE, "bumped wasmos"),
        (bumped_abi_ver, DEFAULT_TASK_SIZE, "bumped abi"),
        (base_ver, 4 << 20, "different task_size"),
    ] {
        let h = Host::build_for_test(
            Some(&cache_dir),
            DEFAULT_MODULE_CACHE_BYTES,
            ts,
            ver,
            DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES,
        )
        .unwrap_or_else(|e| panic!("{label}: {e:?}"));
        assert!(h.compile(&wasm).is_ok());
        assert_eq!(h.cache_stats(), Some((0, 1)), "{label} must miss disk cache");
    }

    // 4. Original key still hits.
    let h_final = Host::build_for_test(
        Some(&cache_dir),
        DEFAULT_MODULE_CACHE_BYTES,
        DEFAULT_TASK_SIZE,
        base_ver,
        DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES,
    )
    .unwrap_or_else(|e| panic!("recheck host: {e:?}"));
    assert!(h_final.compile(&wasm).is_ok());
    assert_eq!(h_final.cache_stats(), Some((1, 0)));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cwasm_disk_cache_recovers_from_corruption_and_prunes_over_budget() {
    let wasm_a = minimal_v2_wasm64(10);
    let wasm_b = minimal_v2_wasm64(20);
    let (root, cache_dir) = temp_submilli_cache_dir("recover");
    let ver = "wasmos-0.2.5-abi-2.0";

    let h1 = Host::build_for_test(
        Some(&cache_dir),
        DEFAULT_MODULE_CACHE_BYTES,
        DEFAULT_TASK_SIZE,
        ver,
        DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES,
    )
    .unwrap_or_else(|e| panic!("h1: {e:?}"));
    assert!(h1.compile(&wasm_a).is_ok());
    drop(h1);

    let files = find_cwasm_files(&cache_dir);
    let first_file = files
        .first()
        .cloned()
        .unwrap_or_else(|| panic!("expected cached .cwasm file"));
    let one_size = fs::metadata(&first_file)
        .unwrap_or_else(|e| panic!("meta: {e}"))
        .len();

    // Corrupt the cached file; a fresh Host must recover cleanly and rewrite a valid artifact.
    assert!(fs::write(&first_file, b"corrupted-not-a-module").is_ok());
    let h2 = Host::build_for_test(
        Some(&cache_dir),
        DEFAULT_MODULE_CACHE_BYTES,
        DEFAULT_TASK_SIZE,
        ver,
        DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES,
    )
    .unwrap_or_else(|e| panic!("h2: {e:?}"));
    assert!(h2.compile(&wasm_a).is_ok());
    assert_eq!(h2.cache_stats(), Some((0, 1)), "corrupted entry must recompile");
    drop(h2);

    let h3 = Host::build_for_test(
        Some(&cache_dir),
        DEFAULT_MODULE_CACHE_BYTES,
        DEFAULT_TASK_SIZE,
        ver,
        DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES,
    )
    .unwrap_or_else(|e| panic!("h3: {e:?}"));
    assert!(h3.compile(&wasm_a).is_ok());
    assert_eq!(h3.cache_stats(), Some((1, 0)), "rewritten entry must hit");
    drop(h3);

    // With a tight soft limit fitting only one artifact, writing `wasm_b` prunes `wasm_a`.
    let tight_limit = one_size.saturating_add(one_size / 2);
    let h4 = Host::build_for_test(
        Some(&cache_dir),
        DEFAULT_MODULE_CACHE_BYTES,
        DEFAULT_TASK_SIZE,
        ver,
        tight_limit,
    )
    .unwrap_or_else(|e| panic!("h4: {e:?}"));
    assert!(h4.compile(&wasm_b).is_ok());
    drop(h4);

    let remaining = find_cwasm_files(&cache_dir);
    assert_eq!(
        remaining.len(),
        1,
        "tight disk budget must prune oldest .cwasm entry, remaining: {remaining:?}"
    );

    let _ = fs::remove_dir_all(&root);
}

fn find_trampolines(dir: &Path) -> Option<PathBuf> {
    for entry in fs::read_dir(dir).ok()?.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(found) = find_trampolines(&path) {
                return Some(found);
            }
        } else if path.file_name().is_some_and(|name| name == "trampolines.bin") {
            return Some(path);
        }
    }
    None
}

#[test]
fn a_host_stores_the_engines_trampolines_and_the_next_one_loads_them() {
    let (root, cache_dir) = temp_submilli_cache_dir("tramp");
    let host = || {
        Host::build_for_test(
            Some(&cache_dir),
            DEFAULT_MODULE_CACHE_BYTES,
            DEFAULT_TASK_SIZE,
            "wasmos-0.2.5-abi-2.0",
            DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES,
        )
        .unwrap_or_else(|e| panic!("host: {e:?}"))
    };

    // The syscalls' types have their trampolines once the Host is made, and they are stored.
    let first = host();
    let count = first.engine().trampolines();
    assert!(count > 0);
    let file = find_trampolines(&cache_dir).unwrap_or_else(|| panic!("no trampolines stored"));
    let stored = fs::read(&file).unwrap_or_else(|e| panic!("read: {e}"));
    drop(first);

    // The next Host has the same ones, and nothing new to write.
    let second = host();
    assert_eq!(second.engine().trampolines(), count);
    second.keep_trampolines();
    assert_eq!(fs::read(&file).unwrap_or_else(|e| panic!("read: {e}")), stored);
    drop(second);

    // A file that is damaged is not loaded: the Host compiles its own and stores them anew.
    let mut damaged = stored.clone();
    if let Some(byte) = damaged.last_mut() {
        *byte ^= 0xff;
    }
    fs::write(&file, &damaged).unwrap_or_else(|e| panic!("write: {e}"));
    let third = host();
    assert_eq!(third.engine().trampolines(), count);
    assert_eq!(fs::read(&file).unwrap_or_else(|e| panic!("read: {e}")).len(), stored.len());
    assert_ne!(fs::read(&file).unwrap_or_else(|e| panic!("read: {e}")), damaged);
    drop(third);
    let _ = fs::remove_dir_all(root);
}
