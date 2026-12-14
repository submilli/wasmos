//! On-disk compiled-module cache path resolution, directory setup, and version keying.
//!
//! Default cache location: `$SUBMILLI_HOME/wasmos/cache` (with `SUBMILLI_HOME` defaulting to
//! `~/.submilli`), overridable via explicit CLI `--cache-dir` or `WASMOS_CACHE_DIR` and
//! disableable via `--no-cache` or `WASMOS_NO_CACHE`.

#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use wasmos_abi::{TARGET_ABI_MAJOR, TARGET_ABI_MINOR};
use wasmtime::ModuleVersionStrategy;

use crate::error::KernelBug;

/// Soft total-size limit for the on-disk compiled-module cache (2 GiB).
///
/// Sized above Wasmtime's 512 MiB default so large `wasm64` binaries (`clang`, `lld`, `python`,
/// `rustc`, `busybox`, `bash`) remain warm across runs without thrashing.
pub const DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES: u64 = 2 << 30;

/// Version string hashed into Wasmtime's on-disk compilation cache key and embedded in
/// serialized module headers (`ELF_WASM_ENGINE`).
///
/// Combines the `wasmos` crate version, `wasmos-abi` major.minor, Wasmtime major version, and the
/// `patches/` fingerprint so upgrading `wasmos`, editing the vendored Cranelift/Wasmtime patches,
/// or bumping the ABI automatically invalidates stale on-disk artifacts.
#[must_use]
pub fn cache_module_version() -> String {
    format!(
        "wasmos-{}-abi-{}.{}-wt{}-p{}",
        env!("CARGO_PKG_VERSION"),
        TARGET_ABI_MAJOR,
        TARGET_ABI_MINOR,
        ModuleVersionStrategy::WasmtimeVersion.as_str(),
        env!("WASMOS_ENGINE_PATCH_FINGERPRINT"),
    )
}

fn resolve_submilli_home_from(
    submilli_home: Option<&OsStr>,
    home: Option<&OsStr>,
    userprofile: Option<&OsStr>,
) -> PathBuf {
    if let Some(dir) = submilli_home.filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    if let Some(home_dir) = home.or(userprofile).filter(|v| !v.is_empty()) {
        return PathBuf::from(home_dir).join(".submilli");
    }
    PathBuf::from(".submilli")
}

/// Resolves `$SUBMILLI_HOME`, defaulting to `~/.submilli` (or `.submilli` when no home directory
/// environment variable is set).
#[must_use]
pub fn resolve_submilli_home() -> PathBuf {
    let submilli = std::env::var_os("SUBMILLI_HOME");
    let home = std::env::var_os("HOME");
    let userprofile = std::env::var_os("USERPROFILE");
    resolve_submilli_home_from(
        submilli.as_deref(),
        home.as_deref(),
        userprofile.as_deref(),
    )
}

/// Default on-disk compiled-module cache directory: `$SUBMILLI_HOME/wasmos/cache`
/// (defaulting to `~/.submilli/wasmos/cache`).
#[must_use]
pub fn default_disk_cache_dir() -> PathBuf {
    resolve_submilli_home().join("wasmos").join("cache")
}

fn resolve_disk_cache_dir_from(
    no_cache: bool,
    no_cache_env: Option<&str>,
    explicit_dir: Option<&Path>,
    cache_dir_env: Option<&OsStr>,
    submilli_home: Option<&OsStr>,
    home: Option<&OsStr>,
    userprofile: Option<&OsStr>,
) -> Option<PathBuf> {
    if no_cache {
        return None;
    }
    if no_cache_env.is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    }) {
        return None;
    }
    if let Some(dir) = explicit_dir {
        return Some(dir.to_path_buf());
    }
    if let Some(dir) =
        cache_dir_env.filter(|v| !v.is_empty() && v.to_str().is_none_or(|s| !s.trim().is_empty()))
    {
        return Some(PathBuf::from(dir));
    }
    Some(
        resolve_submilli_home_from(submilli_home, home, userprofile)
            .join("wasmos")
            .join("cache"),
    )
}

/// Resolves the effective on-disk compiled-module cache directory.
///
/// Precedence:
/// 1. `no_cache == true` or `WASMOS_NO_CACHE=1|true|yes` -> `None`
/// 2. `explicit_dir` (e.g. CLI `--cache-dir`) -> `Some(explicit_dir)`
/// 3. `WASMOS_CACHE_DIR` (non-empty) -> `Some(WASMOS_CACHE_DIR)`
/// 4. `$SUBMILLI_HOME/wasmos/cache` (defaulting to `~/.submilli/wasmos/cache`)
#[must_use]
pub fn resolve_disk_cache_dir(explicit_dir: Option<&Path>, no_cache: bool) -> Option<PathBuf> {
    let no_cache_env = std::env::var("WASMOS_NO_CACHE").ok();
    let cache_dir_env = std::env::var_os("WASMOS_CACHE_DIR");
    let submilli = std::env::var_os("SUBMILLI_HOME");
    let home = std::env::var_os("HOME");
    let userprofile = std::env::var_os("USERPROFILE");
    resolve_disk_cache_dir_from(
        no_cache,
        no_cache_env.as_deref(),
        explicit_dir,
        cache_dir_env.as_deref(),
        submilli.as_deref(),
        home.as_deref(),
        userprofile.as_deref(),
    )
}

pub(crate) fn prepare_disk_cache_dir(dir: &Path) -> Result<(), KernelBug> {
    let existed = dir.exists();
    fs::create_dir_all(dir).map_err(|e| {
        KernelBug::Host(format!(
            "failed to create module cache directory `{}`: {e}",
            dir.display()
        ))
    })?;
    #[cfg(unix)]
    if !existed {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    let _ = existed;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_submilli_home_with_default_dot_submilli() {
        assert_eq!(
            resolve_submilli_home_from(
                Some(OsStr::new("/opt/submilli")),
                Some(OsStr::new("/home/alice")),
                None,
            ),
            PathBuf::from("/opt/submilli")
        );
        assert_eq!(
            resolve_submilli_home_from(
                Some(OsStr::new("")),
                Some(OsStr::new("/home/alice")),
                None,
            ),
            PathBuf::from("/home/alice/.submilli")
        );
        assert_eq!(
            resolve_submilli_home_from(None, None, Some(OsStr::new("C:\\Users\\alice"))),
            PathBuf::from("C:\\Users\\alice").join(".submilli")
        );
        assert_eq!(
            resolve_submilli_home_from(None, None, None),
            PathBuf::from(".submilli")
        );
    }

    #[test]
    fn resolves_disk_cache_dir_precedence() {
        let home = Some(OsStr::new("/home/alice"));
        let submilli = Some(OsStr::new("/srv/submilli"));
        let env_cache = Some(OsStr::new("/var/cache/wasmos"));
        let explicit = Path::new("/tmp/explicit-cache");

        // 1. Default without SUBMILLI_HOME -> ~/.submilli/wasmos/cache.
        assert_eq!(
            resolve_disk_cache_dir_from(false, None, None, None, None, home, None),
            Some(PathBuf::from("/home/alice/.submilli/wasmos/cache"))
        );

        // 2. SUBMILLI_HOME -> $SUBMILLI_HOME/wasmos/cache.
        assert_eq!(
            resolve_disk_cache_dir_from(false, None, None, None, submilli, home, None),
            Some(PathBuf::from("/srv/submilli/wasmos/cache"))
        );

        // 3. WASMOS_CACHE_DIR overrides SUBMILLI_HOME; blank value falls through.
        assert_eq!(
            resolve_disk_cache_dir_from(false, None, None, env_cache, submilli, home, None),
            Some(PathBuf::from("/var/cache/wasmos"))
        );
        assert_eq!(
            resolve_disk_cache_dir_from(
                false,
                None,
                None,
                Some(OsStr::new("   ")),
                submilli,
                home,
                None,
            ),
            Some(PathBuf::from("/srv/submilli/wasmos/cache"))
        );

        // 4. Explicit CLI --cache-dir overrides env vars.
        assert_eq!(
            resolve_disk_cache_dir_from(
                false,
                None,
                Some(explicit),
                env_cache,
                submilli,
                home,
                None,
            ),
            Some(explicit.to_path_buf())
        );

        // 5. no_cache flag or WASMOS_NO_CACHE disables caching.
        assert_eq!(
            resolve_disk_cache_dir_from(true, None, Some(explicit), env_cache, submilli, home, None),
            None
        );
        for truthy in ["1", "true", "TRUE", " yes "] {
            assert_eq!(
                resolve_disk_cache_dir_from(
                    false,
                    Some(truthy),
                    Some(explicit),
                    env_cache,
                    submilli,
                    home,
                    None,
                ),
                None
            );
        }
        assert_eq!(
            resolve_disk_cache_dir_from(false, Some("0"), None, None, submilli, home, None),
            Some(PathBuf::from("/srv/submilli/wasmos/cache"))
        );
    }

    #[test]
    fn cache_module_version_embeds_wasmos_abi_and_wasmtime_versions() {
        let v = cache_module_version();
        assert!(v.len() <= 255, "must fit within Wasmtime 255-byte version limit: {v}");
        assert!(
            v.contains(env!("CARGO_PKG_VERSION")),
            "version tag `{v}` must include wasmos crate version"
        );
        assert!(
            v.contains(&format!("abi-{TARGET_ABI_MAJOR}.{TARGET_ABI_MINOR}")),
            "version tag `{v}` must include ABI major.minor"
        );
        assert!(
            v.contains(&format!("-wt{}", ModuleVersionStrategy::WasmtimeVersion.as_str())),
            "version tag `{v}` must include Wasmtime major version"
        );
    }
}
