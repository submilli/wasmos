//! Local package database (`<root>/var/lib/wpkg`) and ABI compatibility verifier.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Cursor, Read};
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use serde::Serialize;
use tar::{Archive, EntryType};

use crate::archive::{extract_tar_gz_into, remove_unowned_files_under, sanitize_tar_path};
use crate::model::{
    EmbeddedPkgMeta, InstalledPackage, PackageIndex, DEFAULT_ABI_MAJOR, LEGACY_ABI_MAJOR,
};

/// Local package state stored under `<root>/var/lib/wpkg`.
pub struct PkgDb {
    root: PathBuf,
}

impl PkgDb {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    /// Detects the target rootfs ABI major version from:
    /// 1. `<root>/etc/wasmos-abi`
    /// 2. `<root>/etc/os-release` (`WASMOS_ABI_MAJOR=<N>`)
    /// 3. Installed package metadata (`/usr/share/wasmos-pkg/*.json`, `/var/lib/wpkg/installed/*.json`)
    /// 4. Falls back to `DEFAULT_ABI_MAJOR` (2) for fresh/empty rootfs directories.
    pub fn detect_abi_major(&self) -> Result<u32, String> {
        let abi_file = self.root.join("etc/wasmos-abi");
        if abi_file.is_file() {
            let text = fs::read_to_string(&abi_file)
                .map_err(|e| format!("failed reading {}: {e}", abi_file.display()))?;
            return parse_abi_file(&text)
                .ok_or_else(|| format!("invalid ABI version in {}", abi_file.display()));
        }

        if let Some(v) = parse_os_release_abi(&self.root.join("etc/os-release"))? {
            return Ok(v);
        }

        let installed = self.load_installed_map()?;
        let mut found: Option<u32> = None;
        for pkg in installed.values() {
            match found {
                None => found = Some(pkg.abi),
                Some(prev) if prev != pkg.abi => {
                    return Err(format!(
                        "inconsistent installed package ABIs in {} (found v{prev} and v{})",
                        self.root.display(),
                        pkg.abi
                    ));
                }
                Some(_) => {}
            }
        }
        Ok(found.unwrap_or(DEFAULT_ABI_MAJOR))
    }

    /// Validates a package tarball's ABI compatibility in memory before extracting
    /// any files into `<root>`:
    /// - checks embedded `/usr/share/wasmos-pkg/*.json` (`abi` defaults to `1` for legacy v1),
    /// - checks any Wasm binary's `submilli.target` custom section header major version.
    pub fn verify_tar_gz_abi(
        &self,
        pkg_name: &str,
        tar_gz: &[u8],
        expected_abi: u32,
    ) -> Result<(), String> {
        let mut archive = Archive::new(GzDecoder::new(Cursor::new(tar_gz)));
        let entries = archive
            .entries()
            .map_err(|e| format!("failed to open package tarball: {e}"))?;

        let mut saw_meta = false;
        for entry_res in entries {
            let mut entry = entry_res.map_err(|e| format!("corrupt tar entry in package: {e}"))?;
            let raw_path = entry
                .path()
                .map_err(|e| format!("invalid path in package tarball: {e}"))?
                .into_owned();
            let Some(rel_path) = sanitize_tar_path(&raw_path)? else {
                continue;
            };
            if !matches!(
                entry.header().entry_type(),
                EntryType::Regular | EntryType::Continuous
            ) {
                continue;
            }
            let guest_abs = format!("/{}", rel_path.to_string_lossy().replace('\\', "/"));

            if guest_abs.starts_with("/usr/share/wasmos-pkg/") && guest_abs.ends_with(".json") {
                let mut raw = Vec::new();
                entry
                    .read_to_end(&mut raw)
                    .map_err(|e| format!("failed reading {guest_abs} in tarball: {e}"))?;
                let meta: EmbeddedPkgMeta = serde_json::from_slice(&raw)
                    .map_err(|e| format!("corrupt package metadata {guest_abs}: {e}"))?;
                saw_meta = true;
                if meta.abi != expected_abi {
                    return Err(format!(
                        "ABI mismatch: package `{pkg_name}` metadata declares ABI v{}, cannot install into ABI v{expected_abi} image",
                        meta.abi
                    ));
                }
                continue;
            }

            let mut magic = [0_u8; 4];
            let n = read_up_to(&mut entry, &mut magic)
                .map_err(|e| format!("failed inspecting {guest_abs} in tarball: {e}"))?;
            if n == 4 && &magic == b"\0asm" {
                let bin_major = parse_wasm_target_abi_major_after_magic(&mut entry)
                    .map_err(|e| format!("failed reading Wasm binary {guest_abs}: {e}"))?;
                if let Some(bin_major) = bin_major {
                    if u32::from(bin_major) != expected_abi {
                        return Err(format!(
                            "ABI mismatch: binary `{guest_abs}` in package `{pkg_name}` targets ABI v{bin_major}, cannot install into ABI v{expected_abi} image"
                        ));
                    }
                }
            }
        }

        if !saw_meta && expected_abi > LEGACY_ABI_MAJOR {
            return Err(format!(
                "ABI mismatch: package `{pkg_name}` has no embedded metadata declaring ABI v{expected_abi}"
            ));
        }
        Ok(())
    }

    fn state_dir(&self) -> PathBuf {
        self.root.join("var/lib/wpkg")
    }

    fn index_path(&self) -> PathBuf {
        self.state_dir().join("index.json")
    }

    fn installed_dir(&self) -> PathBuf {
        self.state_dir().join("installed")
    }

    fn embedded_meta_dir(&self) -> PathBuf {
        self.root.join("usr/share/wasmos-pkg")
    }

    fn installed_record_path(&self, name: &str) -> PathBuf {
        self.installed_dir().join(format!("{name}.json"))
    }

    pub fn load_index(&self) -> Result<Option<PackageIndex>, String> {
        let p = self.index_path();
        if !p.is_file() {
            return Ok(None);
        }
        let bytes = fs::read(&p).map_err(|e| format!("failed reading {}: {e}", p.display()))?;
        let idx: PackageIndex = serde_json::from_slice(&bytes)
            .map_err(|e| format!("corrupt package index {}: {e}", p.display()))?;
        Ok(Some(idx))
    }

    pub fn save_index(&self, index: &PackageIndex) -> Result<(), String> {
        write_json_atomic(&self.index_path(), index, "index")
    }

    /// Loads all installed packages, merging `<root>/var/lib/wpkg/installed/*.json`
    /// with any base-image metadata in `<root>/usr/share/wasmos-pkg/*.json`.
    pub fn load_installed_map(&self) -> Result<BTreeMap<String, InstalledPackage>, String> {
        let mut map = BTreeMap::new();

        let embedded_dir = self.embedded_meta_dir();
        if embedded_dir.is_dir() {
            if let Ok(rd) = fs::read_dir(&embedded_dir) {
                for entry in rd.flatten() {
                    let path = entry.path();
                    if path.extension().and_then(|e| e.to_str()) != Some("json") {
                        continue;
                    }
                    if let Ok(bytes) = fs::read(&path) {
                        if let Ok(meta) = serde_json::from_slice::<EmbeddedPkgMeta>(&bytes) {
                            let pkg = InstalledPackage::from(meta);
                            map.insert(pkg.name.clone(), pkg);
                        }
                    }
                }
            }
        }

        let dir = self.installed_dir();
        if dir.is_dir() {
            let rd =
                fs::read_dir(&dir).map_err(|e| format!("failed reading {}: {e}", dir.display()))?;
            for entry in rd {
                let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                let bytes = fs::read(&path)
                    .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
                let pkg: InstalledPackage = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("corrupt package record {}: {e}", path.display()))?;
                map.insert(pkg.name.clone(), pkg);
            }
        }

        Ok(map)
    }

    pub fn save_installed(&self, pkg: &InstalledPackage) -> Result<(), String> {
        write_json_atomic(
            &self.installed_record_path(&pkg.name),
            pkg,
            "package record",
        )
    }

    pub fn delete_installed_record(&self, name: &str) -> Result<(), String> {
        let p = self.installed_record_path(name);
        if p.exists() {
            fs::remove_file(&p).map_err(|e| format!("failed removing {}: {e}", p.display()))?;
        }
        let embedded = self.embedded_meta_dir().join(format!("{name}.json"));
        if embedded.exists() {
            let _ = fs::remove_file(&embedded);
        }
        Ok(())
    }

    /// Extracts a gzip-compressed tar package layer into `<root>`.
    pub fn extract_tar_gz(
        &self,
        tar_gz: &[u8],
    ) -> Result<(Vec<String>, Option<EmbeddedPkgMeta>), String> {
        extract_tar_gz_into(&self.root, tar_gz)
    }

    /// Removes `files_to_remove` that are not owned by any other installed package,
    /// and prunes newly empty non-protected parent directories.
    pub fn remove_unowned_files(
        &self,
        files_to_remove: &[String],
        owned_by_others: &BTreeSet<String>,
    ) -> usize {
        remove_unowned_files_under(&self.root, files_to_remove, owned_by_others)
    }
}

fn write_json_atomic<T: Serialize>(dst: &Path, val: &T, label: &str) -> Result<(), String> {
    if let Some(dir) = dst.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("failed creating {}: {e}", dir.display()))?;
    }
    let bytes =
        serde_json::to_vec_pretty(val).map_err(|e| format!("failed serializing {label}: {e}"))?;
    let tmp = PathBuf::from(format!("{}.tmp", dst.display()));
    fs::write(&tmp, &bytes).map_err(|e| format!("failed writing {}: {e}", tmp.display()))?;
    fs::rename(&tmp, dst).map_err(|e| format!("failed replacing {}: {e}", dst.display()))
}

fn parse_os_release_abi(os_release: &Path) -> Result<Option<u32>, String> {
    if !os_release.is_file() {
        return Ok(None);
    }
    let text = fs::read_to_string(os_release)
        .map_err(|e| format!("failed reading {}: {e}", os_release.display()))?;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("WASMOS_ABI_MAJOR=")
            .or_else(|| trimmed.strip_prefix("WASMOS_ABI="))
        {
            let val = rest.trim().trim_matches('"').trim_matches('\'');
            let parsed = val.parse::<u32>().map_err(|_| {
                format!(
                    "invalid WASMOS_ABI_MAJOR `{val}` in {}",
                    os_release.display()
                )
            })?;
            if parsed == 0 {
                return Err(format!(
                    "invalid WASMOS_ABI_MAJOR `0` in {}",
                    os_release.display()
                ));
            }
            return Ok(Some(parsed));
        }
    }
    Ok(None)
}

fn parse_abi_file(text: &str) -> Option<u32> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let raw = trimmed
            .strip_prefix("WASMOS_ABI_MAJOR=")
            .or_else(|| trimmed.strip_prefix("ABI_MAJOR="))
            .unwrap_or(trimmed)
            .trim()
            .trim_matches('"')
            .trim_matches('\'');
        let raw = raw.strip_prefix('v').unwrap_or(raw);
        let v = raw.parse::<u32>().ok()?;
        return (v > 0).then_some(v);
    }
    None
}

/// Reads up to `buf.len()` bytes unless EOF is reached earlier.
fn read_up_to<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut total: usize = 0;
    while total < buf.len() {
        let Some(dst) = buf.get_mut(total..) else {
            break;
        };
        match reader.read(dst) {
            Ok(0) => break,
            Ok(n) => total = total.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

/// Streams a Wasm module's top-level sections after the 4-byte `\0asm` magic in O(1)
/// memory, skipping non-custom sections so large binaries (e.g. `clang`) never buffer
/// hundreds of megabytes in RAM.
fn parse_wasm_target_abi_major_after_magic<R: Read>(reader: &mut R) -> io::Result<Option<u16>> {
    const TARGET_SECTION_NAME: &[u8] = b"submilli.target";

    let mut version = [0_u8; 4];
    if read_up_to(reader, &mut version)? < 4 {
        return Ok(None);
    }

    loop {
        let mut id_buf = [0_u8; 1];
        if read_up_to(reader, &mut id_buf)? == 0 {
            return Ok(None);
        }
        let Some(&section_id) = id_buf.first() else {
            return Ok(None);
        };
        let Some((section_len, _)) = read_leb128_u32_reader(reader)? else {
            return Ok(None);
        };
        if section_id == 0 {
            let Some((name_len, name_leb_len)) = read_leb128_u32_reader(reader)? else {
                return Ok(None);
            };
            let Some(rem) = section_len.checked_sub(name_leb_len) else {
                return Ok(None);
            };
            if usize::try_from(name_len).ok() == Some(TARGET_SECTION_NAME.len()) && rem >= 15 {
                let mut name_buf = [0_u8; 15];
                if read_up_to(reader, &mut name_buf)? < name_buf.len() {
                    return Ok(None);
                }
                let payload_len = rem.saturating_sub(15);
                if name_buf == TARGET_SECTION_NAME && payload_len >= 6 {
                    let mut hdr = [0_u8; 6];
                    if read_up_to(reader, &mut hdr)? < hdr.len() {
                        return Ok(None);
                    }
                    if let (Some(b"smli"), Some(&lo), Some(&hi)) =
                        (hdr.get(0..4), hdr.get(4), hdr.get(5))
                    {
                        return Ok(Some(u16::from_le_bytes([lo, hi])));
                    }
                    skip_exact(reader, u64::from(payload_len.saturating_sub(6)))?;
                } else {
                    skip_exact(reader, u64::from(payload_len))?;
                }
            } else {
                skip_exact(reader, u64::from(rem))?;
            }
        } else {
            skip_exact(reader, u64::from(section_len))?;
        }
    }
}

fn skip_exact<R: Read>(reader: &mut R, len: u64) -> io::Result<()> {
    if len == 0 {
        return Ok(());
    }
    let copied = io::copy(&mut reader.take(len), &mut io::sink())?;
    if copied < len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated Wasm section",
        ));
    }
    Ok(())
}

fn read_leb128_u32_reader<R: Read>(reader: &mut R) -> io::Result<Option<(u32, u32)>> {
    let mut result: u32 = 0;
    let mut shift: u32 = 0;
    let mut count: u32 = 0;
    while shift < 35 {
        let mut b = [0_u8; 1];
        if read_up_to(reader, &mut b)? == 0 {
            return Ok(None);
        }
        let Some(&byte) = b.first() else {
            return Ok(None);
        };
        count = count.saturating_add(1);
        let Some(part) = u32::from(byte & 0x7f).checked_shl(shift) else {
            return Ok(None);
        };
        result |= part;
        if (byte & 0x80) == 0 {
            return Ok(Some((result, count)));
        }
        shift = shift.saturating_add(7);
    }
    Ok(None)
}

#[cfg(test)]
fn parse_wasm_target_abi_major(bytes: &[u8]) -> Option<u16> {
    if bytes.get(0..4) != Some(b"\0asm") {
        return None;
    }
    let rest = bytes.get(4..)?;
    let mut cur = Cursor::new(rest);
    parse_wasm_target_abi_major_after_magic(&mut cur).ok().flatten()
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn detects_abi_from_wasmos_abi_os_release_and_fallback() {
        let dir = std::env::temp_dir().join(format!("wpkg_db_abi_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        assert!(fs::create_dir_all(dir.join("etc")).is_ok());

        let db = PkgDb::new(dir.clone());
        assert_eq!(db.detect_abi_major(), Ok(DEFAULT_ABI_MAJOR));

        assert!(fs::write(
            dir.join("etc/os-release"),
            "NAME=WasmOS\nWASMOS_ABI_MAJOR=\"1\"\n"
        )
        .is_ok());
        assert_eq!(db.detect_abi_major(), Ok(1));

        assert!(fs::write(dir.join("etc/wasmos-abi"), "# comment\nv3\n").is_ok());
        assert_eq!(db.detect_abi_major(), Ok(3));

        assert!(fs::write(dir.join("etc/wasmos-abi"), "0\n").is_ok());
        assert!(db.detect_abi_major().is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_wasm_submilli_target_header_major_version() {
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        // Non-custom section (id=10 code, len=64) skipped before custom section.
        wasm.push(10);
        wasm.push(64);
        wasm.extend(std::iter::repeat_n(0_u8, 64));
        // Custom section 0: len=32 (1 + 15 + 16), name="submilli.target", payload="smli" + major=2
        wasm.push(0);
        wasm.push(32);
        wasm.push(15);
        wasm.extend_from_slice(b"submilli.target");
        wasm.extend_from_slice(b"smli\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00");
        assert_eq!(parse_wasm_target_abi_major(&wasm), Some(2));
        assert_eq!(parse_wasm_target_abi_major(b"not-wasm"), None);
    }
}
