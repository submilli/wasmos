//! `wpkg` — package manager for WasmOS (`linux/wasm64` OCI packages on `ghcr.io/wasmos-pkgs`).

mod db;
mod model;
mod oci;
mod ops;

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use crate::db::PkgDb;
use crate::model::PkgSpec;
use crate::oci::OciClient;
use crate::ops::Wpkg;

#[derive(Parser)]
#[command(
    name = "wpkg",
    version,
    about = "WasmOS package manager for linux/wasm64 OCI packages"
)]
struct Cli {
    /// Target root filesystem directory (defaults to `/`).
    #[arg(long, global = true, env = "WPKG_ROOT", default_value = "/")]
    root: PathBuf,

    /// OCI registry host (defaults to `ghcr.io`).
    #[arg(long, global = true, env = "WASMOS_OCI_REGISTRY", default_value = "ghcr.io")]
    registry: String,

    /// OCI registry organization/namespace (defaults to `wasmos-pkgs`).
    #[arg(long, global = true, env = "WASMOS_OCI_ORG", default_value = "wasmos-pkgs")]
    org: String,

    /// Target ABI major version (auto-detected from `<root>/etc/wasmos-abi` or `/etc/os-release`).
    #[arg(long, global = true, env = "WPKG_ABI")]
    abi: Option<u32>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Fetch the latest package catalog from the OCI registry.
    Update,
    /// Search available packages by name or description.
    Search {
        /// Optional case-insensitive substring filter.
        query: Option<String>,
    },
    /// Show detailed metadata for a package.
    Info {
        /// Package name.
        package: String,
        /// Also print every file owned by the installed package.
        #[arg(long)]
        files: bool,
    },
    /// Install one or more packages (and their runtime dependencies).
    #[command(visible_alias = "add")]
    Install {
        /// Reinstall even if the requested version is already installed.
        #[arg(long)]
        reinstall: bool,
        /// Package names (`python`, `bash@5.3-r0`, ...).
        #[arg(required = true)]
        packages: Vec<String>,
    },
    /// Remove one or more installed packages.
    #[command(visible_aliases = ["rm", "del", "uninstall"])]
    Remove {
        /// Remove even if other installed packages depend on it.
        #[arg(short = 'f', long)]
        force: bool,
        /// Package names to remove.
        #[arg(required = true)]
        packages: Vec<String>,
    },
    /// Refresh the index and upgrade installed packages to their latest versions.
    Upgrade {
        /// Optional subset of installed packages to upgrade (defaults to all).
        packages: Vec<String>,
    },
    /// List installed packages (or all available packages with `--available`).
    #[command(visible_alias = "ls")]
    List {
        /// Show all packages available in the catalog instead of only installed ones.
        #[arg(short = 'a', long)]
        available: bool,
    },
    /// List all files owned by an installed package.
    Files {
        /// Installed package name.
        package: String,
    },
}

fn run(cli: Cli) -> Result<(), String> {
    let wpkg = Wpkg::with_abi_override(
        PkgDb::new(cli.root),
        OciClient::new(cli.registry, cli.org),
        cli.abi,
    );
    let mut stdout = io::stdout();

    match cli.command {
        Commands::Update => {
            let _ = wpkg.update(&mut stdout)?;
            Ok(())
        }
        Commands::Search { query } => wpkg.search(query.as_deref(), &mut stdout),
        Commands::Info { package, files } => wpkg.info(&package, files, &mut stdout),
        Commands::Install {
            reinstall,
            packages,
        } => {
            let mut specs = Vec::with_capacity(packages.len());
            for raw in &packages {
                specs.push(PkgSpec::parse(raw)?);
            }
            wpkg.install(&specs, reinstall, &mut stdout)
        }
        Commands::Remove { force, packages } => wpkg.remove(&packages, force, &mut stdout),
        Commands::Upgrade { packages } => wpkg.upgrade(&packages, &mut stdout),
        Commands::List { available } => wpkg.list(available, &mut stdout),
        Commands::Files { package } => wpkg.files(&package, &mut stdout),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr(), "wpkg: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::thread;

    use flate2::write::GzEncoder;
    use flate2::Compression;
    use serde_json::json;

    use crate::db::PkgDb;
    use crate::model::PkgSpec;
    use crate::oci::{sha256_hex, OciClient};
    use crate::ops::Wpkg;

    type RouteMap = Arc<Mutex<BTreeMap<String, (String, Vec<u8>)>>>;

    struct MockRegistry {
        addr: String,
        routes: RouteMap,
    }

    impl MockRegistry {
        fn start() -> Result<Self, String> {
            let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
            let addr = listener.local_addr().map_err(|e| e.to_string())?.to_string();
            let routes: RouteMap = Arc::new(Mutex::new(BTreeMap::new()));
            let routes_bg = Arc::clone(&routes);

            thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    let mut reader = BufReader::new(match stream.try_clone() {
                        Ok(s) => s,
                        Err(_) => continue,
                    });
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).is_err() {
                        continue;
                    }
                    // Drain request headers.
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
                            break;
                        }
                    }
                    let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                    let resp_opt = routes_bg
                        .lock()
                        .ok()
                        .and_then(|map| map.get(path).cloned());
                    let mut writer = stream;
                    match resp_opt {
                        Some((ctype, body)) => {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = writer.write_all(hdr.as_bytes());
                            let _ = writer.write_all(&body);
                        }
                        None => {
                            let _ = writer.write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found",
                            );
                        }
                    }
                }
            });

            Ok(Self { addr, routes })
        }

        fn publish_tgz_with_abi(
            &self,
            repo: &str,
            tag: &str,
            abi: Option<u32>,
            tgz: Vec<u8>,
        ) -> Result<(String, String), String> {
            let layer_digest = format!("sha256:{}", sha256_hex(&tgz));
            let mut annotations = serde_json::Map::new();
            if let Some(a) = abi {
                annotations.insert("org.wasmos.abi".to_string(), json!(a.to_string()));
            }
            let manifest = json!({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "annotations": annotations,
                "layers": [{
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": layer_digest,
                    "size": tgz.len(),
                }]
            });
            let manifest_bytes = serde_json::to_vec(&manifest).map_err(|e| e.to_string())?;
            let manifest_digest = format!("sha256:{}", sha256_hex(&manifest_bytes));
            let mut guard = self.routes.lock().map_err(|e| e.to_string())?;
            guard.insert(
                format!("/v2/{repo}/blobs/{layer_digest}"),
                ("application/octet-stream".to_string(), tgz),
            );
            guard.insert(
                format!("/v2/{repo}/manifests/{tag}"),
                (
                    "application/vnd.oci.image.manifest.v1+json".to_string(),
                    manifest_bytes.clone(),
                ),
            );
            guard.insert(
                format!("/v2/{repo}/manifests/{manifest_digest}"),
                (
                    "application/vnd.oci.image.manifest.v1+json".to_string(),
                    manifest_bytes,
                ),
            );
            Ok((manifest_digest, layer_digest))
        }
    }

    fn minimal_wasm_with_abi(major: u16) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(b"smli");
        payload.extend_from_slice(&major.to_le_bytes());
        payload.extend_from_slice(&0_u16.to_le_bytes());
        payload.push(0);
        payload.extend_from_slice(&[0, 0, 0]);
        payload.extend_from_slice(&0_u32.to_le_bytes());

        let name = b"submilli.target";
        let mut sec = Vec::new();
        sec.push(u8::try_from(name.len()).unwrap_or(0));
        sec.extend_from_slice(name);
        sec.extend_from_slice(&payload);

        let mut wasm = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
        wasm.push(0x00); // custom section
        wasm.push(u8::try_from(sec.len()).unwrap_or(0));
        wasm.extend_from_slice(&sec);
        wasm
    }

    fn write_rootfs_abi(root: &std::path::Path, abi: u32) -> Result<(), String> {
        let etc = root.join("etc");
        fs::create_dir_all(&etc).map_err(|e| e.to_string())?;
        fs::write(etc.join("wasmos-abi"), format!("{abi}\n")).map_err(|e| e.to_string())?;
        fs::write(
            etc.join("os-release"),
            format!("ID=wasmos\nWASMOS_ABI_MAJOR={abi}\n"),
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    fn build_tgz(files: &[(&str, &[u8], u32)], symlinks: &[(&str, &str)]) -> Result<Vec<u8>, String> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        {
            let mut tar = tar::Builder::new(&mut enc);
            for (path, content, mode) in files {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(u64::try_from(content.len()).unwrap_or(0));
                hdr.set_mode(*mode);
                hdr.set_cksum();
                tar.append_data(&mut hdr, path, *content)
                    .map_err(|e| e.to_string())?;
            }
            for (path, target) in symlinks {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_entry_type(tar::EntryType::Symlink);
                hdr.set_size(0);
                hdr.set_mode(0o777);
                tar.append_link(&mut hdr, path, target)
                    .map_err(|e| e.to_string())?;
            }
            tar.finish().map_err(|e| e.to_string())?;
        }
        enc.finish().map_err(|e| e.to_string())
    }

    fn temp_root(tag: &str) -> Result<PathBuf, String> {
        let dir = std::env::temp_dir().join(format!(
            "wpkg-test-{tag}-{}",
            std::process::id()
        ));
        if dir.exists() {
            fs::remove_dir_all(&dir).map_err(|e| e.to_string())?;
        }
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        Ok(dir)
    }

    #[test]
    fn full_lifecycle_install_deps_upgrade_remove() -> Result<(), String> {
        let reg = MockRegistry::start()?;
        let root = temp_root("lifecycle")?;
        write_rootfs_abi(&root, 2)?;

        let hello_v2_wasm = minimal_wasm_with_abi(2);

        // Publish dependency `libfoo` v2-1.0.0-r0 and app `hello` v2-1.0.0-r0 depending on `libfoo`.
        let libfoo_meta = serde_json::to_vec(&json!({
            "name": "libfoo",
            "abi": 2,
            "version": "1.0.0",
            "rev": 0,
            "full_version": "1.0.0-r0",
            "tag": "v2-1.0.0-r0",
            "kind": "runtime",
            "description": "Helper library",
            "runtime_deps": [],
            "files": ["/usr/share/libfoo/data.txt", "/usr/share/shared.txt"]
        }))
        .map_err(|e| e.to_string())?;
        let libfoo_tgz = build_tgz(
            &[
                ("usr/share/libfoo/data.txt", b"foo-v1", 0o644),
                ("usr/share/shared.txt", b"shared", 0o644),
                ("usr/share/wasmos-pkg/libfoo.json", &libfoo_meta, 0o644),
            ],
            &[],
        )?;
        let (libfoo_md, libfoo_ld) =
            reg.publish_tgz_with_abi("wasmos-pkgs/libfoo", "v2-1.0.0-r0", Some(2), libfoo_tgz)?;

        let hello_v1_meta = serde_json::to_vec(&json!({
            "name": "hello",
            "abi": 2,
            "version": "1.0.0",
            "rev": 0,
            "full_version": "1.0.0-r0",
            "tag": "v2-1.0.0-r0",
            "kind": "runtime",
            "description": "Hello app",
            "runtime_deps": ["libfoo"],
            "files": ["/usr/bin/hello", "/usr/bin/hi", "/usr/share/hello-old.txt", "/usr/share/shared.txt"]
        }))
        .map_err(|e| e.to_string())?;
        let hello_v1_tgz = build_tgz(
            &[
                ("usr/bin/hello", &hello_v2_wasm, 0o755),
                ("usr/share/hello-old.txt", b"old", 0o644),
                ("usr/share/shared.txt", b"shared", 0o644),
                ("usr/share/wasmos-pkg/hello.json", &hello_v1_meta, 0o644),
            ],
            &[("usr/bin/hi", "/usr/bin/hello")],
        )?;
        let (hello1_md, hello1_ld) =
            reg.publish_tgz_with_abi("wasmos-pkgs/hello", "v2-1.0.0-r0", Some(2), hello_v1_tgz)?;

        let index_v1 = serde_json::to_vec(&json!({
            "schema": 2,
            "abi": 2,
            "arch": "wasm64",
            "os": "linux",
            "triple": "wasm64-submilli-linux-musl",
            "generated_at": "2026-01-01T00:00:00Z",
            "packages": [
                {
                    "name": "libfoo",
                    "abi": 2,
                    "version": "1.0.0",
                    "rev": 0,
                    "full_version": "1.0.0-r0",
                    "tag": "v2-1.0.0-r0",
                    "kind": "runtime",
                    "description": "Helper library",
                    "runtime_deps": [],
                    "image": format!("{}/wasmos-pkgs/libfoo@{libfoo_md}", reg.addr),
                    "manifest_digest": libfoo_md,
                    "layer_digest": libfoo_ld
                },
                {
                    "name": "hello",
                    "abi": 2,
                    "version": "1.0.0",
                    "rev": 0,
                    "full_version": "1.0.0-r0",
                    "tag": "v2-1.0.0-r0",
                    "kind": "runtime",
                    "description": "Hello app",
                    "runtime_deps": ["libfoo"],
                    "image": format!("{}/wasmos-pkgs/hello@{hello1_md}", reg.addr),
                    "manifest_digest": hello1_md,
                    "layer_digest": hello1_ld
                }
            ]
        }))
        .map_err(|e| e.to_string())?;
        let idx_tgz = build_tgz(&[("index.json", &index_v1, 0o644)], &[])?;
        let _ = reg.publish_tgz_with_abi("wasmos-pkgs/index", "v2", Some(2), idx_tgz)?;

        let wpkg = Wpkg::new(
            PkgDb::new(root.clone()),
            OciClient::new(reg.addr.clone(), "wasmos-pkgs".to_string()),
        );
        let mut buf = Vec::new();

        // Install `hello` -> should auto-update `index:v2` & pull `libfoo` by digest first.
        wpkg.install(&[PkgSpec::parse("hello")?], false, &mut buf)?;
        assert_eq!(
            fs::read(root.join("usr/bin/hello")).map_err(|e| e.to_string())?,
            hello_v2_wasm
        );
        assert!(root.join("usr/bin/hi").symlink_metadata().is_ok());
        assert!(root.join("usr/share/libfoo/data.txt").is_file());
        assert!(root.join("usr/share/hello-old.txt").is_file());

        // Removing `libfoo` must fail while `hello` depends on it.
        assert!(wpkg.remove(&["libfoo".to_string()], false, &mut buf).is_err());

        // Publish `hello` v2-2.0.0-r0 (drops `hello-old.txt`) and upgrade.
        let mut hello_v2_wasm_new = hello_v2_wasm.clone();
        hello_v2_wasm_new.extend_from_slice(&[0x00, 0x01, 0x00]);
        let hello_v2_meta = serde_json::to_vec(&json!({
            "name": "hello",
            "abi": 2,
            "version": "2.0.0",
            "rev": 0,
            "full_version": "2.0.0-r0",
            "tag": "v2-2.0.0-r0",
            "kind": "runtime",
            "description": "Hello app v2",
            "runtime_deps": ["libfoo"],
            "files": ["/usr/bin/hello", "/usr/share/shared.txt"]
        }))
        .map_err(|e| e.to_string())?;
        let hello_v2_tgz = build_tgz(
            &[
                ("usr/bin/hello", &hello_v2_wasm_new, 0o755),
                ("usr/share/shared.txt", b"shared", 0o644),
                ("usr/share/wasmos-pkg/hello.json", &hello_v2_meta, 0o644),
            ],
            &[],
        )?;
        let (hello2_md, hello2_ld) =
            reg.publish_tgz_with_abi("wasmos-pkgs/hello", "v2-2.0.0-r0", Some(2), hello_v2_tgz)?;
        let index_v2 = serde_json::to_vec(&json!({
            "schema": 2,
            "abi": 2,
            "arch": "wasm64",
            "os": "linux",
            "triple": "wasm64-submilli-linux-musl",
            "generated_at": "2026-01-02T00:00:00Z",
            "packages": [
                {
                    "name": "libfoo",
                    "abi": 2,
                    "version": "1.0.0",
                    "rev": 0,
                    "full_version": "1.0.0-r0",
                    "tag": "v2-1.0.0-r0",
                    "kind": "runtime",
                    "description": "Helper library",
                    "runtime_deps": [],
                    "image": format!("{}/wasmos-pkgs/libfoo@{libfoo_md}", reg.addr),
                    "manifest_digest": libfoo_md,
                    "layer_digest": libfoo_ld
                },
                {
                    "name": "hello",
                    "abi": 2,
                    "version": "2.0.0",
                    "rev": 0,
                    "full_version": "2.0.0-r0",
                    "tag": "v2-2.0.0-r0",
                    "kind": "runtime",
                    "description": "Hello app v2",
                    "runtime_deps": ["libfoo"],
                    "image": format!("{}/wasmos-pkgs/hello@{hello2_md}", reg.addr),
                    "manifest_digest": hello2_md,
                    "layer_digest": hello2_ld
                }
            ]
        }))
        .map_err(|e| e.to_string())?;
        let idx2_tgz = build_tgz(&[("index.json", &index_v2, 0o644)], &[])?;
        let _ = reg.publish_tgz_with_abi("wasmos-pkgs/index", "v2", Some(2), idx2_tgz)?;

        wpkg.upgrade(&[], &mut buf)?;
        assert_eq!(
            fs::read(root.join("usr/bin/hello")).map_err(|e| e.to_string())?,
            hello_v2_wasm_new
        );
        assert!(!root.join("usr/share/hello-old.txt").exists());
        assert!(!root.join("usr/bin/hi").exists());

        // Remove `hello`: shared file must remain because `libfoo` still owns it.
        wpkg.remove(&["hello".to_string()], false, &mut buf)?;
        assert!(!root.join("usr/bin/hello").exists());
        assert!(root.join("usr/share/shared.txt").is_file());

        // Now `libfoo` can be removed cleanly, including the shared file.
        wpkg.remove(&["libfoo".to_string()], false, &mut buf)?;
        assert!(!root.join("usr/share/shared.txt").exists());
        assert!(!root.join("usr/share/libfoo/data.txt").exists());

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn rejects_v1_package_in_v2_image_and_v2_package_in_v1_image() -> Result<(), String> {
        let reg = MockRegistry::start()?;
        let root_v2 = temp_root("abi-v2-reject")?;
        write_rootfs_abi(&root_v2, 2)?;

        let wasm_v1 = minimal_wasm_with_abi(1);
        let wasm_v2 = minimal_wasm_with_abi(2);

        // 1. Legacy v1 package (no org.wasmos.abi annotation, no abi field in meta)
        let legacy_meta = serde_json::to_vec(&json!({
            "name": "legacy",
            "version": "1.0.0",
            "rev": 0,
            "full_version": "1.0.0-r0",
            "kind": "runtime",
            "files": ["/usr/bin/legacy"]
        }))
        .map_err(|e| e.to_string())?;
        let legacy_tgz = build_tgz(
            &[
                ("usr/bin/legacy", &wasm_v1, 0o755),
                ("usr/share/wasmos-pkg/legacy.json", &legacy_meta, 0o644),
            ],
            &[],
        )?;
        let (legacy_md, _) =
            reg.publish_tgz_with_abi("wasmos-pkgs/legacy", "1.0.0-r0", None, legacy_tgz)?;

        // 2. Explicit v1-annotated package
        let v1_meta = serde_json::to_vec(&json!({
            "name": "toolv1",
            "abi": 1,
            "version": "1.0.0",
            "rev": 0,
            "full_version": "1.0.0-r0",
            "kind": "runtime",
            "files": ["/usr/bin/toolv1"]
        }))
        .map_err(|e| e.to_string())?;
        let v1_tgz = build_tgz(
            &[
                ("usr/bin/toolv1", &wasm_v1, 0o755),
                ("usr/share/wasmos-pkg/toolv1.json", &v1_meta, 0o644),
            ],
            &[],
        )?;
        let _ = reg.publish_tgz_with_abi("wasmos-pkgs/toolv1", "v1-1.0.0-r0", Some(1), v1_tgz)?;

        // 3. Mislabeled manifest (claims ABI 2) with v1 embedded metadata
        let spoof_meta_tgz = build_tgz(
            &[
                ("usr/bin/spoof1", &wasm_v2, 0o755),
                ("usr/share/wasmos-pkg/spoof1.json", &v1_meta, 0o644),
            ],
            &[],
        )?;
        let _ = reg.publish_tgz_with_abi(
            "wasmos-pkgs/spoof1",
            "v2-1.0.0-r0",
            Some(2),
            spoof_meta_tgz,
        )?;

        // 4. Mislabeled manifest + metadata (claims ABI 2) containing a v1 Wasm binary
        let spoof_bin_meta = serde_json::to_vec(&json!({
            "name": "spoof2",
            "abi": 2,
            "version": "1.0.0",
            "rev": 0,
            "full_version": "1.0.0-r0",
            "kind": "runtime",
            "files": ["/usr/bin/spoof2"]
        }))
        .map_err(|e| e.to_string())?;
        let spoof_bin_tgz = build_tgz(
            &[
                ("usr/bin/spoof2", &wasm_v1, 0o755),
                ("usr/share/wasmos-pkg/spoof2.json", &spoof_bin_meta, 0o644),
            ],
            &[],
        )?;
        let _ = reg.publish_tgz_with_abi(
            "wasmos-pkgs/spoof2",
            "v2-1.0.0-r0",
            Some(2),
            spoof_bin_tgz,
        )?;

        // Empty valid v2 index so `ensure_index` succeeds on v2 image.
        let empty_v2_idx = serde_json::to_vec(&json!({
            "schema": 2,
            "abi": 2,
            "arch": "wasm64",
            "os": "linux",
            "triple": "wasm64-submilli-linux-musl",
            "packages": []
        }))
        .map_err(|e| e.to_string())?;
        let empty_v2_tgz = build_tgz(&[("index.json", &empty_v2_idx, 0o644)], &[])?;
        let _ = reg.publish_tgz_with_abi("wasmos-pkgs/index", "v2", Some(2), empty_v2_tgz)?;

        let wpkg_v2 = Wpkg::new(
            PkgDb::new(root_v2.clone()),
            OciClient::new(reg.addr.clone(), "wasmos-pkgs".to_string()),
        );
        let mut buf = Vec::new();

        fn assert_abi_rejected(res: Result<(), String>, label: &str) -> Result<(), String> {
            match res {
                Err(err) if err.contains("ABI mismatch") => Ok(()),
                Err(err) => Err(format!("{label}: unexpected error: {err}")),
                Ok(()) => Err(format!("{label}: expected ABI mismatch error, got Ok")),
            }
        }

        // All four v1 attack vectors must be rejected in the v2 image, writing zero files!
        assert_abi_rejected(
            wpkg_v2.install(&[PkgSpec::parse("legacy@1.0.0-r0")?], false, &mut buf),
            "legacy v1 tag",
        )?;
        assert!(!root_v2.join("usr/bin/legacy").exists());

        assert_abi_rejected(
            wpkg_v2.install(
                &[PkgSpec::parse(&format!("legacy@{legacy_md}"))?],
                false,
                &mut buf,
            ),
            "legacy v1 digest",
        )?;
        assert!(!root_v2.join("usr/bin/legacy").exists());

        assert_abi_rejected(
            wpkg_v2.install(&[PkgSpec::parse("toolv1@v1-1.0.0-r0")?], false, &mut buf),
            "v1 package",
        )?;
        assert!(!root_v2.join("usr/bin/toolv1").exists());

        assert_abi_rejected(
            wpkg_v2.install(&[PkgSpec::parse("spoof1@v2-1.0.0-r0")?], false, &mut buf),
            "v1 metadata",
        )?;
        assert!(!root_v2.join("usr/bin/spoof1").exists());

        assert_abi_rejected(
            wpkg_v2.install(&[PkgSpec::parse("spoof2@v2-1.0.0-r0")?], false, &mut buf),
            "v1 Wasm binary header",
        )?;
        assert!(!root_v2.join("usr/bin/spoof2").exists());

        // Reverse direction: a v2 package must also be rejected in a v1 image.
        let root_v1 = temp_root("abi-v1-reject")?;
        write_rootfs_abi(&root_v1, 1)?;
        let empty_v1_idx = serde_json::to_vec(&json!({
            "schema": 2,
            "abi": 1,
            "arch": "wasm64",
            "os": "linux",
            "triple": "wasm64-submilli-linux-musl",
            "packages": []
        }))
        .map_err(|e| e.to_string())?;
        let empty_v1_tgz = build_tgz(&[("index.json", &empty_v1_idx, 0o644)], &[])?;
        let _ = reg.publish_tgz_with_abi("wasmos-pkgs/index", "v1", Some(1), empty_v1_tgz)?;

        let wpkg_v1 = Wpkg::new(
            PkgDb::new(root_v1.clone()),
            OciClient::new(reg.addr.clone(), "wasmos-pkgs".to_string()),
        );
        assert_abi_rejected(
            wpkg_v1.install(&[PkgSpec::parse("spoof2@v2-1.0.0-r0")?], false, &mut buf),
            "v2 package in v1 image",
        )?;
        assert!(!root_v1.join("usr/bin/spoof2").exists());

        let _ = fs::remove_dir_all(&root_v2);
        let _ = fs::remove_dir_all(&root_v1);
        Ok(())
    }
}
