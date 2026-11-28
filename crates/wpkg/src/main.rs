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
    let wpkg = Wpkg::new(PkgDb::new(cli.root), OciClient::new(cli.registry, cli.org));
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

        fn publish_tgz(&self, repo: &str, tag: &str, tgz: Vec<u8>) -> Result<(), String> {
            let layer_digest = format!("sha256:{}", sha256_hex(&tgz));
            let manifest = json!({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "layers": [{
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": layer_digest,
                    "size": tgz.len(),
                }]
            });
            let manifest_bytes = serde_json::to_vec(&manifest).map_err(|e| e.to_string())?;
            let mut guard = self.routes.lock().map_err(|e| e.to_string())?;
            guard.insert(
                format!("/v2/{repo}/blobs/{layer_digest}"),
                ("application/octet-stream".to_string(), tgz),
            );
            guard.insert(
                format!("/v2/{repo}/manifests/{tag}"),
                (
                    "application/vnd.oci.image.manifest.v1+json".to_string(),
                    manifest_bytes,
                ),
            );
            Ok(())
        }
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

        // Publish dependency `libfoo` v1.0.0-r0 and app `hello` v1.0.0-r0 depending on `libfoo`.
        let libfoo_meta = serde_json::to_vec(&json!({
            "name": "libfoo",
            "version": "1.0.0",
            "rev": 0,
            "full_version": "1.0.0-r0",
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
        reg.publish_tgz("wasmos-pkgs/libfoo", "1.0.0-r0", libfoo_tgz)?;

        let hello_v1_meta = serde_json::to_vec(&json!({
            "name": "hello",
            "version": "1.0.0",
            "rev": 0,
            "full_version": "1.0.0-r0",
            "kind": "runtime",
            "description": "Hello app",
            "runtime_deps": ["libfoo"],
            "files": ["/usr/bin/hello", "/usr/bin/hi", "/usr/share/hello-old.txt", "/usr/share/shared.txt"]
        }))
        .map_err(|e| e.to_string())?;
        let hello_v1_tgz = build_tgz(
            &[
                ("usr/bin/hello", b"\0asm-v1", 0o755),
                ("usr/share/hello-old.txt", b"old", 0o644),
                ("usr/share/shared.txt", b"shared", 0o644),
                ("usr/share/wasmos-pkg/hello.json", &hello_v1_meta, 0o644),
            ],
            &[("usr/bin/hi", "/usr/bin/hello")],
        )?;
        reg.publish_tgz("wasmos-pkgs/hello", "1.0.0-r0", hello_v1_tgz)?;

        let index_v1 = serde_json::to_vec(&json!({
            "schema": 1,
            "arch": "wasm64",
            "os": "linux",
            "triple": "wasm64-submilli-linux-musl",
            "generated_at": "2026-01-01T00:00:00Z",
            "packages": [
                {
                    "name": "libfoo",
                    "version": "1.0.0",
                    "rev": 0,
                    "full_version": "1.0.0-r0",
                    "kind": "runtime",
                    "description": "Helper library",
                    "runtime_deps": [],
                    "image": format!("{}/wasmos-pkgs/libfoo:1.0.0-r0", reg.addr)
                },
                {
                    "name": "hello",
                    "version": "1.0.0",
                    "rev": 0,
                    "full_version": "1.0.0-r0",
                    "kind": "runtime",
                    "description": "Hello app",
                    "runtime_deps": ["libfoo"],
                    "image": format!("{}/wasmos-pkgs/hello:1.0.0-r0", reg.addr)
                }
            ]
        }))
        .map_err(|e| e.to_string())?;
        let idx_tgz = build_tgz(&[("index.json", &index_v1, 0o644)], &[])?;
        reg.publish_tgz("wasmos-pkgs/index", "latest", idx_tgz)?;

        let wpkg = Wpkg::new(
            PkgDb::new(root.clone()),
            OciClient::new(reg.addr.clone(), "wasmos-pkgs".to_string()),
        );
        let mut buf = Vec::new();

        // Install `hello` -> should auto-update index & pull `libfoo` first.
        wpkg.install(&[PkgSpec::parse("hello")?], false, &mut buf)?;
        assert_eq!(
            fs::read(root.join("usr/bin/hello")).map_err(|e| e.to_string())?,
            b"\0asm-v1"
        );
        assert!(root.join("usr/bin/hi").symlink_metadata().is_ok());
        assert!(root.join("usr/share/libfoo/data.txt").is_file());
        assert!(root.join("usr/share/hello-old.txt").is_file());

        // Removing `libfoo` must fail while `hello` depends on it.
        assert!(wpkg.remove(&["libfoo".to_string()], false, &mut buf).is_err());

        // Publish `hello` v2.0.0-r0 (drops `hello-old.txt`) and upgrade.
        let hello_v2_meta = serde_json::to_vec(&json!({
            "name": "hello",
            "version": "2.0.0",
            "rev": 0,
            "full_version": "2.0.0-r0",
            "kind": "runtime",
            "description": "Hello app v2",
            "runtime_deps": ["libfoo"],
            "files": ["/usr/bin/hello", "/usr/share/shared.txt"]
        }))
        .map_err(|e| e.to_string())?;
        let hello_v2_tgz = build_tgz(
            &[
                ("usr/bin/hello", b"\0asm-v2", 0o755),
                ("usr/share/shared.txt", b"shared", 0o644),
                ("usr/share/wasmos-pkg/hello.json", &hello_v2_meta, 0o644),
            ],
            &[],
        )?;
        reg.publish_tgz("wasmos-pkgs/hello", "2.0.0-r0", hello_v2_tgz)?;
        let index_v2 = serde_json::to_vec(&json!({
            "schema": 1,
            "arch": "wasm64",
            "os": "linux",
            "triple": "wasm64-submilli-linux-musl",
            "generated_at": "2026-01-02T00:00:00Z",
            "packages": [
                {
                    "name": "libfoo",
                    "version": "1.0.0",
                    "rev": 0,
                    "full_version": "1.0.0-r0",
                    "kind": "runtime",
                    "description": "Helper library",
                    "runtime_deps": [],
                    "image": format!("{}/wasmos-pkgs/libfoo:1.0.0-r0", reg.addr)
                },
                {
                    "name": "hello",
                    "version": "2.0.0",
                    "rev": 0,
                    "full_version": "2.0.0-r0",
                    "kind": "runtime",
                    "description": "Hello app v2",
                    "runtime_deps": ["libfoo"],
                    "image": format!("{}/wasmos-pkgs/hello:2.0.0-r0", reg.addr)
                }
            ]
        }))
        .map_err(|e| e.to_string())?;
        let idx2_tgz = build_tgz(&[("index.json", &index_v2, 0o644)], &[])?;
        reg.publish_tgz("wasmos-pkgs/index", "latest", idx2_tgz)?;

        wpkg.upgrade(&[], &mut buf)?;
        assert_eq!(
            fs::read(root.join("usr/bin/hello")).map_err(|e| e.to_string())?,
            b"\0asm-v2"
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
}
