//! `wpkg` — package manager CLI for WasmOS (`linux/wasm64` OCI packages on `ghcr.io/wasmos-pkgs`).

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use wpkg::db::PkgDb;
use wpkg::model::PkgSpec;
use wpkg::oci::OciClient;
use wpkg::ops::Wpkg;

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
    #[arg(
        long,
        global = true,
        env = "WASMOS_OCI_REGISTRY",
        default_value = "ghcr.io"
    )]
    registry: String,

    /// OCI registry organization/namespace (defaults to `wasmos-pkgs`).
    #[arg(
        long,
        global = true,
        env = "WASMOS_OCI_ORG",
        default_value = "wasmos-pkgs"
    )]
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
