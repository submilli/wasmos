//! Docker-style CLI (`wasmos`) for pulling, inspecting, loading, and running
//! `linux/wasm64` OCI container images on a `1 OS = 1 vCPU = 1 Store` async kernel.

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
#[cfg(unix)]
use rustix::termios::{isatty, tcgetattr, tcgetwinsize, tcsetattr, OptionalActions, Termios};
use tokio::sync::mpsc;
use wasmos_kernel::image::{ImageStore, OciRuntimeConfig};
use wasmos_kernel::net::{NetworkConfig, NetworkMode, PortMapping};
use wasmos_kernel::os::{VmInputEvent, VmRunConfig, WasmOs};
use wasmos_kernel::tty::WinSize;
use wasmos_kernel::vfs::BindMount;

#[derive(Parser)]
#[command(
    name = "wasmos",
    version,
    about = "Run Linux/wasm64 OCI containers with Docker-style ergonomics on a 1-Store async kernel"
)]
struct Cli {
    /// Override OCI image store directory (defaults to `$WASMOS_HOME` or `.wasmos`).
    #[arg(long, global = true)]
    store_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Pull a `linux/wasm64` OCI image from a registry (`ghcr.io`, Docker Hub, etc.).
    Pull {
        /// Image reference (`ghcr.io/submilli/wasm-os:latest`, `repo:tag`, `repo@sha256:...`).
        image: String,
    },
    /// Run a command in a new WasmOS container (`wasmos run -it ghcr.io/submilli/wasm-os:latest`).
    Run(RunArgs),
    /// List locally cached WasmOS OCI images.
    Images,
    /// Load an OCI or `docker save` image archive (`wasmos load -i image.tar`).
    Load(LoadArgs),
    /// Import a raw rootfs `.tar` or `.tar.gz` archive into a local 1-layer OCI image.
    Import(ImportArgs),
    /// Create a tag TARGET_IMAGE that refers to SOURCE_IMAGE.
    Tag {
        source_image: String,
        target_image: String,
    },
    /// Display low-level OCI Image Config JSON for an image.
    Inspect {
        /// Image reference (`repo[:tag]`).
        image: String,
    },
}

#[derive(Args)]
#[allow(clippy::struct_excessive_bools)]
struct RunArgs {
    /// Keep STDIN open even if not attached.
    #[arg(short = 'i', long = "interactive")]
    interactive: bool,

    /// Allocate a pseudo-TTY.
    #[arg(short = 't', long = "tty")]
    tty: bool,

    /// Automatically remove container CoW state when it exits (accepted for Docker CLI parity).
    #[arg(long = "rm")]
    rm: bool,

    /// Assign a name to the container (accepted for Docker CLI parity).
    #[arg(long = "name")]
    name: Option<String>,

    /// Pull image policy (`missing`, `always`, `never`).
    #[arg(long = "pull", default_value = "missing")]
    pull_policy: String,

    /// Network mode (`bridge`, `host`, `none`).
    #[arg(long = "network", alias = "net", default_value = "bridge")]
    network: String,

    /// Publish a container's port(s) to the host (`-p [host_ip:]host_port:container_port[/tcp|udp]`).
    #[arg(short = 'p', long = "publish")]
    publish: Vec<String>,

    /// Set custom DNS servers (`--dns 1.1.1.1`).
    #[arg(long = "dns")]
    dns: Vec<String>,

    /// Set environment variables (`-e KEY=VAL` or `-e KEY`).
    #[arg(short = 'e', long = "env")]
    env: Vec<String>,

    /// Bind mount a volume (`-v /host/dir:/guest/dir[:ro]`).
    #[arg(short = 'v', long = "volume")]
    volumes: Vec<String>,

    /// Working directory inside the container (`-w /work`).
    #[arg(short = 'w', long = "workdir")]
    workdir: Option<String>,

    /// Override the default ENTRYPOINT of the image.
    #[arg(long = "entrypoint")]
    entrypoint: Option<String>,

    /// Memory limit for the entire OS instance (e.g. `256m`, `512m`, `1g`).
    #[arg(short = 'm', long = "memory", default_value = "512m")]
    memory: String,

    /// Disable on-disk Wasmtime compiled-module cache (defaults to `<store-dir>/cache`).
    #[arg(long = "no-cache")]
    no_cache: bool,

    /// Image reference (`ghcr.io/wasmos-pkgs/wasmos:latest`, `wasmos`, `wasmos-python`, or `.tar`/`.tar.gz`).
    image: String,

    /// Command and arguments to execute inside the VM (defaults to image `Cmd`).
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<String>,
}

#[derive(Args)]
struct LoadArgs {
    /// Read from tar archive file instead of STDIN (`docker save` or OCI layout archive).
    #[arg(short = 'i', long = "input")]
    input: PathBuf,
}

#[derive(Args)]
struct ImportArgs {
    /// Path to raw rootfs `.tar` or `.tar.gz` archive.
    file: PathBuf,

    /// Target image reference (`repo[:tag]`).
    reference: String,

    /// Default working directory in OCI config.
    #[arg(long, default_value = "/root")]
    workdir: String,

    /// Default command (e.g. `/bin/bash`).
    #[arg(long, default_value = "/bin/bash")]
    cmd: String,
}

/// RAII guard restoring host terminal `Termios` on drop.
#[cfg(unix)]
struct RawTerminalGuard {
    orig: Option<Termios>,
}

#[cfg(unix)]
impl RawTerminalGuard {
    fn enter_if_tty(enable: bool) -> Self {
        if !enable || !isatty(io::stdin()) {
            return Self { orig: None };
        }
        let Ok(orig) = tcgetattr(io::stdin()) else {
            return Self { orig: None };
        };
        let mut raw = orig.clone();
        raw.make_raw();
        if tcsetattr(io::stdin(), OptionalActions::Now, &raw).is_err() {
            return Self { orig: None };
        }
        Self { orig: Some(orig) }
    }

    const fn is_raw(&self) -> bool {
        self.orig.is_some()
    }
}

#[cfg(unix)]
impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        if let Some(orig) = &self.orig {
            let _ = tcsetattr(io::stdin(), OptionalActions::Now, orig);
        }
    }
}

#[cfg(not(unix))]
struct RawTerminalGuard;

#[cfg(not(unix))]
impl RawTerminalGuard {
    const fn enter_if_tty(_enable: bool) -> Self {
        Self
    }

    const fn is_raw(&self) -> bool {
        false
    }
}

#[cfg(unix)]
fn query_host_winsize() -> WinSize {
    if let Ok(ws) = tcgetwinsize(io::stdout()) {
        if ws.ws_row > 0 && ws.ws_col > 0 {
            return WinSize {
                rows: ws.ws_row,
                cols: ws.ws_col,
                xpixel: ws.ws_xpixel,
                ypixel: ws.ws_ypixel,
            };
        }
    }
    WinSize::default()
}

#[cfg(not(unix))]
fn query_host_winsize() -> WinSize {
    WinSize::default()
}

fn parse_memory_bytes(spec: &str) -> Result<u64, String> {
    let trimmed = spec.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err("empty memory limit".to_string());
    }
    let (num_str, mult) = if let Some(s) = trimmed.strip_suffix("gb").or_else(|| trimmed.strip_suffix('g')) {
        (s, 1_u64 << 30)
    } else if let Some(s) = trimmed.strip_suffix("mb").or_else(|| trimmed.strip_suffix('m')) {
        (s, 1_u64 << 20)
    } else if let Some(s) = trimmed.strip_suffix("kb").or_else(|| trimmed.strip_suffix('k')) {
        (s, 1_u64 << 10)
    } else if let Some(s) = trimmed.strip_suffix('b') {
        (s, 1_u64)
    } else {
        (trimmed.as_str(), 1_u64)
    };
    let n = num_str
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("invalid memory limit `{spec}`"))?;
    n.checked_mul(mult)
        .ok_or_else(|| format!("memory limit `{spec}` overflows u64"))
}

fn parse_bind_mount(spec: &str) -> Result<BindMount, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    let (host_str, guest_str, read_only) = match parts.as_slice() {
        [h, g] => (*h, *g, false),
        [h, g, mode] => (*h, *g, *mode == "ro"),
        _ => {
            return Err(format!(
                "invalid volume specification `{spec}` (expected `/host:/guest[:ro]`)"
            ))
        }
    };
    let host_root = PathBuf::from(host_str);
    if !host_root.exists() {
        return Err(format!(
            "bind mount host path `{}` does not exist",
            host_root.display()
        ));
    }
    Ok(BindMount {
        guest_prefix: guest_str.to_string(),
        host_root,
        read_only,
    })
}

fn resolve_store_dir(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = explicit {
        return dir;
    }
    if let Ok(home) = env::var("WASMOS_HOME") {
        return PathBuf::from(home);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.wasmos")
}

fn resolve_cache_dir(store_dir: &Path, no_cache: bool) -> Option<PathBuf> {
    if no_cache {
        return None;
    }
    if let Ok(disabled) = env::var("WASMOS_NO_CACHE") {
        let norm = disabled.trim().to_ascii_lowercase();
        if norm == "1" || norm == "true" || norm == "yes" {
            return None;
        }
    }
    if let Ok(explicit) = env::var("WASMOS_CACHE_DIR") {
        if !explicit.trim().is_empty() {
            return Some(PathBuf::from(explicit));
        }
    }
    Some(store_dir.join("cache"))
}

const DEFAULT_BASE_IMAGE: &str = "ghcr.io/wasmos-pkgs/wasmos:latest";
const DEFAULT_PYTHON_IMAGE: &str = "ghcr.io/wasmos-pkgs/wasmos-python:latest";

fn ensure_env_base_image(store: &ImageStore) {
    let Ok(raw_path) = env::var("WASMOS_BASE_IMAGE_TAR") else {
        return;
    };
    let path = PathBuf::from(raw_path);
    if !path.is_file() {
        return;
    }
    if let Ok(bytes) = fs::read(&path) {
        if store.load_oci_or_docker_archive(&bytes).is_err() {
            let _ = store.import_rootfs_archive(
                DEFAULT_BASE_IMAGE,
                &bytes,
                OciRuntimeConfig::default(),
            );
        }
    }
}

fn resolve_image_ref(store: &ImageStore, requested: &str) -> String {
    if Path::new(requested).is_file() || store.has_reference(requested) {
        return requested.to_string();
    }
    if let Some(tag) = requested.strip_prefix("wasmos-python:") {
        return format!("ghcr.io/wasmos-pkgs/wasmos-python:{tag}");
    }
    if let Some(tag) = requested.strip_prefix("wasmos:") {
        return format!("ghcr.io/wasmos-pkgs/wasmos:{tag}");
    }
    match requested {
        "wasmos" | "wasmos-base" | "wasmos-base:latest" | "base" => DEFAULT_BASE_IMAGE.to_string(),
        "wasmos-python" => DEFAULT_PYTHON_IMAGE.to_string(),
        other => other.to_string(),
    }
}

fn merge_env(base_env: &[String], overrides: &[String]) -> Vec<String> {
    let mut map: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    for item in base_env {
        if let Some((k, v)) = item.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    for item in overrides {
        if let Some((k, v)) = item.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        } else if let Ok(val) = env::var(item) {
            map.insert(item.clone(), val);
        }
    }
    map.into_iter().map(|(k, v)| format!("{k}={v}")).collect()
}

fn cmd_pull(store: &ImageStore, image: &str) -> Result<u8, String> {
    let resolved = resolve_image_ref(store, image);
    let info = store.pull(&resolved, &mut |line| {
        let _ = writeln!(io::stderr(), "{line}");
    })?;
    println!("Status: Downloaded image for {}", info.reference.display());
    Ok(0)
}

async fn cmd_run(store: &ImageStore, store_dir: &Path, args: RunArgs) -> Result<u8, String> {
    let _ = (args.rm, &args.name);

    ensure_env_base_image(store);
    let image_ref = resolve_image_ref(store, args.image.as_str());
    let image_ref = image_ref.as_str();

    let is_direct_file = Path::new(image_ref).is_file();
    if !is_direct_file {
        let should_pull = match args.pull_policy.as_str() {
            "always" => true,
            "never" => false,
            _ => !store.has_reference(image_ref),
        };
        if should_pull {
            if args.pull_policy != "always" {
                let _ = writeln!(
                    io::stderr(),
                    "Unable to find image '{image_ref}' locally"
                );
            }
            store.pull(image_ref, &mut |line| {
                let _ = writeln!(io::stderr(), "{line}");
            })?;
        }
    }

    let mem_limit = parse_memory_bytes(&args.memory)?;
    let mut binds = Vec::with_capacity(args.volumes.len());
    for v in &args.volumes {
        binds.push(parse_bind_mount(v)?);
    }

    let net_mode = match args.network.as_str() {
        "bridge" | "default" => NetworkMode::Bridge,
        "host" => NetworkMode::Host,
        "none" | "isolated" => NetworkMode::None,
        other => {
            return Err(format!(
                "unsupported --network mode `{other}` (expected `bridge`, `host`, or `none`)"
            ))
        }
    };
    let mut published_ports = Vec::with_capacity(args.publish.len());
    for p in &args.publish {
        published_ports.push(PortMapping::parse(p)?);
    }
    let mut dns_servers = Vec::new();
    for d in &args.dns {
        let ip = d
            .parse::<std::net::IpAddr>()
            .map_err(|_| format!("invalid --dns IP `{d}`"))?;
        dns_servers.push(ip);
    }
    if dns_servers.is_empty() && net_mode.allows_external() {
        // Discover usable upstream DNS servers from host `/etc/resolv.conf`, plus public fallbacks.
        if let Ok(text) = fs::read_to_string("/etc/resolv.conf") {
            for line in text.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("nameserver") {
                    if let Some(tok) = rest.split_whitespace().next() {
                        if let Ok(ip) = tok.parse::<std::net::IpAddr>() {
                            if !ip.is_loopback() || net_mode == NetworkMode::Host {
                                dns_servers.push(ip);
                            }
                        }
                    }
                }
            }
        }
        if dns_servers.is_empty() {
            dns_servers.push(std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)));
            dns_servers.push(std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)));
        }
    }
    let network = NetworkConfig {
        mode: net_mode,
        published_ports,
        dns_servers,
    };

    let (base_image, oci_cfg, _) = store.load(image_ref)?;

    let mut argv = Vec::new();
    if let Some(ep) = &args.entrypoint {
        if !ep.is_empty() {
            argv.push(ep.clone());
        }
    } else {
        argv.extend_from_slice(&oci_cfg.entrypoint);
    }
    if !args.command.is_empty() {
        argv.extend_from_slice(&args.command);
    } else if argv.is_empty() {
        argv.extend_from_slice(&oci_cfg.cmd);
    }
    if argv.is_empty() {
        argv.push("/bin/bash".to_string());
    }

    let env = merge_env(&oci_cfg.env, &args.env);
    let workdir = args.workdir.unwrap_or_else(|| oci_cfg.working_dir.clone());

    let cache_dir = resolve_cache_dir(store_dir, args.no_cache);
    let os = WasmOs::with_cache_dir(mem_limit, cache_dir.as_deref()).map_err(|e| e.to_string())?;

    let raw_guard = RawTerminalGuard::enter_if_tty(args.tty);
    let raw_host_tty = raw_guard.is_raw();
    let initial_winsize = if args.tty {
        query_host_winsize()
    } else {
        WinSize::default()
    };

    let (in_tx, in_rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();

    if args.interactive {
        let tx_stdin = in_tx.clone();
        std::thread::spawn(move || {
            let mut stdin = io::stdin();
            let mut buf = [0_u8; 1024];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) => {
                        let _ = tx_stdin.send(VmInputEvent::Eof);
                        break;
                    }
                    Ok(n) => {
                        let chunk = buf.get(..n).unwrap_or(&[]).to_vec();
                        if tx_stdin.send(VmInputEvent::Input(chunk)).is_err() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => {
                        let _ = tx_stdin.send(VmInputEvent::Eof);
                        break;
                    }
                }
            }
        });
    } else {
        let _ = in_tx.send(VmInputEvent::Eof);
    }

    let resize_handle = if raw_host_tty {
        let tx_resize = in_tx.clone();
        Some(tokio::spawn(async move {
            let mut prev = initial_winsize;
            loop {
                tokio::time::sleep(Duration::from_millis(250)).await;
                let cur = query_host_winsize();
                if cur != prev {
                    prev = cur;
                    if tx_resize.send(VmInputEvent::Resize(cur)).is_err() {
                        break;
                    }
                }
            }
        }))
    } else {
        None
    };
    drop(in_tx);

    let out_writer = tokio::spawn(async move {
        let mut stdout = io::stdout();
        while let Some(chunk) = out_rx.recv().await {
            let _ = stdout.write_all(&chunk);
            let _ = stdout.flush();
        }
    });

    let vm_cfg = VmRunConfig {
        base_image,
        binds,
        argv,
        env,
        workdir,
        interactive_tty: args.tty,
        raw_host_tty,
        initial_winsize,
        initial_stdin: Vec::new(),
        network,
    };

    let result = os.run_vm(vm_cfg, Some(in_rx), Some(out_tx)).await;
    if let Some(h) = resize_handle {
        h.abort();
    }
    let _ = out_writer.await;
    drop(raw_guard);

    let out = result.map_err(|e| e.to_string())?;
    Ok(u8::try_from(out.exit_code.clamp(0, 255)).unwrap_or(1))
}

fn format_size(bytes: u64) -> String {
    if bytes >= (1 << 20) {
        let whole = bytes / (1 << 20);
        let tenths = (bytes % (1 << 20)).saturating_mul(10) / (1 << 20);
        format!("{whole}.{tenths}MB")
    } else if bytes >= (1 << 10) {
        format!("{}KB", bytes / (1 << 10))
    } else {
        format!("{bytes}B")
    }
}

fn cmd_images(store: &ImageStore) -> Result<u8, String> {
    ensure_env_base_image(store);
    let list = store.list()?;
    println!(
        "{:<34} {:<14} {:<16} {:<8} {:<10}",
        "REPOSITORY", "TAG", "IMAGE ID", "LAYERS", "SIZE"
    );
    for item in list {
        let (repo, tag) = item.reference.display_short();
        let short_id = item
            .manifest_digest
            .strip_prefix("sha256:")
            .unwrap_or(&item.manifest_digest);
        let id12 = short_id.get(..12).unwrap_or(short_id);
        println!(
            "{:<34} {:<14} {:<16} {:<8} {:<10}",
            repo,
            tag,
            id12,
            item.layer_count,
            format_size(item.total_layer_bytes)
        );
    }
    Ok(0)
}

fn cmd_load(store: &ImageStore, input: &Path) -> Result<u8, String> {
    let bytes = fs::read(input).map_err(|e| format!("read {}: {e}", input.display()))?;
    let loaded = store.load_oci_or_docker_archive(&bytes)?;
    for item in loaded {
        println!("Loaded image: {item}");
    }
    Ok(0)
}

fn cmd_import(
    store: &ImageStore,
    file: &Path,
    reference: &str,
    workdir: String,
    cmd: String,
) -> Result<u8, String> {
    let bytes = fs::read(file).map_err(|e| format!("read {}: {e}", file.display()))?;
    let cfg = OciRuntimeConfig {
        working_dir: workdir,
        cmd: vec![cmd],
        ..OciRuntimeConfig::default()
    };
    let info = store.import_rootfs_archive(reference, &bytes, cfg)?;
    println!("{}", info.manifest_digest);
    Ok(0)
}

fn cmd_tag(store: &ImageStore, src: &str, dst: &str) -> Result<u8, String> {
    store.tag(src, dst)?;
    Ok(0)
}

fn cmd_inspect(store: &ImageStore, image: &str) -> Result<u8, String> {
    ensure_env_base_image(store);
    let image = resolve_image_ref(store, image);
    let (_base, _runtime_cfg, raw_oci_doc) = store.load(&image)?;
    let json = serde_json::to_string_pretty(&raw_oci_doc).map_err(|e| e.to_string())?;
    println!("{json}");
    Ok(0)
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let store_dir = resolve_store_dir(cli.store_dir);
    let store = ImageStore::new(store_dir.clone());

    let res = match cli.command {
        Commands::Pull { image } => cmd_pull(&store, &image),
        Commands::Run(args) => cmd_run(&store, &store_dir, args).await,
        Commands::Images => cmd_images(&store),
        Commands::Load(args) => cmd_load(&store, &args.input),
        Commands::Import(args) => {
            cmd_import(&store, &args.file, &args.reference, args.workdir, args.cmd)
        }
        Commands::Tag {
            source_image,
            target_image,
        } => cmd_tag(&store, &source_image, &target_image),
        Commands::Inspect { image } => cmd_inspect(&store, &image),
    };

    match res {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            let _ = writeln!(io::stderr(), "wasmos: {msg}");
            ExitCode::from(1)
        }
    }
}
