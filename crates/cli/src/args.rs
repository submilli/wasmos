//! Clap CLI argument definitions and pure configuration helpers for `wasmos`.

use std::collections::BTreeMap;
use std::env;
use std::path::{Path, PathBuf};

use clap::{Args, Parser, Subcommand, ValueEnum};
use wasmos_oci::ImageStore;
use wasmos_vm::{MAX_OS_VCPUS, Mount, OomPolicy, PAGE_SIZE};

pub(crate) const DEFAULT_BASE_IMAGE: &str = "ghcr.io/wasmos-pkgs/wasmos:v2";
pub(crate) const DEFAULT_PYTHON_IMAGE: &str = "ghcr.io/wasmos-pkgs/wasmos-python:v2-3.13";

#[derive(Parser)]
#[command(
    name = "wasmos",
    version,
    about = "Run Linux/wasm64 OCI containers with Docker-style ergonomics on a 1-Store async kernel"
)]
pub(crate) struct Cli {
    /// Override OCI image store directory (defaults to `$WASMOS_HOME` or `~/.wasmos`).
    #[arg(long, global = true)]
    pub(crate) store_dir: Option<PathBuf>,
    /// Override daemon Unix control socket path (defaults to `$WASMOS_SOCKET` or `<store-dir>/wasmosd.sock`).
    #[arg(long, global = true)]
    pub(crate) socket: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) command: Commands,
}

#[derive(Subcommand)]
pub(crate) enum Commands {
    /// Pull a `linux/wasm64` OCI image from a registry (`ghcr.io`, Docker Hub, etc.).
    Pull {
        /// Image reference (`ghcr.io/submilli/wasm-os:latest`, `repo:tag`, `repo@sha256:...`).
        image: String,
    },
    /// Run a command in a new WasmOS container (`wasmos run -it ghcr.io/submilli/wasm-os:latest`).
    Run(Box<RunArgs>),
    /// List OSes managed by the background daemon.
    Ps(PsArgs),
    /// Attach local standard input, output, and error streams to a running daemon OS.
    Attach(AttachArgs),
    /// Start a created OS on the background daemon.
    Start {
        /// OS ID or name.
        target: String,
    },
    /// Stop one or more running daemon OSes cleanly.
    Stop(StopArgs),
    /// Send a signal to one or more running daemon OSes.
    Kill(KillArgs),
    /// Remove one or more daemon OS entries.
    Rm(RmArgs),
    /// Block until one or more daemon OSes stop, then print their exit codes.
    Wait {
        /// OS IDs or names.
        #[arg(required = true)]
        targets: Vec<String>,
    },
    /// Show CPU, memory, OOM, and scheduler statistics for daemon OSes.
    Stats(crate::observe::StatsArgs),
    /// Show lifecycle, signal, and OOM events for a daemon OS.
    Events(crate::observe::EventsArgs),
    /// Manage shared virtual networks on the background daemon (`create`, `rm`, `ls`).
    Network(NetworkArgs),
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
    /// Inspect an OCI image or executable (OCI config and load-time fork class).
    Inspect {
        /// Image reference (`repo[:tag]`), rootfs archive, or standalone `.wasm`/RISC-V ELF binary.
        image: String,
        /// Guest executable path inside the image to inspect for its load-time fork class.
        #[arg(long = "exe")]
        exe: Option<String>,
    },
    /// Manage the on-demand multi-OS background daemon (`start`, `serve`, `status`, `stop`).
    Daemon(crate::daemon::DaemonArgs),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum DaemonMode {
    /// Ephemeral foreground `run --rm` runs in-process; `-d`, retained OSes, and named virtual
    /// networks use the on-demand daemon.
    #[default]
    Auto,
    /// Always run via the on-demand background daemon.
    Yes,
    /// Always run in-process (do not connect to or start the daemon).
    No,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RunTarget {
    InProcess,
    Daemon,
}

#[derive(Args)]
pub(crate) struct PsArgs {
    /// Show all OSes (including ended ones; default shows only active OSes).
    #[arg(short = 'a', long = "all")]
    pub(crate) all: bool,
    /// Output OS list as JSON.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct AttachArgs {
    /// OS ID or name.
    pub(crate) target: String,
    /// Do not replay buffered output collected while unattached.
    #[arg(long = "no-replay")]
    pub(crate) no_replay: bool,
    /// Do not attach host standard input.
    #[arg(long = "no-stdin")]
    pub(crate) no_stdin: bool,
}

#[derive(Args)]
pub(crate) struct StopArgs {
    /// Seconds to wait before forcefully killing the OS (`0` kills immediately).
    #[arg(short = 't', long = "time", default_value = "10")]
    pub(crate) time: u64,
    /// OS IDs or names.
    #[arg(required = true)]
    pub(crate) targets: Vec<String>,
}

#[derive(Args)]
pub(crate) struct KillArgs {
    /// Signal name or number to send (e.g. `KILL`, `TERM`, `HUP`, `INT`, `USR1`, `15`).
    #[arg(short = 's', long = "signal", default_value = "KILL")]
    pub(crate) signal: String,
    /// Optional guest PID inside the OS to target.
    #[arg(long = "pid")]
    pub(crate) pid: Option<i32>,
    /// OS IDs or names.
    #[arg(required = true)]
    pub(crate) targets: Vec<String>,
}

#[derive(Args)]
pub(crate) struct RmArgs {
    /// Force removal of a running OS (kills it first).
    #[arg(short = 'f', long = "force")]
    pub(crate) force: bool,
    /// OS IDs or names.
    #[arg(required = true)]
    pub(crate) targets: Vec<String>,
}

#[derive(Args)]
pub(crate) struct NetworkArgs {
    #[command(subcommand)]
    pub(crate) action: NetworkAction,
}

#[derive(Subcommand)]
pub(crate) enum NetworkAction {
    /// Create a named virtual network on the daemon.
    Create { name: String },
    /// Remove a named virtual network from the daemon.
    #[command(alias = "remove")]
    Rm { name: String },
    /// List named virtual networks on the daemon.
    #[command(alias = "list")]
    Ls {
        /// Output network list as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args)]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct RunArgs {
    /// Keep STDIN open even if not attached.
    #[arg(short = 'i', long = "interactive")]
    pub(crate) interactive: bool,
    /// Allocate a pseudo-TTY.
    #[arg(short = 't', long = "tty")]
    pub(crate) tty: bool,
    /// Run container in the background on the daemon and print its OS ID.
    #[arg(short = 'd', long = "detach")]
    pub(crate) detach: bool,
    /// Execution mode (`auto`: ephemeral `--rm` runs in-process while `-d`, retained OSes, and
    /// named networks use the on-demand daemon; `yes`: always daemon; `no`: always in-process).
    #[arg(long = "daemon", value_enum, conflicts_with = "no_daemon")]
    pub(crate) daemon: Option<DaemonMode>,
    /// Shorthand for `--daemon=no` (always run in-process).
    #[arg(long = "no-daemon")]
    pub(crate) no_daemon: bool,
    /// Automatically remove container when it exits.
    #[arg(long = "rm")]
    pub(crate) rm: bool,
    /// Assign a name to the container.
    #[arg(long = "name")]
    pub(crate) name: Option<String>,
    /// Pull image policy (`missing`, `always`, `never`).
    #[arg(long = "pull", default_value = "missing")]
    pub(crate) pull_policy: String,
    /// Network mode: `bridge`, `none`, `host`, or the name of a daemon virtual network.
    #[arg(long = "network", alias = "net", default_value = "bridge")]
    pub(crate) network: String,
    /// Add network-scoped alias for this OS on a named virtual network.
    #[arg(long = "network-alias", value_name = "ALIAS")]
    pub(crate) network_alias: Vec<String>,
    /// Let the guest reach a destination the network mode does not:
    /// `DEST[:PORT[-PORT]][/tcp|/udp|/icmp]`, where `DEST` is an address, a block
    /// (`10.0.0.0/8`), `host` (this host itself) or `any`; `/icmp` is `ping`, without ports.
    #[arg(long = "net-allow", value_name = "DEST")]
    pub(crate) net_allow: Vec<String>,
    /// Keep the guest from a destination the network mode or `--net-allow` would let it
    /// reach. Same form as `--net-allow`.
    #[arg(long = "net-deny", value_name = "DEST")]
    pub(crate) net_deny: Vec<String>,
    /// Publish a container's port(s) to the host (`-p [host_ip:]host_port:container_port[/tcp|udp]`).
    #[arg(short = 'p', long = "publish")]
    pub(crate) publish: Vec<String>,
    /// Set custom DNS servers (`--dns 1.1.1.1`).
    #[arg(long = "dns")]
    pub(crate) dns: Vec<String>,
    /// Set environment variables (`-e KEY=VAL` or `-e KEY`).
    #[arg(short = 'e', long = "env")]
    pub(crate) env: Vec<String>,
    /// Bind mount a volume (`-v /host/dir:/guest/dir[:ro]`).
    #[arg(short = 'v', long = "volume")]
    pub(crate) volumes: Vec<String>,
    /// Working directory inside the container (`-w /work`).
    #[arg(short = 'w', long = "workdir")]
    pub(crate) workdir: Option<String>,
    /// Override the default ENTRYPOINT of the image.
    #[arg(long = "entrypoint")]
    pub(crate) entrypoint: Option<String>,
    /// Memory limit for the entire OS instance (e.g. `256m`, `512m`, `1g`).
    #[arg(short = 'm', long = "memory", default_value = "512m")]
    pub(crate) memory: String,
    /// Memory-limit policy (`kill-os` [default] or `fail`).
    #[arg(long = "oom-policy", default_value = "kill-os")]
    pub(crate) oom_policy: String,
    /// Number of virtual CPUs exposed to the OS instance (1..=1024).
    #[arg(long = "cpus", default_value = "1")]
    pub(crate) cpus: String,
    /// Per-process virtual address-space reservation (`TASK_SIZE`, power of two, e.g. `4g`, `16g`, `32g`, `64g`).
    #[arg(long = "task-size", default_value = "32g")]
    pub(crate) task_size: String,
    /// Most memory mappings (VMAs) the OS may hold at once; each is a host mapping (`vm.max_map_count`).
    #[arg(long = "max-vmas", default_value = "16384", value_parser = clap::value_parser!(u64).range(1..))]
    pub(crate) max_vmas: u64,
    /// Most tasks, processes and threads together, the OS may hold (`pids.max`).
    #[arg(long = "pids-limit", default_value = "4096", value_parser = clap::value_parser!(u64).range(1..))]
    pub(crate) pids_limit: u64,
    /// Host name of the OS: `uname -n`, `/etc/hostname`, and a name of loopback in `/etc/hosts`.
    #[arg(long = "hostname", default_value = "wasmos")]
    pub(crate) hostname: String,
    /// Machine architecture reported by `uname -m` (`wasm64` [default], `aarch64`, or `arm64`,
    /// normalized to Linux's canonical `aarch64`).
    #[arg(long = "arch", alias = "machine", default_value = "wasm64")]
    pub(crate) arch: String,
    /// Override on-disk compiled-module cache directory (defaults to `$WASMOS_CACHE_DIR` or `$SUBMILLI_HOME/wasmos/cache`, where `SUBMILLI_HOME` defaults to `~/.submilli`).
    #[arg(long = "cache-dir")]
    pub(crate) cache_dir: Option<PathBuf>,
    /// Disable on-disk Wasmtime compiled-module cache (defaults to `$SUBMILLI_HOME/wasmos/cache` or `~/.submilli/wasmos/cache`).
    #[arg(long = "no-cache")]
    pub(crate) no_cache: bool,
    /// Run a built-in init as PID 1 that forwards signals and reaps orphaned processes; the command
    /// runs as PID 2.
    #[arg(long = "init")]
    pub(crate) init: bool,
    /// Control symbolicated crash backtrace output to host stderr (`pid1`: the command's, `all`, `off`; overrides `$WASMOS_CRASH_LOG`).
    #[arg(long = "crash-log")]
    pub(crate) crash_log: Option<String>,
    /// Image reference (`ghcr.io/wasmos-pkgs/wasmos:v2`, `wasmos`, `wasmos-python`, or `.tar`/`.tar.gz`).
    pub(crate) image: String,
    /// Command and arguments to execute inside the VM (defaults to image `Cmd`).
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub(crate) command: Vec<String>,
}

#[derive(Args)]
pub(crate) struct LoadArgs {
    /// Read from tar archive file instead of STDIN (`docker save` or OCI layout archive).
    #[arg(short = 'i', long = "input")]
    pub(crate) input: PathBuf,
}

#[derive(Args)]
pub(crate) struct ImportArgs {
    /// Path to raw rootfs `.tar` or `.tar.gz` archive.
    pub(crate) file: PathBuf,
    /// Target image reference (`repo[:tag]`).
    pub(crate) reference: String,
    /// Default working directory in OCI config.
    #[arg(long, default_value = "/root")]
    pub(crate) workdir: String,
    /// Default command (e.g. `/bin/bash`).
    #[arg(long, default_value = "/bin/bash")]
    pub(crate) cmd: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CrashLogMode {
    Pid1,
    All,
    Off,
}

pub(crate) fn parse_crash_log_mode(spec: &str) -> Result<CrashLogMode, String> {
    match spec.trim().to_ascii_lowercase().as_str() {
        "" | "pid1" | "1" | "default" => Ok(CrashLogMode::Pid1),
        "all" => Ok(CrashLogMode::All),
        "off" | "none" | "0" | "false" => Ok(CrashLogMode::Off),
        other => Err(format!(
            "unsupported --crash-log mode `{other}` (expected `pid1`, `all`, or `off`)"
        )),
    }
}

pub(crate) fn resolve_crash_log_mode(cli: Option<&str>) -> Result<CrashLogMode, String> {
    if let Some(raw) = cli {
        return parse_crash_log_mode(raw);
    }
    match env::var("WASMOS_CRASH_LOG") {
        Ok(val) => parse_crash_log_mode(&val),
        Err(_) => Ok(CrashLogMode::Pid1),
    }
}

pub(crate) fn parse_memory_bytes(spec: &str) -> Result<u64, String> {
    let s = spec.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Err("empty memory limit".to_string());
    }
    const UNITS: [(&str, u32); 8] = [
        ("tb", 40),
        ("t", 40),
        ("gb", 30),
        ("g", 30),
        ("mb", 20),
        ("m", 20),
        ("kb", 10),
        ("k", 10),
    ];
    let (num, mult) = UNITS
        .into_iter()
        .find_map(|(u, sh)| s.strip_suffix(u).map(|n| (n, 1_u64.wrapping_shl(sh))))
        .unwrap_or_else(|| (s.strip_suffix('b').unwrap_or(&s), 1));
    let n: u64 = num
        .trim()
        .parse()
        .map_err(|_| format!("invalid memory limit `{spec}`"))?;
    n.checked_mul(mult)
        .ok_or_else(|| format!("memory limit `{spec}` overflows u64"))
}

pub(crate) fn parse_task_size_bytes(spec: &str) -> Result<u64, String> {
    let bytes =
        parse_memory_bytes(spec).map_err(|_| format!("invalid --task-size `{spec}`"))?;
    if bytes < PAGE_SIZE || !bytes.is_power_of_two() {
        return Err(format!(
            "invalid --task-size `{spec}`: must be a power of two of at least 64 KiB (e.g. `4g`, `16g`, `32g`, `64g`)"
        ));
    }
    Ok(bytes)
}

pub(crate) fn parse_oom_policy(spec: &str) -> Result<OomPolicy, String> {
    match spec.trim().to_ascii_lowercase().as_str() {
        "kill-os" | "kill_os" | "killos" => Ok(OomPolicy::KillOs),
        "fail" => Ok(OomPolicy::Fail),
        other => Err(format!(
            "unsupported --oom-policy `{other}` (expected `kill-os` or `fail`)"
        )),
    }
}

pub(crate) fn parse_cpus(spec: &str) -> Result<usize, String> {
    let trimmed = spec.trim();
    let count: usize = trimmed.parse().map_err(|_| {
        format!("invalid --cpus `{spec}`: expected an integer between 1 and {MAX_OS_VCPUS}")
    })?;
    if count == 0 || count > MAX_OS_VCPUS {
        return Err(format!(
            "invalid --cpus `{spec}`: must be between 1 and {MAX_OS_VCPUS}"
        ));
    }
    Ok(count)
}

pub(crate) fn parse_volume_spec(spec: &str) -> Result<(PathBuf, String, bool), String> {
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
    Ok((host_root, guest_str.to_string(), read_only))
}

pub(crate) fn parse_bind_mount(spec: &str) -> Result<Mount, String> {
    let (host_root, guest_path, read_only) = parse_volume_spec(spec)?;
    Ok(Mount::host_path(guest_path, host_root, read_only))
}

pub(crate) fn resolve_store_dir(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = explicit {
        return dir;
    }
    if let Some(dir) = env::var_os("WASMOS_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    #[cfg(windows)]
    if let Some(local) = env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
        return PathBuf::from(local).join("wasmos");
    }
    if let Some(home) = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .filter(|v| !v.is_empty())
    {
        return PathBuf::from(home).join(".wasmos");
    }
    PathBuf::from(".wasmos")
}

pub(crate) fn resolve_cache_dir(
    explicit_cache_dir: Option<&Path>,
    no_cache: bool,
) -> Option<PathBuf> {
    wasmos_vm::resolve_disk_cache_dir(explicit_cache_dir, no_cache)
}

pub(crate) fn resolve_image_ref(store: &ImageStore, requested: &str) -> String {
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
        "wasmos" | "wasmos-base" | "wasmos-base:latest" | "wasmos/base" | "base" => {
            DEFAULT_BASE_IMAGE.to_string()
        }
        "wasmos-python" => DEFAULT_PYTHON_IMAGE.to_string(),
        other => other.to_string(),
    }
}

pub(crate) fn merge_env(base_env: &[String], overrides: &[String]) -> Vec<String> {
    let mut map = BTreeMap::new();
    for (k, v) in base_env.iter().filter_map(|s| s.split_once('=')) {
        map.insert(k.to_string(), v.to_string());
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

pub(crate) fn format_size(bytes: u64) -> String {
    if bytes >= (1 << 20) {
        let tenths = (bytes % (1 << 20)).saturating_mul(10) / (1 << 20);
        format!("{}.{tenths}MB", bytes / (1 << 20))
    } else if bytes >= (1 << 10) {
        format!("{}KB", bytes / (1 << 10))
    } else {
        format!("{bytes}B")
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
#[path = "args_tests.rs"]
mod tests;
