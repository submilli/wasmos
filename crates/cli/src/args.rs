//! Clap CLI argument definitions and pure configuration helpers for `wasmos`.

use std::collections::BTreeMap;
use std::env;
use std::path::{Path, PathBuf};

use clap::{Args, Parser, Subcommand};
use wasmos_kernel::vfs::BindMount;
use wasmos_oci::ImageStore;
use wasmos_vm::{MAX_OS_VCPUS, OomPolicy, PAGE_SIZE};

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
    /// Automatically remove container CoW state when it exits (accepted for Docker CLI parity).
    #[arg(long = "rm")]
    pub(crate) rm: bool,
    /// Assign a name to the container (accepted for Docker CLI parity).
    #[arg(long = "name")]
    pub(crate) name: Option<String>,
    /// Pull image policy (`missing`, `always`, `never`).
    #[arg(long = "pull", default_value = "missing")]
    pub(crate) pull_policy: String,
    /// Network mode (`bridge`, `host`, `none`).
    #[arg(long = "network", alias = "net", default_value = "bridge")]
    pub(crate) network: String,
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
    /// Per-process virtual address-space reservation (`TASK_SIZE`, e.g. `4g`, `16g`, `64g`).
    #[arg(long = "task-size", default_value = "256g")]
    pub(crate) task_size: String,
    /// Most memory mappings (VMAs) the OS may hold at once; each is a host mapping (`vm.max_map_count`).
    #[arg(long = "max-vmas", default_value = "16384", value_parser = clap::value_parser!(u64).range(1..))]
    pub(crate) max_vmas: u64,
    /// Override on-disk compiled-module cache directory (defaults to `$WASMOS_CACHE_DIR` or `$SUBMILLI_HOME/wasmos/cache`, where `SUBMILLI_HOME` defaults to `~/.submilli`).
    #[arg(long = "cache-dir")]
    pub(crate) cache_dir: Option<PathBuf>,
    /// Disable on-disk Wasmtime compiled-module cache (defaults to `$SUBMILLI_HOME/wasmos/cache` or `~/.submilli/wasmos/cache`).
    #[arg(long = "no-cache")]
    pub(crate) no_cache: bool,
    /// Control symbolicated crash backtrace output to host stderr (`pid1`, `all`, `off`; overrides `$WASMOS_CRASH_LOG`).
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
    if bytes < PAGE_SIZE || (bytes & PAGE_SIZE.saturating_sub(1)) != 0 {
        return Err(format!(
            "invalid --task-size `{spec}`: must be a non-zero multiple of 64 KiB (e.g. `4g`, `16g`, `64g`)"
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

pub(crate) fn parse_bind_mount(spec: &str) -> Result<BindMount, String> {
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
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn parses_memory_limits_and_rejects_invalid_specs() {
        assert_eq!(parse_memory_bytes("512"), Ok(512));
        assert_eq!(parse_memory_bytes("128b"), Ok(128));
        assert_eq!(parse_memory_bytes("64k"), Ok(64 << 10));
        assert_eq!(parse_memory_bytes("64kb"), Ok(64 << 10));
        assert_eq!(parse_memory_bytes("256m"), Ok(256 << 20));
        assert_eq!(parse_memory_bytes("256MB"), Ok(256 << 20));
        assert_eq!(parse_memory_bytes("2g"), Ok(2 << 30));
        assert_eq!(parse_memory_bytes("2GB"), Ok(2 << 30));
        assert_eq!(parse_memory_bytes("1t"), Ok(1 << 40));
        for bad in ["", "abc", "-10m"] {
            assert!(parse_memory_bytes(bad).is_err());
        }
        assert_eq!(parse_task_size_bytes("16g"), Ok(16 << 30));
        assert_eq!(parse_task_size_bytes("64GB"), Ok(64 << 30));
        for bad_ts in ["0", "4k", "100000", "abc"] {
            assert!(parse_task_size_bytes(bad_ts).is_err());
        }
        assert_eq!(parse_cpus("1"), Ok(1));
        assert_eq!(parse_cpus(" 4 "), Ok(4));
        assert_eq!(parse_cpus(&MAX_OS_VCPUS.to_string()), Ok(MAX_OS_VCPUS));
        for bad_cpus in ["", "0", "-1", "1.5", "abc", "1025"] {
            assert!(parse_cpus(bad_cpus).is_err(), "expected error for --cpus `{bad_cpus}`");
        }
    }

    #[test]
    fn parses_bind_mounts_and_formats_sizes() {
        let dir = env::temp_dir().join(format!("wasmos-cli-test-{}", std::process::id()));
        assert!(fs::create_dir_all(&dir).is_ok());
        let host_s = dir.to_string_lossy().into_owned();

        let rw = parse_bind_mount(&format!("{host_s}:/work"));
        assert!(matches!(rw, Ok(bm) if bm.guest_prefix == "/work" && !bm.read_only));
        let ro = parse_bind_mount(&format!("{host_s}:/mnt/ro:ro"));
        assert!(matches!(ro, Ok(bm) if bm.guest_prefix == "/mnt/ro" && bm.read_only));

        assert!(parse_bind_mount("/definitely_nonexistent_wasmos_dir_xyz:/work").is_err());
        assert!(parse_bind_mount("only_one_part").is_err());
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(format_size(512), "512B");
        assert_eq!(format_size(2048), "2KB");
        assert_eq!(format_size(5 << 20), "5.0MB");
    }

    #[test]
    fn merges_env_and_resolves_image_aliases_and_cli_args() {
        let base = ["A=1".to_string(), "B=2".to_string()];
        let over = ["B=override".to_string(), "C=3".to_string()];
        assert_eq!(merge_env(&base, &over), ["A=1", "B=override", "C=3"]);
        let dir = env::temp_dir().join(format!("wasmos-s-{}", std::process::id()));
        let store = ImageStore::new(dir);
        let res = |r| resolve_image_ref(&store, r);
        assert_eq!(res("wasmos"), DEFAULT_BASE_IMAGE);
        assert_eq!(res("wasmos/base"), DEFAULT_BASE_IMAGE);
        assert_eq!(res("wasmos-python"), DEFAULT_PYTHON_IMAGE);
        assert_eq!(res("wasmos:v2"), "ghcr.io/wasmos-pkgs/wasmos:v2");
        assert_eq!(
            res("wasmos-python:3.13"),
            "ghcr.io/wasmos-pkgs/wasmos-python:3.13"
        );
        assert_eq!(res("custom.io/org/img:tag"), "custom.io/org/img:tag");

        let explicit = resolve_store_dir(Some(PathBuf::from("/tmp/explicit-store")));
        assert_eq!(explicit, PathBuf::from("/tmp/explicit-store"));
        if env::var_os("WASMOS_HOME").is_none() {
            let default_dir = resolve_store_dir(None);
            assert!(
                !default_dir.starts_with(env!("CARGO_MANIFEST_DIR")),
                "default store dir must not bake CARGO_MANIFEST_DIR: {}",
                default_dir.display()
            );
        }

        let args = "wasmos --store-dir /tmp/s run -it --rm -m 256m --network none -e FOO=BAR -w /app wasmos /bin/sh -c"
            .split_whitespace()
            .chain(std::iter::once("echo hi"));
        let parsed = Cli::try_parse_from(args);
        assert!(parsed.is_ok());
        if let Ok(cli) = parsed {
            assert_eq!(cli.store_dir, Some(PathBuf::from("/tmp/s")));
            if let Commands::Run(r) = cli.command {
                assert!(r.interactive && r.tty && r.rm);
                assert_eq!(r.memory, "256m");
                assert_eq!(r.cpus, "1");
                assert_eq!(r.task_size, "256g");
                assert_eq!(r.max_vmas, 16_384);
                assert_eq!(r.network, "none");
                assert_eq!(r.command, vec!["/bin/sh", "-c", "echo hi"]);
            } else {
                panic!("expected Run subcommand");
            }
        }

        let custom_ts = Cli::try_parse_from([
            "wasmos",
            "run",
            "--cpus",
            "4",
            "--task-size",
            "64g",
            "--max-vmas",
            "65530",
            "--cache-dir",
            "/tmp/custom-wasmos-cache",
            "wasmos",
            "/bin/true",
        ]);
        assert!(matches!(
            custom_ts,
            Ok(Cli { command: Commands::Run(r), .. })
                if r.cpus == "4"
                    && r.task_size == "64g"
                    && r.max_vmas == 65_530
                    && r.cache_dir == Some(PathBuf::from("/tmp/custom-wasmos-cache"))
                    && !r.no_cache
        ));

        assert_eq!(
            resolve_cache_dir(Some(Path::new("/tmp/custom-wasmos-cache")), true),
            None
        );
        if env::var("WASMOS_NO_CACHE").is_err() {
            assert_eq!(
                resolve_cache_dir(Some(Path::new("/tmp/custom-wasmos-cache")), false),
                Some(PathBuf::from("/tmp/custom-wasmos-cache"))
            );
        }

        assert_eq!(parse_crash_log_mode("pid1"), Ok(CrashLogMode::Pid1));
        assert_eq!(parse_crash_log_mode("all"), Ok(CrashLogMode::All));
        assert_eq!(parse_crash_log_mode("off"), Ok(CrashLogMode::Off));
        assert_eq!(parse_crash_log_mode("0"), Ok(CrashLogMode::Off));
        assert!(parse_crash_log_mode("bogus").is_err());

        assert_eq!(parse_oom_policy("kill-os"), Ok(OomPolicy::KillOs));
        assert_eq!(parse_oom_policy("fail"), Ok(OomPolicy::Fail));
        assert!(parse_oom_policy("bogus").is_err());

        let inspect_parsed = Cli::try_parse_from([
            "wasmos",
            "inspect",
            "wasmos:v2",
            "--exe",
            "/bin/busybox",
        ]);
        assert!(matches!(
            inspect_parsed,
            Ok(Cli { command: Commands::Inspect { image, exe }, .. })
                if image == "wasmos:v2" && exe.as_deref() == Some("/bin/busybox")
        ));
    }
}
