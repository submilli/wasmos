//! Running an OS from a test: a Host, a configuration around one Wasm command, and the leak
//! checks every run ends with.

use std::sync::{Arc, Weak};

use wasmos_kernel::budget::MemoryBudget;
use wasmos_kernel::net::NetworkConfig;
use wasmos_kernel::vfs::BaseImage;
use wasmos_vm::Mount;
use wasmos_vm::{Console, Host, HostConfig, KernelError, Os, OsConfig, OsHandle, RunOutput};

/// A new [`Host`] with the default configuration and no disk cache.
pub fn new_host() -> Arc<Host> {
    Arc::new(Host::new(HostConfig::default()).unwrap_or_else(|e| panic!("Host::new: {e:?}")))
}

/// Owned strings from literals, for [`OsConfig::argv`] and [`OsConfig::env`].
pub fn strs(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

/// A current-thread Tokio runtime to drive one test's OS from.
pub fn test_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"))
}

/// Where a command named `argv0` is found: an absolute path as it is, a relative one under `/`,
/// and a bare name in `/bin`, which is on the default `PATH`.
fn exe_path(argv0: &str) -> String {
    if argv0.starts_with('/') {
        argv0.to_string()
    } else if argv0.contains('/') {
        format!("/{argv0}")
    } else {
        format!("/bin/{argv0}")
    }
}

/// The configuration of an OS with a 128 MiB limit whose command is `wasm`, installed in an
/// otherwise empty root at the path `argv[0]` names (`/bin/app` when `argv` is empty).
pub fn wasm_config(wasm: &[u8], argv: &[&str], env: &[&str], stdin: &[u8]) -> OsConfig {
    let argv = if argv.is_empty() { vec!["/bin/app".to_string()] } else { strs(argv) };
    let mut rootfs = BaseImage::new();
    if let Some(name) = argv.first() {
        rootfs.insert_file(&exe_path(name), 0o755, Arc::<[u8]>::from(wasm));
    }
    OsConfig {
        rootfs,
        argv,
        env: strs(env),
        memory_max: 128 << 20,
        console: Console { stdin: stdin.to_vec(), ..Console::default() },
        ..OsConfig::default()
    }
}

/// Compiles `modules` into `host`'s cache, so that an OS on `host` loads them without compiling.
/// For a test that times what its OS does: compiling can take long on a busy machine.
pub fn precompile(host: &Host, modules: &[&[u8]]) {
    for module in modules {
        host.compile(module).unwrap_or_else(|e| panic!("precompile: {e:?}"));
    }
}

/// Creates an OS from `config` on `host` and starts it.
pub async fn start_os(host: &Arc<Host>, config: OsConfig) -> OsHandle {
    host.create_os(config)
        .unwrap_or_else(|e| panic!("create_os: {e:?}"))
        .start()
        .await
        .unwrap_or_else(|e| panic!("start: {e:?}"))
}

/// What an OS must have let go of once it has ended and every reference a test took from
/// [`OsHandle::os`] is dropped.
pub struct LeakCheck {
    pub budget: Arc<MemoryBudget>,
    pub os: Weak<Os>,
}

impl LeakCheck {
    /// Take it from a running OS, before [`OsHandle::wait`] consumes the handle.
    pub fn of(handle: &OsHandle) -> Self {
        Self { budget: Arc::clone(handle.budget()), os: Arc::downgrade(handle.os()) }
    }

    /// Asserts that the OS is gone and that nothing is left charged to its budget.
    pub fn assert_released(&self) {
        assert!(self.os.upgrade().is_none(), "the OS outlived its run");
        assert_eq!(self.budget.used(), 0, "OS memory budget leaked after the run");
    }
}

/// Creates an OS from `config` on `host`, runs it to its end, and asserts that it did not fault,
/// that nothing is left charged to its budget and that the OS itself is gone. The error is a
/// failure to create or start it.
pub async fn run_os(host: &Arc<Host>, config: OsConfig) -> Result<RunOutput, KernelError> {
    let handle = host.create_os(config)?.start().await?;
    let leak = LeakCheck::of(&handle);
    let out = handle.wait().await.unless_faulted().unwrap_or_else(|e| panic!("OS faulted: {e}"));
    leak.assert_released();
    Ok(out)
}

/// [`run_os`] on a runtime of its own, for a test that is not async.
pub fn run_os_blocking(host: &Arc<Host>, config: OsConfig) -> Result<RunOutput, KernelError> {
    test_runtime().block_on(run_os(host, config))
}

/// Runs `wasm` as the command of a new OS on a new Host (see [`wasm_config`]).
pub fn run_wasm(wasm: &[u8], argv: &[&str], env: &[&str], stdin: &[u8]) -> RunOutput {
    run_os_blocking(&new_host(), wasm_config(wasm, argv, env, stdin))
        .unwrap_or_else(|e| panic!("run failed: {e:?}"))
}

/// [`run_wasm`] with `limits` on each process's Store.
pub fn run_wasm_with_limits(wasm: &[u8], limits: wasmos_vm::StoreResourceLimits) -> RunOutput {
    let config = OsConfig {
        store_limits: limits,
        ..wasm_config(wasm, &["/bin/test"], &[], b"")
    };
    run_os_blocking(&new_host(), config).unwrap_or_else(|e| panic!("run failed: {e:?}"))
}

/// Runs `wasm` installed at `argv[0]` (default `/bin/test`) in `base`, with `binds` and
/// `network`.
pub fn run_wasm_with_env(
    wasm: &[u8],
    mut base: BaseImage,
    binds: Vec<Mount>,
    network: NetworkConfig,
    argv: Vec<String>,
    env: Vec<String>,
) -> RunOutput {
    let exe = argv.first().cloned().unwrap_or_else(|| "/bin/test".to_string());
    base.insert_file(&exe, 0o755, Arc::<[u8]>::from(wasm));
    let config = OsConfig {
        rootfs: base,
        mounts: binds,
        argv,
        env,
        net: network,
        memory_max: 128 << 20,
        ..OsConfig::default()
    };
    run_os_blocking(&new_host(), config).unwrap_or_else(|e| panic!("run failed: {e:?}"))
}
