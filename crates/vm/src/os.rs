//! Creating an [`Os`] on a [`Host`] and booting its main process: [`Host::create_os`],
//! [`Os::start`], [`Os::run`] and [`Os::inspect`] (`docs/arch.md` §12.2, §12.4;
//! `docs/arch-plan.md` M7-01).
//!
//! ```ignore
//! let host = Arc::new(Host::new(HostConfig::default())?);
//! let os = host.create_os(OsConfig { rootfs, argv, ..OsConfig::default() })?; // created
//! let handle = os.start().await?;                                             // running
//! handle.send_signal(SIGTERM)?;
//! let output = handle.wait().await;                                           // ended
//! ```

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;

use tokio::runtime::Handle;
use tokio::task::JoinHandle;
use wasmos_abi::Errno;
use wasmos_kernel::budget::{MemoryBudget, SharedBudgetGuard};
use wasmos_kernel::dylink::PreloadedDsoCache;
use wasmos_kernel::fault::FaultLatch;
use wasmos_kernel::fork_policy::ProcessForkInfo;
use wasmos_kernel::state::FdEntry;
use wasmos_kernel::syscall::process::resolve_executable_or_shebang;
use wasmos_kernel::vfs::{ProcView, Vfs, normalize_lexical};

use crate::epoch::EpochRunGuard;
use crate::error::{GuestFault, KernelBug, KernelError, RunOutput};
use crate::fault::VmError;
use crate::host::Host;
use crate::loader::{PreparedProcessVm, spawn_image_into_new_store};
use crate::os_config::OsConfig;
use crate::os_handle::OsHandle;
use crate::os_task::{OsTask, join_bug};
pub use crate::os_instance::Os;
use crate::session::{BootSpec, MainImage, build_os, init_root_fds, register_main};

impl Host {
    /// Creates an [`Os`] on this Host from `config`: its namespace, console and budget, with no
    /// process in it yet (`docs/arch.md` §12.2). [`Os::start`] boots it.
    ///
    /// Fails with `EINVAL` for a configuration no OS can run with, such as a memory limit too
    /// small for the console's streams, and with [`KernelError::Oversubscribed`] when the
    /// memory limits of the Host's OSes, with this one, would add up to more than the Host
    /// admits (`docs/arch.md` §13.4). The OS counts against that from here until it is
    /// dropped; a refused one takes nothing, and no id.
    ///
    /// A panic while the OS is made is an error of this call (`docs/arch.md` §13.3), like one
    /// while it boots is an error of [`Os::start`]: neither reaches the caller as a panic.
    pub fn create_os(self: &Arc<Self>, config: OsConfig) -> Result<Os, KernelError> {
        config.validate()?;
        let admission = self.os_registry().admit(config.memory_max)?;
        let fault = FaultLatch::new();
        match fault.run("create_os", || build_os(self, config, admission)) {
            Some(built) => built,
            None => Err(caught(&fault)),
        }
    }
}

/// The error of a call that a panic ended: the fault `fault` caught.
fn caught(fault: &FaultLatch) -> KernelError {
    KernelBug::Panic(fault.reason().unwrap_or_default()).into()
}

/// Aborts a spawned boot task if the caller drops [`Os::start`] or [`Os::inspect`] before it
/// finishes, so the unstarted [`Os`] and its admission slot are released instead of running on.
struct AbortOnDrop<T>(Option<JoinHandle<T>>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

/// Runs `step` (booting or inspecting an OS) on the Host's blocking pool inside an [`OsTask`]
/// behind the OS's latch: compilation, dynamic linking and module instantiation scale across the
/// Host's cores without stalling either the caller's runtime thread or the Host's async vCPU
/// workers, and a panic becomes the error of the call after dropping everything `step` held.
async fn on_workers<T: Send + 'static>(
    pool: Handle,
    fault: FaultLatch,
    step: impl Future<Output = Result<T, KernelError>> + Send + 'static,
) -> Result<T, KernelError> {
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
    let task = OsTask::new("the boot", &fault, step, ());
    let pool_for_block = pool.clone();
    let mut guard = AbortOnDrop(Some(pool.spawn_blocking(move || {
        pool_for_block.block_on(async move {
            tokio::select! {
                biased;
                _ = cancel_rx => None,
                out = task => out,
            }
        })
    })));
    let res = match guard.0.as_mut() {
        Some(handle) => handle.await,
        None => return Err(KernelBug::Invariant("OS boot task handle missing").into()),
    };
    guard.0 = None;
    drop(cancel_tx);
    match res {
        Ok(Some(done)) => done,
        Ok(None) => Err(caught(&fault)),
        Err(e) => Err(join_bug("the boot", "OS boot task cancelled", e).into()),
    }
}

/// The executable of the main process as the namespace resolves it.
struct Resolved {
    exe: String,
    argv: Vec<String>,
    bytes: Arc<[u8]>,
    budget: Option<SharedBudgetGuard>,
}

/// An [`Os`] whose main process is loaded into a `Store` but neither registered nor run.
struct Loaded {
    handle: OsHandle,
    main: MainImage,
    root_fds: BTreeMap<i32, FdEntry>,
    /// `None` when loading the image hit the memory limit: the OS is already ending.
    prepared: Option<PreparedProcessVm>,
    /// Dropped after `handle`, whose teardown still needs the epoch to advance.
    epoch_run: EpochRunGuard,
}

/// The command an OS runs when its `argv` is empty.
fn program(boot: &BootSpec) -> &str {
    boot.argv.first().map_or("/bin/sh", String::as_str)
}

/// Finds the command in `vfs` as `docker run` does (`docs/arch.md` §12.4).
fn resolve(
    vfs: &Vfs,
    boot: &BootSpec,
    view: &ProcView,
    budget: &Arc<MemoryBudget>,
) -> Result<Resolved, Errno> {
    let (exe, argv, bytes) =
        resolve_executable_or_shebang(vfs, &boot.cwd, program(boot), &boot.argv, &boot.env, view)?;
    // The overlay holds, and has charged, an executable of its own. One read from a bind mount
    // is held by the process alone, so the process is charged for it.
    let budget = if vfs.is_bind_path(&exe) {
        let len = u64::try_from(bytes.len()).map_err(|_| Errno::Enomem)?;
        Some(SharedBudgetGuard(Arc::new(budget.try_reserve(len)?)))
    } else {
        None
    };
    Ok(Resolved { exe, argv, bytes, budget })
}

impl Os {
    /// A `/proc` view of an OS with no process yet, for finding the main executable.
    fn boot_view(&self) -> ProcView {
        ProcView::idle(self.vcpu_count().max(1), self.budget.limit(), self.pids_max())
    }

    /// Opens the host mounts, adds them to the namespace and finds the command. Host mounts
    /// are host filesystem access, so with any of them this runs on the blocking pool. A
    /// mount whose host path cannot be opened is a configuration no OS runs with.
    async fn mount_and_resolve(
        mut self,
        mut boot: BootSpec,
    ) -> Result<(Self, BootSpec, Resolved), KernelError> {
        let prog = program(&boot).to_string();
        let view = self.boot_view();
        let budget = Arc::clone(&self.budget);
        if boot.mounts.is_empty() {
            let resolved = resolve(&self.kernel_mut().vfs, &boot, &view, &budget)
                .map_err(|errno| resolve_error(errno, &prog))?;
            return Ok((self, boot, resolved));
        }
        let pool = self.host.worker_pool().clone();
        let (os, boot, resolved) = pool
            .spawn_blocking(move || {
                let vfs = &mut self.kernel_mut().vfs;
                let mut mounted = Ok(());
                for mount in std::mem::take(&mut boot.mounts) {
                    match mount.open() {
                        Ok((guest_path, root, read_only)) => {
                            vfs.add_bind_mount(&guest_path, root, read_only);
                        }
                        Err(e) => {
                            mounted = Err(e);
                            break;
                        }
                    }
                }
                let resolved = mounted.map(|()| resolve(vfs, &boot, &view, &budget));
                (self, boot, resolved)
            })
            .await
            .map_err(|e| join_bug("the boot", "blocking boot task cancelled", e))?;
        let resolved = resolved?.map_err(|errno| resolve_error(errno, &prog))?;
        Ok((os, boot, resolved))
    }

    /// Finds, compiles and loads the main process's image. From the returned [`OsHandle`] on,
    /// dropping it releases whatever of the OS exists.
    async fn load_main(mut self) -> Result<Loaded, KernelError> {
        let boot = self
            .boot
            .take()
            .ok_or(KernelBug::Invariant("an OS boots once"))?;
        let (mut os, mut boot, mut resolved) = self.mount_and_resolve(boot).await?;
        if let Some(snap_cfg) = boot.runtime_snapshot.take() {
            let boot_pid = os.main_pid();
            crate::runtime_snapshot::compat::apply_runtime_snapshot(
                &mut os,
                boot_pid,
                &resolved.exe,
                &resolved.bytes,
                &mut resolved.argv,
                &boot.env,
                snap_cfg,
            )
            .await?;
        }
        let (module, target_header) = os.host.compile_cached_arc(&resolved.bytes, Some(&resolved.exe))?;
        // From here guest code can run (a start function, then the process): the Host's epoch
        // ticks for this OS. Not earlier, so compiling does not keep the ticker awake.
        let epoch_run = os.host.enter_epoch_run();

        let kernel = os.kernel_mut();
        if boot.init {
            kernel
                .install_builtin_init(&resolved.argv)
                .map_err(|_| KernelBug::Invariant("built-in init installed into a non-empty kernel"))?;
        }
        // The main process's descriptors and kernel entries are charged like any other's
        // (`docs/arch.md` §6.3): a memory limit that cannot hold them cannot load the process.
        let no_room = |_| GuestFault::oom("the OS memory limit cannot hold the main process");
        let root_fds = init_root_fds(kernel, boot.tty).map_err(no_room)?;
        let charge = kernel.charge_process(&resolved.argv, &boot.env).map_err(no_room)?;
        let thread_charge = kernel.charge_thread().map_err(no_room)?;
        let main_pid = kernel.main_pid;
        os.set_main_pid(main_pid);

        let main = MainImage {
            exe_path: normalize_lexical(&resolved.exe),
            argv: resolved.argv,
            env: boot.env,
            cwd: normalize_lexical(&boot.cwd),
            wasm_bytes: resolved.bytes,
            wasm_budget: resolved.budget,
            charge,
            thread_charge,
            module,
            target_header,
        };
        let handle = OsHandle::new(Arc::new(os));
        let argv: Vec<&str> = main.argv.iter().map(String::as_str).collect();
        let env: Vec<&str> = main.env.iter().map(String::as_str).collect();
        let prepared = match spawn_image_into_new_store(
            handle.os(),
            main_pid,
            &main.exe_path,
            &main.cwd,
            Arc::clone(&main.wasm_bytes),
            &main.module,
            main.target_header,
            &argv,
            &env,
            &PreloadedDsoCache::new(),
        )
        .await
        {
            Ok(prepared) => Some(prepared),
            Err(VmError::OomKill(diag)) => {
                handle.trigger_oom_kill(*diag);
                None
            }
            Err(e) => return Err(e.into()),
        };
        handle.os().host.keep_trampolines();
        Ok(Loaded { handle, main, root_fds, prepared, epoch_run })
    }

    /// Loads the main process and makes it runnable, without anything to run it. Returns
    /// whether there is a main process (none when its image did not fit the memory limit) and
    /// the guard that keeps the Host's epoch ticking for this OS.
    pub(crate) async fn boot(self) -> Result<(OsHandle, bool, EpochRunGuard), KernelError> {
        let Loaded { handle, main, root_fds, prepared, epoch_run } = self.load_main().await?;
        let booted = prepared.is_some();
        if let Some(prepared) = prepared {
            register_main(handle.os(), main, root_fds, prepared)?;
        }
        Ok((handle, booted, epoch_run))
    }

    /// Boots the main process and starts the vCPUs (`docs/arch.md` §12.2, §13.1): finds the
    /// command in the namespace, compiles it, loads it into a new `Store` and makes it runnable.
    /// Both booting and running execute on the Host's worker pool so a single-threaded or small
    /// caller runtime is never stalled by compilation or module instantiation, and concurrent
    /// `start` calls scale across the Host's workers. The OS runs on the Host's worker pool until
    /// it ends or the returned [`OsHandle`] is dropped.
    ///
    /// Fails if the command cannot be found, is not a valid executable, or cannot be loaded.
    /// An OS whose image does not fit its memory limit starts and ends at once as `OomKilled`.
    pub async fn start(self) -> Result<OsHandle, KernelError> {
        let boot_permit = self.host.acquire_boot_slot().await?;
        let pool = self.host.worker_pool().clone();
        let fault = self.fault().clone();
        let (mut handle, booted, epoch_run) = on_workers(pool, fault, self.boot()).await?;
        // Start supervising before releasing the boot slot so the newly booted OS's vCPU loop
        // enters `worker_pool` ahead of the next waiting boot task.
        handle.supervise(booted, epoch_run);
        drop(boot_permit);
        Ok(handle)
    }

    /// Starts the OS and waits for it to end: [`Self::start`], then [`OsHandle::wait`].
    pub async fn run(self) -> Result<RunOutput, KernelError> {
        Ok(self.start().await?.wait().await)
    }

    /// Loads and links the command (resolving `PATH`, `#!` scripts, `DT_NEEDED` libraries and
    /// the dynamic linker's table slots) without running `_start`, and returns the process's
    /// load-time [`ProcessForkInfo`] (`docs/arch.md` §8.7; `docs/arch-plan.md` M3-08). Runs on the
    /// Host's worker pool; the OS is gone afterwards.
    pub async fn inspect(self) -> Result<ProcessForkInfo, KernelError> {
        self.inspect_with_native().await.map(|(info, _)| info)
    }

    /// Like [`Self::inspect`], and also returns the AArch64 own-code inspection for `linux/aarch64`
    /// executables (`docs/arch.md` §8.17).
    pub async fn inspect_with_native(
        self,
    ) -> Result<(ProcessForkInfo, Option<crate::aarch64_report::A64NativeInspection>), KernelError> {
        let _boot_permit = self.host.acquire_boot_slot().await?;
        let pool = self.host.worker_pool().clone();
        let fault = self.fault().clone();
        on_workers(pool, fault, async move {
            let loaded = self.load_main().await?;
            let native = loaded
                .handle
                .os()
                .host
                .inspect_aarch64_native(&loaded.main.wasm_bytes)?;
            match loaded.prepared {
                Some(prepared) => Ok((prepared.spawned.fork_info.clone(), native)),
                None => {
                    let detail = loaded.handle.sched.outcome().map_or_else(
                        || "the executable does not fit the OS memory limit".to_string(),
                        |outcome| outcome.to_string(),
                    );
                    Err(KernelError::Guest(GuestFault::oom(detail)))
                }
            }
        })
        .await
    }
}

fn resolve_error(errno: Errno, prog: &str) -> KernelError {
    KernelError::Guest(GuestFault::invalid_binary(
        errno,
        format!("failed to resolve `{prog}`"),
    ))
}
