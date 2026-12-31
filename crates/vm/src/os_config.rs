//! [`OsConfig`]: everything the embedder decides about one OS before it exists
//! (`docs/arch.md` §5.4, §12.1, §12.2; `docs/arch-plan.md` M7-01).
//!
//! An OS is configured once, by value. There are no setters on a created [`crate::Os`]: what
//! [`crate::Host::create_os`] was given is what the OS runs with.

#![forbid(unsafe_code)]

use std::sync::Arc;

use wasmos_kernel::budget::DEFAULT_MAX_VMAS_PER_OS;
use wasmos_kernel::clock::Clock;
use wasmos_kernel::console::{ConsoleInput, ConsoleOutput};
use wasmos_kernel::entropy::Entropy;
use wasmos_kernel::net::{HostNet, NetworkConfig};
use wasmos_kernel::oom::OomPolicy;
use wasmos_kernel::state::DEFAULT_PIDS_MAX;
use wasmos_kernel::tty::WinSize;
use wasmos_kernel::uts;
use wasmos_kernel::vfs::BaseImage;

use crate::epoch::{DEFAULT_SLICE_TICKS, validate_slice_ticks};
use crate::error::KernelError;
use crate::host_caps::{HostClock, HostEntropy};
use crate::host_fs::Mount;
use crate::host_net::TokioHostNet;
use crate::runtime_snapshot::RuntimeSnapshotConfig;
use crate::state::StoreResourceLimits;
use crate::vnet::Attachment;

/// Default number of vCPUs of an [`crate::Os`] (`docs/arch.md` §4.1).
pub const DEFAULT_OS_VCPUS: usize = 1;

/// Most vCPUs an [`crate::Os`] can have (Linux and musl's `CPU_SETSIZE`).
pub const MAX_OS_VCPUS: usize = 1024;

/// Default memory limit of an [`crate::Os`]: 512 MiB, the default of `wasmos run --memory`.
pub const DEFAULT_OS_MEMORY_MAX: u64 = 512 << 20;

/// The console of an OS: what file descriptors 0, 1 and 2 of the main process are, and how the
/// embedder feeds and reads them (`docs/arch.md` §5.5).
///
/// By default the three are a pipe holding [`Self::stdin`] and two captures, which
/// [`crate::RunOutput`] returns when the OS has ended. Each can be a bounded stream instead
/// ([`console_input`](crate::console_input), [`console_output`](crate::console_output)): a guest that writes faster than the embedder reads
/// waits, as on a pipe, and an embedder that writes faster than the guest reads waits too.
/// Window size and host signals are not in the streams: they are events the embedder sends
/// the OS ([`crate::Os::resize_console`], [`crate::Os::send_signal`]).
///
/// ```ignore
/// let (stdin, input) = console_input();
/// let (stdout, mut out) = console_output();
/// let console = Console { input: Some(input), stdout: Some(stdout), ..Console::default() };
/// // ... create and start the OS, then:
/// stdin.write_all(b"hello\n").await?;
/// while let Some(bytes) = out.recv().await { /* ... */ }
/// ```
#[derive(Default)]
pub struct Console {
    /// Make the three descriptors one terminal with a line discipline, the controlling terminal
    /// of the main process's session.
    pub tty: bool,
    /// The host terminal behind [`Self::tty`] is in raw mode, so the guest's line discipline does
    /// the echoing and the signal keys.
    pub raw: bool,
    /// Window size of the terminal when the OS starts.
    pub winsize: WinSize,
    /// Input that is there from the start: the whole of standard input when there is no
    /// [`Self::input`], and what a terminal has typed ahead otherwise.
    pub stdin: Vec<u8>,
    /// Input while the OS runs, after [`Self::stdin`]: the OS's end of a [`console_input`](crate::console_input),
    /// whose [`ConsoleWriter`](crate::ConsoleWriter) the embedder keeps. Closing or dropping the writer is end of
    /// input. An OS whose writer is still there is never deadlocked: input may still come.
    pub input: Option<ConsoleInput>,
    /// Standard output as it is written, in place of the capture: the OS's end of a
    /// [`console_output`](crate::console_output), whose [`ConsoleReader`](crate::ConsoleReader) the embedder keeps. With [`Self::tty`] it is
    /// the terminal's output, descriptors 1 and 2 alike, and the echo of its input.
    pub stdout: Option<ConsoleOutput>,
    /// Standard error as it is written, in place of the capture. A terminal has none of its
    /// own: with [`Self::tty`] its reader only sees the end.
    pub stderr: Option<ConsoleOutput>,
}

/// Configuration of one [`crate::Os`], passed to [`crate::Host::create_os`].
///
/// `OsConfig::default()` is an OS with an empty root, one vCPU, 512 MiB, no host mounts, no
/// access to the host's network, the host's clock and entropy, and a captured console; set the fields that differ:
///
/// ```ignore
/// let os = host.create_os(OsConfig {
///     rootfs,
///     argv: vec!["/bin/sh".into(), "-c".into(), "echo hi".into()],
///     memory_max: 256 << 20,
///     ..OsConfig::default()
/// })?;
/// ```
pub struct OsConfig {
    /// The root filesystem the overlay starts from.
    pub rootfs: BaseImage,
    /// Host directories and files bound into the namespace: by host path, opened when the
    /// OS starts, or as directories that are already open (`docs/arch.md` §12.5).
    pub mounts: Vec<Mount>,
    /// The command. `argv[0]` is found as `docker run` finds it (`docs/arch.md` §12.4); an empty
    /// `argv` runs `/bin/sh`.
    pub argv: Vec<String>,
    /// Environment of the main process.
    pub env: Vec<String>,
    /// Working directory of the main process.
    pub cwd: String,
    /// Run the command under the built-in init, as `docker run --init` does with tini: PID 1 is
    /// a process of the kernel's own and the command is PID 2 (`docs/arch.md` §12.4).
    pub init: bool,
    /// Number of vCPUs: how many processes run at the same instant (`1..=MAX_OS_VCPUS`).
    pub vcpus: usize,
    /// Memory limit in bytes (`docs/arch.md` §6.4).
    pub memory_max: u64,
    /// What happens when the OS reaches [`Self::memory_max`].
    pub oom_policy: OomPolicy,
    /// Most mappings (VMAs) the OS may hold at once; each is a host mapping (`docs/arch.md` §6.2).
    pub max_vmas: u64,
    /// Most tasks, processes and threads together (`pids.max`; at least 1).
    pub pids_max: u64,
    /// The host name: what `uname` and `hostname` give, `/etc/hostname`, and a name for
    /// loopback in `/etc/hosts` (`docs/arch.md` §12.7). 1 to 64 letters, digits, `-` and `.`;
    /// `wasmos` by default.
    pub hostname: String,
    /// Machine architecture reported by `uname -m` and `/proc/sys/kernel/arch`
    /// (`docs/arch.md` §12.7). Accepts `wasm64` (default), `aarch64`, or `arm64` (normalized
    /// to Linux's canonical `aarch64`).
    pub machine: String,
    /// Length of a time slice in ticks of the Host's epoch ticker (`1..=MAX_SLICE_TICKS`;
    /// `docs/arch.md` §4.5). [`crate::duration_to_slice_ticks`] converts a duration.
    pub slice_ticks: u64,
    /// Limits on each process's `Store` (`docs/arch.md` §3.7).
    pub store_limits: StoreResourceLimits,
    /// The network of the OS: what of the host's network it may reach (nothing, by default),
    /// whose namespace its sockets are in, published ports and name servers
    /// (`docs/arch.md` §12.6).
    pub net: NetworkConfig,
    /// The sockets of the host, asked only for what the policy of [`Self::net`] allows.
    /// [`TokioHostNet`] by default; `wasmos_kernel::net::MemHostNet` is a network in memory.
    /// An OS on a [`Self::network`] does not use it: the network's gateway has the host's
    /// sockets (`NetworkSpec::host_net`).
    pub host_net: Arc<dyn HostNet>,
    /// The OS's place on a virtual network ([`crate::Host::create_network`]): a name other
    /// members find it by and an address of the network's subnet, with the gateway as its
    /// default route and name server (`docs/arch.md` §12.8). It reaches the other members
    /// whatever [`Self::net`]'s policy says; that policy still decides what it reaches
    /// beyond the network. `None` by default: an OS on no network.
    pub network: Option<Attachment>,
    /// Every time the guest sees: `clock_gettime`, sleeps and timeouts, timers, file times,
    /// `/proc/uptime` and `btime`, `rdtime` in RV64 code. [`HostClock`] by default;
    /// [`wasmos_kernel::clock::FakeClock`] runs an OS on time a test moves.
    pub clock: Arc<dyn Clock>,
    /// Every random byte the guest sees: `getrandom`, `/dev/urandom` and `/dev/random`,
    /// `AT_RANDOM`. [`HostEntropy`] by default; [`wasmos_kernel::entropy::DeterministicEntropy`]
    /// makes them a fixed stream.
    pub entropy: Arc<dyn Entropy>,
    /// Standard input, output and error of the main process.
    pub console: Console,
    /// Optional verified initialized language-runtime snapshot to restore into this OS
    /// (`docs/arch.md` §13.8). `None` runs the normal cold startup path.
    pub runtime_snapshot: Option<RuntimeSnapshotConfig>,
}

impl Default for OsConfig {
    fn default() -> Self {
        Self {
            rootfs: BaseImage::new(),
            mounts: Vec::new(),
            argv: Vec::new(),
            env: Vec::new(),
            cwd: "/".to_string(),
            init: false,
            vcpus: DEFAULT_OS_VCPUS,
            memory_max: DEFAULT_OS_MEMORY_MAX,
            oom_policy: OomPolicy::default(),
            max_vmas: DEFAULT_MAX_VMAS_PER_OS,
            pids_max: DEFAULT_PIDS_MAX,
            hostname: uts::DEFAULT_HOSTNAME.to_string(),
            machine: uts::MACHINE.to_string(),
            slice_ticks: DEFAULT_SLICE_TICKS,
            store_limits: StoreResourceLimits::from_env(),
            net: NetworkConfig::default(),
            host_net: Arc::new(TokioHostNet::new()),
            network: None,
            clock: Arc::new(HostClock::new()),
            entropy: Arc::new(HostEntropy),
            console: Console::default(),
            runtime_snapshot: None,
        }
    }
}

impl OsConfig {
    /// Refuses a configuration no OS can run with (`EINVAL`).
    pub(crate) fn validate(&self) -> Result<(), KernelError> {
        if self.vcpus == 0 || self.vcpus > MAX_OS_VCPUS {
            return Err(KernelError::invalid_config(format!(
                "OS vCPU count (`vcpus`) must be within 1..={MAX_OS_VCPUS}"
            )));
        }
        if self.pids_max == 0 {
            return Err(KernelError::invalid_config(
                "OS task limit (`pids_max`) must be at least 1",
            ));
        }
        if !uts::valid_hostname(&self.hostname) {
            return Err(KernelError::invalid_config(
                "OS host name (`hostname`) must be 1 to 64 letters, digits, `-` and `.`, \
                 beginning and ending with a letter or digit",
            ));
        }
        if !uts::valid_machine(&self.machine) {
            return Err(KernelError::invalid_config(format!(
                "OS machine (`machine`) `{}` is unsupported (expected `wasm64`, `aarch64`, or `arm64`)",
                self.machine
            )));
        }
        if let Some(attachment) = &self.network {
            attachment.validate(&self.net)?;
        }
        validate_slice_ticks(self.slice_ticks)
    }
}
