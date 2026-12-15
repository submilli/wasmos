//! M8-03: a kernel panic ends the OS it happened in, as `Faulted`, and nothing else
//! (`docs/arch.md` §3.5, §13.3, Invariants I1 and I2; `docs/arch-plan.md` M8-03).
//!
//! The panics are injected where a test can put one: in the capabilities an embedder gives an
//! OS (its entropy, a host directory, its host network), which the kernel calls on its own
//! paths, and under the kernel lock from a thread of the test. Each test names the task whose
//! boundary has to catch it.

#![allow(clippy::panic)]

mod support;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use support::{
    Arg, BaseImage, Errno, KernelError, LeakCheck, Mount, NetNamespace, NetPolicy, NetworkConfig,
    OsConfig, OsState, RunOutput, Tenant, WasmProg, busybox, busybox_config, linux, start_os,
    test_runtime, wasm_config,
};
use wasmos_kernel::entropy::Entropy;
use wasmos_kernel::net::{ConnectTcpFuture, HostEchoSocket, HostNet, HostTcpListener, HostUdpSocket};
use wasmos_kernel::vfs::{HostOp, HostProbe};
use wasmos_vm::{
    FAULTED_EXIT_CODE, Host, HostConfig, KernelBug, OsHandle, OsOutcome, TokioHostNet, VmRunState,
};

/// What every injected panic says.
const INJECTED: &str = "injected kernel panic";

/// The vCPUs of each OS of the multi-OS test, and the workers of its Host: fewer than the vCPUs
/// of two OSes, so the worker a panic unwinds on is one the other OSes need.
const VCPUS: usize = 3;
const WORKERS: usize = 4;

fn new_host() -> Arc<Host> {
    let config = HostConfig { workers: WORKERS, ..HostConfig::default() };
    Arc::new(Host::new(config).unwrap_or_else(|e| panic!("Host::new: {e:?}")))
}

/// Entropy that panics on every draw once it is armed, and on a draw of exactly thirteen bytes
/// at any time: a guest asks for those with `getrandom`, the kernel never does on its own.
#[derive(Default)]
struct PanickingEntropy {
    armed: AtomicBool,
}

impl Entropy for PanickingEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), Errno> {
        assert!(dest.len() != 13 && !self.armed.load(Ordering::Acquire), "{INJECTED}");
        dest.fill(0x5a);
        Ok(())
    }
}

/// Waits for `handle`'s OS to end and checks that it faulted for `reason` and let go of
/// everything.
async fn wait_faulted(handle: OsHandle, reason: &str) -> RunOutput {
    let leak = LeakCheck::of(&handle);
    let out = tokio::time::timeout(Duration::from_secs(60), handle.wait())
        .await
        .unwrap_or_else(|_| panic!("the OS did not end after the panic"));
    assert_eq!(out.outcome, OsOutcome::Faulted(reason.to_string()));
    assert_eq!(out.exit_code, FAULTED_EXIT_CODE);
    leak.assert_released();
    out
}

/// A shell that keeps every vCPU of its OS busy, prints `ready`, and when a line comes reads
/// random bytes, then answers the line with its name.
fn busy_script(name: &str) -> String {
    let mut script = String::new();
    for _ in 0..VCPUS {
        script.push_str("(while :; do :; done) &\n");
    }
    script.push_str("echo ready\nread line\nhead -c 8 /dev/urandom | wc -c\n");
    script.push_str(&format!("echo \"$line-{name}\"\n"));
    script
}

async fn start_busy(
    host: &Arc<Host>,
    busybox: &Arc<[u8]>,
    name: &str,
    entropy: Arc<PanickingEntropy>,
) -> Tenant {
    let mut config = busybox_config(busybox, &busy_script(name));
    config.vcpus = VCPUS;
    config.memory_max = 64 << 20;
    config.entropy = entropy;
    let mut tenant = Tenant::start(host, name, config).await;
    tenant.await_line("ready").await;
    tenant
}

#[test]
fn a_kernel_panic_in_one_os_leaves_the_others_running() {
    let host = new_host();
    let busybox = busybox();

    test_runtime().block_on(async {
        // Four OSes keep every worker of the Host busy. The second one's entropy can be armed.
        let entropies: Vec<_> = (0..4).map(|_| Arc::new(PanickingEntropy::default())).collect();
        let mut tenants = Vec::new();
        for (i, entropy) in entropies.iter().enumerate() {
            let name = format!("os-{i}");
            tenants.push(start_busy(&host, &busybox, &name, Arc::clone(entropy)).await);
        }
        let victim = tenants.remove(1);
        let victim_id = victim.handle.id();
        assert_eq!(host.os_count(), 4);

        // The victim's next draw of random bytes panics in its kernel, on a worker thread.
        if let Some(entropy) = entropies.get(1) {
            entropy.armed.store(true, Ordering::Release);
        }
        victim.send("go").await;
        let (run, stdout) = victim.finish().await;
        let OsOutcome::Faulted(reason) = &run.outcome else {
            panic!("the OS with the panic must end as Faulted, got {}", run.outcome);
        };
        assert!(reason.starts_with("kernel panic in "), "{reason}");
        assert!(reason.ends_with(INJECTED), "{reason}");
        assert_eq!(run.exit_code, FAULTED_EXIT_CODE);
        // What it printed before the panic is kept; it never answered.
        assert_eq!(stdout, "ready\n");

        // The others are untouched: listed, running, with every vCPU.
        let listed = host.oses();
        assert_eq!(listed.len(), 3, "{listed:?}");
        assert!(listed.iter().all(|info| info.id != victim_id), "{listed:?}");
        assert!(listed.iter().all(|info| info.state == OsState::Running), "{listed:?}");
        for tenant in &tenants {
            assert_eq!(tenant.handle.active_vcpu_count(), VCPUS, "{}", tenant.name);
        }

        // The Host takes a new OS, which runs the same compiled busybox to its end.
        let mut config = busybox_config(&busybox, "echo after");
        config.memory_max = 64 << 20;
        let late = Tenant::start(&host, "late", config).await;
        let (run, stdout) = late.finish().await;
        assert_eq!(run.outcome, OsOutcome::Exited(0), "{run:?}");
        assert_eq!(stdout, "after\n");
        assert_eq!(host.module_cache_stats().misses, 1);

        // And each of the others goes on to do what the faulted one could not.
        for tenant in tenants {
            let name = tenant.name.clone();
            tenant.send("go").await;
            let (run, stdout) = tenant.finish().await;
            assert_eq!(run.outcome, OsOutcome::Exited(0), "{name}: {run:?}");
            assert_eq!(stdout, format!("ready\n8\ngo-{name}\n"), "{name}");
        }
        assert_eq!(host.os_count(), 0);
    });
    assert_eq!(host.live_address_spaces(), 0, "a faulted OS left an address space behind");
}

/// An OS of 32 MiB whose command is `wasm`, with entropy that panics when asked for thirteen
/// bytes.
fn config(wasm: &[u8]) -> OsConfig {
    OsConfig {
        memory_max: 32 << 20,
        entropy: Arc::new(PanickingEntropy::default()),
        ..wasm_config(wasm, &["/bin/app"], &[], b"")
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_panic_in_a_syscall_faults_the_os_and_keeps_its_output() {
    // The handler runs on the process's fiber, under the kernel lock: the panic unwinds
    // through the engine to the vCPU's task and leaves the lock poisoned.
    let mut p = WasmProg::new().with_mem_pages(4);
    let msg = p.data(b"before\n");
    let buf = p.scratch(16);
    p.sys("SYS_write", &[Arg::I32(1), Arg::I64(msg), Arg::I64(7)]);
    p.drop_top();
    p.sys("SYS_getrandom", &[Arg::I64(buf), Arg::I64(13), Arg::I32(0)]);
    p.drop_top();
    let handle = start_os(&new_host(), config(&p.finish())).await;
    let out = wait_faulted(handle, &format!("kernel panic in a vCPU: {INJECTED}")).await;
    assert_eq!(out.stdout, b"before\n");
    assert!(out.unless_faulted().is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_panic_in_a_blocking_host_operation_faults_the_os() {
    // A host directory whose lookup of `boom` panics, on the blocking pool: no task of the OS
    // awaits that operation's task.
    let probe = HostProbe::new();
    probe.before(|op, path| op == HostOp::Lookup && path == "boom", |_, _| panic!("{INJECTED}"));
    let mut p = WasmProg::new().with_mem_pages(4);
    let path = p.cstr("/mnt/boom");
    p.sys(
        "SYS_openat",
        &[Arg::I32(linux::AT_FDCWD), Arg::I64(path), Arg::I32(linux::O_RDONLY), Arg::I32(0)],
    );
    p.drop_top();
    let cfg = OsConfig { mounts: vec![Mount::dir("/mnt", probe.root(), true)], ..config(&p.finish()) };
    let handle = start_os(&new_host(), cfg).await;
    wait_faulted(handle, &format!("kernel panic in a host filesystem operation: {INJECTED}")).await;
}

/// A host network whose connections panic when the kernel's task polls them.
struct PanickingConnect(TokioHostNet);

impl HostNet for PanickingConnect {
    fn connect_tcp(&self, _to: SocketAddr) -> Result<ConnectTcpFuture, Errno> {
        Ok(Box::pin(async { panic!("{INJECTED}") }))
    }

    fn listen_tcp(&self, at: SocketAddr, backlog: u32) -> Result<Arc<dyn HostTcpListener>, Errno> {
        self.0.listen_tcp(at, backlog)
    }

    fn bind_udp(&self, at: SocketAddr) -> Result<Arc<dyn HostUdpSocket>, Errno> {
        self.0.bind_udp(at)
    }

    fn open_echo(&self, ipv6: bool) -> Result<Arc<dyn HostEchoSocket>, Errno> {
        self.0.open_echo(ipv6)
    }

    fn is_host_address(&self, ip: std::net::IpAddr) -> bool {
        self.0.is_host_address(ip)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_panic_in_a_host_socket_task_faults_the_os() {
    // The connection is made by a task of the kernel's that nothing joins. Without the
    // boundary the panic would end that task unseen and leave the guest in `connect` for good.
    let mut addr = [0_u8; 16];
    addr[0..2].copy_from_slice(&linux::AF_INET.to_le_bytes());
    addr[2..4].copy_from_slice(&9_u16.to_be_bytes());
    addr[4..8].copy_from_slice(&[127, 0, 0, 1]);
    let mut p = WasmProg::new().with_mem_pages(4);
    let sa = p.data(&addr);
    let sock = p.local_i64();
    p.sys(
        "SYS_socket",
        &[Arg::I32(i32::from(linux::AF_INET)), Arg::I32(linux::SOCK_STREAM), Arg::I32(0)],
    );
    p.local_set(sock);
    p.sys("SYS_connect", &[Arg::WrapLocalI64(sock), Arg::I64(sa), Arg::I32(16)]);
    p.drop_top();
    let cfg = OsConfig {
        net: NetworkConfig {
            namespace: NetNamespace::Host,
            policy: NetPolicy::allow_all(),
            ..NetworkConfig::default()
        },
        host_net: Arc::new(PanickingConnect(TokioHostNet::default())),
        ..config(&p.finish())
    };
    let handle = start_os(&new_host(), cfg).await;
    wait_faulted(handle, &format!("kernel panic in a host socket task: {INJECTED}")).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_panic_under_the_kernel_lock_on_another_thread_ends_the_os() {
    // The main process waits for console input that never comes, so every vCPU is parked and
    // none would find the poisoned lock on its own.
    let mut p = WasmProg::new().with_mem_pages(4);
    let buf = p.scratch(8);
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(buf), Arg::I64(1)]);
    p.drop_top();
    let (_writer, input) = wasmos_vm::console_input();
    let mut cfg = config(&p.finish());
    cfg.console.input = Some(input);
    let handle = start_os(&new_host(), cfg).await;
    while handle.vm_run_state(1) != Some(VmRunState::Parked) {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    let os = Arc::clone(handle.os());
    let embedder = std::thread::spawn(move || {
        let _kernel = os.lock_kernel().unwrap_or_else(|e| panic!("lock: {e}"));
        panic!("{INJECTED}");
    });
    assert!(embedder.join().is_err(), "the panic is the caller's as well");
    // No task caught it, so the fault says where it was seen.
    wait_faulted(handle, "kernel panic under the kernel lock").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_panic_while_an_os_boots_is_an_error_of_start() {
    let host = new_host();
    let entropy = Arc::new(PanickingEntropy::default());
    // The first draw is the main process's `AT_RANDOM`, while `start` loads it.
    entropy.armed.store(true, Ordering::Release);
    let cfg = OsConfig { entropy, ..config(&WasmProg::new().finish()) };
    let os = host.create_os(cfg).unwrap_or_else(|e| panic!("create_os: {e:?}"));
    match os.start().await {
        Err(KernelError::Bug(KernelBug::Panic(reason))) => {
            assert_eq!(reason, format!("kernel panic in the boot: {INJECTED}"));
        }
        Err(other) => panic!("expected the panic as the error, got {other:?}"),
        Ok(_) => panic!("an OS whose boot panicked started"),
    }
    // Nothing of it is left, and the Host runs the next OS.
    assert_eq!(host.os_count(), 0);
    assert_eq!(host.live_address_spaces(), 0);
    let mut root = BaseImage::new();
    root.insert_file("/bin/app", 0o755, WasmProg::new().finish());
    let next = OsConfig { rootfs: root, argv: vec!["/bin/app".into()], ..OsConfig::default() };
    let out = start_os(&host, next).await.wait().await;
    assert_eq!(out.outcome, OsOutcome::Exited(0));
}
