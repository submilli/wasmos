//! M2-05 end-to-end VM integration tests & architecture guards:
//! - Idle `ppoll` and `epoll_pwait` on a connected host TCP socket use zero CPU (0 spurious wakes),
//!   including after draining `recv()` (regression for the stale Tokio readiness busy loop).
//! - Per-socket wakeups wake only the process waiting on the ready socket, leaving other parked
//!   socket waiters untouched.
//! - Host socket tasks (connect, TCP notifier, TCP listener, UDP notifier) are owned by the OS and
//!   stopped immediately on `close()` and on `Os` drop/cancellation.
//! - Static guard ensuring no global network wake or detached host socket `tokio::spawn` remains.

#![allow(clippy::panic)]

mod support;

use std::fs;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use support::{Arg, BaseImage, NetworkConfig, NetworkMode, VmRunConfig, WasmOs, WasmProg, WinSize, linux};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use wasmos_abi::Errno;
use wasmos_kernel::net::{ConnectTcpFuture, HostNetProvider, TokioHostNet};
use wasmos_kernel::sched::ThreadState;
use wasmos_vm::VmRunState;

fn encode_sockaddr_in(ip: [u8; 4], port: u16) -> [u8; 16] {
    let mut out = [0_u8; 16];
    if let Some(s) = out.get_mut(0..2) { s.copy_from_slice(&linux::AF_INET.to_le_bytes()); }
    if let Some(s) = out.get_mut(2..4) { s.copy_from_slice(&port.to_be_bytes()); }
    if let Some(s) = out.get_mut(4..8) { s.copy_from_slice(&ip); }
    out
}

fn vm_cfg(base: BaseImage, argv: Vec<String>) -> VmRunConfig {
    VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv,
        env: Vec::new(),
        workdir: "/".to_string(),
        interactive_tty: false,
        raw_host_tty: false,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig {
            mode: NetworkMode::Host,
            published_ports: Vec::new(),
            dns_servers: Vec::new(),
        },
    }
}

async fn assert_parked_and_zero_wakes(os: &Arc<wasmos_vm::Os>, pid: i32, expected_tasks: usize) {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if os.vm_run_state(pid) == Some(VmRunState::Parked)
                && os.active_host_socket_tasks() == expected_tasks
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("pid {pid} never parked with {expected_tasks} host socket tasks"));

    let wakes_before = os.net_wake_count();
    for _ in 0..8 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(
            os.vm_run_state(pid),
            Some(VmRunState::Parked),
            "idle socket poll woke pid {pid} spuriously"
        );
    }
    assert_eq!(
        os.net_wake_count(),
        wakes_before,
        "idle poll on connected host socket must generate zero net wakeups"
    );
}

fn emit_tcp_connect_and_send(p: &mut WasmProg, sa: i64, byte_ptr: i64) -> u32 {
    let fd = p.local_i64();
    p.sys("SYS_socket", &[Arg::I32(i32::from(linux::AF_INET)), Arg::I32(linux::SOCK_STREAM), Arg::I32(0)]);
    p.local_set(fd);
    p.sys("SYS_connect", &[Arg::WrapLocalI64(fd), Arg::I64(sa), Arg::I32(16)]);
    p.drop_top();
    p.sys("SYS_sendto", &[Arg::WrapLocalI64(fd), Arg::I64(byte_ptr), Arg::I64(1), Arg::I32(0), Arg::I64(0), Arg::I32(0)]);
    p.drop_top();
    fd
}

fn emit_ppoll_recv4_stdout(p: &mut WasmProg, fd: u32, pfd: i64, rbuf: i64) {
    p.store_local_i32_at(pfd, fd);
    p.store_i32_at(pfd.saturating_add(4), i32::try_from(linux::POLLIN).unwrap_or(1));
    p.sys("SYS_ppoll", &[Arg::I64(pfd), Arg::I64(1), Arg::I64(0), Arg::I64(0), Arg::I64(8)]);
    p.drop_top();
    p.sys("SYS_recvfrom", &[Arg::WrapLocalI64(fd), Arg::I64(rbuf), Arg::I64(4), Arg::I32(0), Arg::I64(0), Arg::I64(0)]);
    p.drop_top();
    p.write_stdout(rbuf, 4);
}

fn local_rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("rt: {e}"))
}

#[test]
fn idle_ppoll_and_epoll_on_connected_host_tcp_socket_use_zero_cpu_and_wake_on_data() {
    local_rt().block_on(async {
        let listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap_or_else(|e| panic!("bind: {e}"));
        let port = listener.local_addr().unwrap_or_else(|e| panic!("addr: {e}")).port();

        let mut p = WasmProg::new().with_mem_pages(4);
        let sa = p.data(&encode_sockaddr_in([127, 0, 0, 1], port));
        let ack = p.data(b"!");
        let pfd = p.scratch(8);
        let rbuf = p.scratch(16);
        let ep_ev = p.scratch(16);
        let ep_out = p.scratch(16);

        let fd = emit_tcp_connect_and_send(&mut p, sa, ack);

        // Phase 1 (before any data) & Phase 2 (after draining recv — busy-loop regression!).
        for _ in 0..2 {
            emit_ppoll_recv4_stdout(&mut p, fd, pfd, rbuf);
            p.sys("SYS_sendto", &[Arg::WrapLocalI64(fd), Arg::I64(ack), Arg::I64(1), Arg::I32(0), Arg::I64(0), Arg::I32(0)]);
            p.drop_top();
        }

        // Phase 3: idle epoll_pwait(EPOLLIN) after draining recv -> recv "msg3".
        let epfd = p.local_i64();
        p.sys("SYS_epoll_create1", &[Arg::I32(0)]);
        p.local_set(epfd);
        p.store_i32_at(ep_ev, i32::try_from(linux::POLLIN).unwrap_or(1));
        p.store_i64_at(ep_ev.saturating_add(8), 0x55aa);
        p.sys("SYS_epoll_ctl", &[Arg::WrapLocalI64(epfd), Arg::I32(linux::EPOLL_CTL_ADD), Arg::WrapLocalI64(fd), Arg::I64(ep_ev)]);
        p.drop_top();
        p.sys("SYS_epoll_pwait", &[Arg::WrapLocalI64(epfd), Arg::I64(ep_out), Arg::I32(1), Arg::I32(-1), Arg::I64(0), Arg::I64(8)]);
        p.drop_top();
        p.sys("SYS_recvfrom", &[Arg::WrapLocalI64(fd), Arg::I64(rbuf), Arg::I64(4), Arg::I32(0), Arg::I64(0), Arg::I64(0)]);
        p.drop_top();
        p.write_stdout(rbuf, 4);
        p.sys("SYS_close", &[Arg::WrapLocalI64(epfd)]);
        p.drop_top();
        p.sys("SYS_close", &[Arg::WrapLocalI64(fd)]);
        p.drop_top();

        let mut base = BaseImage::new();
        base.insert_file("/bin/tcp_idle", 0o755, p.finish());
        let wasm_os = Arc::new(WasmOs::new(64 << 20).unwrap_or_else(|e| panic!("WasmOs: {e}")));
        let obs = Arc::clone(&wasm_os);

        let driver = tokio::spawn(async move {
            let (mut peer, _) = listener.accept().await.unwrap_or_else(|e| panic!("accept: {e}"));
            let mut sync = [0_u8; 1];
            peer.read_exact(&mut sync).await.unwrap_or_else(|e| panic!("sync0: {e}"));
            let os = loop {
                if let Some(os) = obs.active_os() {
                    break os;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            };
            for (idx, msg) in [b"msg1", b"msg2", b"msg3"].into_iter().enumerate() {
                assert_parked_and_zero_wakes(&os, 1, 1).await;
                peer.write_all(msg).await.unwrap_or_else(|e| panic!("write: {e}"));
                if idx < 2 {
                    peer.read_exact(&mut sync).await.unwrap_or_else(|e| panic!("ack: {e}"));
                }
            }
            os
        });

        let out = wasm_os
            .run_vm(vm_cfg(base, vec!["/bin/tcp_idle".to_string()]), None, None)
            .await
            .unwrap_or_else(|e| panic!("run_vm: {e}"));
        let os_handle = driver.await.unwrap_or_else(|e| panic!("driver: {e}"));

        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout, b"msg1msg2msg3");
        assert_eq!(os_handle.active_host_socket_tasks(), 0);
        drop(os_handle);
        assert!(wasm_os.active_os().is_none());
        assert_eq!(wasm_os.budget().used(), 0);
    });
}

fn build_tcp_echo_waiter(port: u16, tag: u8) -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    let sa = p.data(&encode_sockaddr_in([127, 0, 0, 1], port));
    let id_byte = p.data(&[tag]);
    let pfd = p.scratch(8);
    let rbuf = p.scratch(8);
    let fd = emit_tcp_connect_and_send(&mut p, sa, id_byte);
    emit_ppoll_recv4_stdout(&mut p, fd, pfd, rbuf);
    p.sys("SYS_close", &[Arg::WrapLocalI64(fd)]);
    p.drop_top();
    p.finish()
}

#[test]
fn ready_host_socket_wakes_only_its_own_waiting_process_across_two_vcpus() {
    local_rt().block_on(async {
        let listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap_or_else(|e| panic!("bind: {e}"));
        let port = listener.local_addr().unwrap_or_else(|e| panic!("addr: {e}")).port();

        // PID 1 spawns `/bin/child` (tag b'B'), connects itself (tag b'A'), polls its own socket,
        // then reaps child.
        let mut parent = WasmProg::new().with_mem_pages(4);
        let child_path = parent.cstr("/bin/child");
        let argv_arr = parent.scratch(16);
        let envp_arr = parent.scratch(8);
        let sa = parent.data(&encode_sockaddr_in([127, 0, 0, 1], port));
        let tag_a = parent.data(b"A");
        let pfd = parent.scratch(8);
        let rbuf = parent.scratch(8);
        let wstatus = parent.scratch(8);

        parent.store_i64_at(argv_arr, child_path);
        let child_pid = parent.local_i64();
        parent.sys("SYS_spawn", &[Arg::I64(child_path), Arg::I64(argv_arr), Arg::I64(envp_arr), Arg::I64(0)]);
        parent.local_set(child_pid);

        let fd = emit_tcp_connect_and_send(&mut parent, sa, tag_a);
        emit_ppoll_recv4_stdout(&mut parent, fd, pfd, rbuf);
        parent.sys("SYS_close", &[Arg::WrapLocalI64(fd)]);
        parent.drop_top();
        parent.sys("SYS_wait4", &[Arg::WrapLocalI64(child_pid), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
        parent.drop_top();

        let mut base = BaseImage::new();
        base.insert_file("/bin/parent", 0o755, parent.finish());
        base.insert_file("/bin/child", 0o755, build_tcp_echo_waiter(port, b'B'));

        let wasm_os = Arc::new(
            WasmOs::new(64 << 20)
                .unwrap_or_else(|e| panic!("WasmOs: {e}"))
                .with_vcpus(2),
        );
        let obs = Arc::clone(&wasm_os);

        let driver = tokio::spawn(async move {
            let mut peer_a = None;
            let mut peer_b = None;
            for _ in 0..2 {
                let (mut s, _) = listener.accept().await.unwrap_or_else(|e| panic!("accept: {e}"));
                let mut tag = [0_u8; 1];
                s.read_exact(&mut tag).await.unwrap_or_else(|e| panic!("read tag: {e}"));
                if tag.first().copied() == Some(b'A') {
                    peer_a = Some(s);
                } else {
                    peer_b = Some(s);
                }
            }
            let mut peer_a = peer_a.unwrap_or_else(|| panic!("missing peer A"));
            let mut peer_b = peer_b.unwrap_or_else(|| panic!("missing peer B"));

            let os = loop {
                if let Some(os) = obs.active_os() {
                    if os.vm_run_state(1) == Some(VmRunState::Parked)
                        && os.vm_run_state(2) == Some(VmRunState::Parked)
                        && os.active_host_socket_tasks() == 2
                    {
                        break os;
                    }
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            };

            // Wake ONLY child (PID 2) via peer_b. PID 1 MUST remain Parked & Blocked!
            peer_b.write_all(b"chld").await.unwrap_or_else(|e| panic!("write B: {e}"));
            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    if os.vm_run_state(2).is_none() && os.active_host_socket_tasks() == 1 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("child PID 2 did not finish after peer_b write"));

            // Verify PID 1 stayed untouched and still blocked on its socket with zero spurious wakes.
            let p1_blocked = os
                .lock_kernel()
                .map(|k| k.threads.get(&1).is_some_and(|t| t.state == ThreadState::Blocked))
                .unwrap_or(false);
            assert!(p1_blocked, "PID 1 must stay Blocked while only PID 2's socket became ready");
            assert_parked_and_zero_wakes(&os, 1, 1).await;

            // Now wake PID 1 via peer_a.
            peer_a.write_all(b"prnt").await.unwrap_or_else(|e| panic!("write A: {e}"));
            os
        });

        let out = wasm_os
            .run_vm(vm_cfg(base, vec!["/bin/parent".to_string()]), None, None)
            .await
            .unwrap_or_else(|e| panic!("run_vm: {e}"));
        let os_handle = driver.await.unwrap_or_else(|e| panic!("driver: {e}"));

        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout, b"chldprnt");
        assert_eq!(os_handle.active_host_socket_tasks(), 0);
        drop(os_handle);
        assert_eq!(wasm_os.budget().used(), 0);
    });
}

struct HangingConnectProvider;

impl HostNetProvider for HangingConnectProvider {
    fn connect_tcp(&self, _target: SocketAddr) -> Result<ConnectTcpFuture, Errno> {
        Ok(Box::pin(std::future::pending()))
    }

    fn bind_tcp_listener(&self, bind_addr: SocketAddr) -> Result<std::net::TcpListener, Errno> {
        TokioHostNet.bind_tcp_listener(bind_addr)
    }

    fn bind_udp(&self, bind_addr: SocketAddr) -> Result<std::net::UdpSocket, Errno> {
        TokioHostNet.bind_udp(bind_addr)
    }
}

#[test]
fn host_socket_tasks_stop_immediately_when_os_is_dropped_mid_flight() {
    local_rt().block_on(async {
        let probe = std::net::TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            0,
        )))
        .unwrap_or_else(|e| panic!("probe bind: {e}"));
        let free_port = probe.local_addr().unwrap_or_else(|e| panic!("addr: {e}")).port();
        drop(probe);

        // Guest opens 3 host socket tasks (TCP listener, hanging non-blocking TCP connect, bound
        // UDP socket) and blocks forever in ppoll WITHOUT closing any of them.
        let mut p = WasmProg::new().with_mem_pages(4);
        let ls_sa = p.data(&encode_sockaddr_in([127, 0, 0, 1], free_port));
        let hang_sa = p.data(&encode_sockaddr_in([127, 0, 0, 1], 9));
        let udp_sa = p.data(&encode_sockaddr_in([127, 0, 0, 1], 0));
        let pfd = p.scratch(8);

        let ls = p.local_i64();
        p.sys("SYS_socket", &[Arg::I32(i32::from(linux::AF_INET)), Arg::I32(linux::SOCK_STREAM | linux::SOCK_NONBLOCK), Arg::I32(0)]);
        p.local_set(ls);
        p.sys("SYS_bind", &[Arg::WrapLocalI64(ls), Arg::I64(ls_sa), Arg::I32(16)]);
        p.drop_top();
        p.sys("SYS_listen", &[Arg::WrapLocalI64(ls), Arg::I32(4)]);
        p.drop_top();

        let conn = p.local_i64();
        p.sys("SYS_socket", &[Arg::I32(i32::from(linux::AF_INET)), Arg::I32(linux::SOCK_STREAM | linux::SOCK_NONBLOCK), Arg::I32(0)]);
        p.local_set(conn);
        p.sys("SYS_connect", &[Arg::WrapLocalI64(conn), Arg::I64(hang_sa), Arg::I32(16)]);
        p.drop_top();

        let udp = p.local_i64();
        p.sys("SYS_socket", &[Arg::I32(i32::from(linux::AF_INET)), Arg::I32(linux::SOCK_DGRAM | linux::SOCK_NONBLOCK), Arg::I32(0)]);
        p.local_set(udp);
        p.sys("SYS_bind", &[Arg::WrapLocalI64(udp), Arg::I64(udp_sa), Arg::I32(16)]);
        p.drop_top();

        p.store_local_i32_at(pfd, udp);
        p.store_i32_at(pfd.saturating_add(4), i32::try_from(linux::POLLIN).unwrap_or(1));
        p.sys("SYS_ppoll", &[Arg::I64(pfd), Arg::I64(1), Arg::I64(0), Arg::I64(0), Arg::I64(8)]);
        p.drop_top();

        let mut base = BaseImage::new();
        base.insert_file("/bin/open_all", 0o755, p.finish());
        let wasm_os = Arc::new(
            WasmOs::new(64 << 20)
                .unwrap_or_else(|e| panic!("WasmOs: {e}"))
                .with_host_net(Arc::new(HangingConnectProvider)),
        );
        let run_os = Arc::clone(&wasm_os);
        let run_task = tokio::spawn(async move {
            run_os.run_vm(vm_cfg(base, vec!["/bin/open_all".to_string()]), None, None).await
        });

        let task_reg = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Some(os) = wasm_os.active_os() {
                    if os.vm_run_state(1) == Some(VmRunState::Parked)
                        && os.active_host_socket_tasks() == 3
                    {
                        break os
                            .lock_kernel()
                            .unwrap_or_else(|e| panic!("lock: {e}"))
                            .net
                            .task_registry()
                            .clone();
                    }
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("guest never parked with 3 active host socket tasks"));

        // Abort run_vm mid-flight -> drops OsShutdownGuard and Os without guest closing sockets.
        run_task.abort();
        let _ = run_task.await;
        tokio::time::timeout(Duration::from_secs(3), task_reg.wait_all_stopped())
            .await
            .unwrap_or_else(|_| panic!("host socket tasks did not stop after Os drop"));

        assert_eq!(task_reg.active_tasks(), 0);
        assert!(task_reg.is_closed());
        assert!(wasm_os.active_os().is_none());
        assert_eq!(wasm_os.budget().used(), 0);

        // Host TCP listener port must be released immediately after Os drop.
        let rebind = std::net::TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            free_port,
        )));
        assert!(rebind.is_ok(), "host TCP port remained bound after Os drop");
    });
}

#[test]
fn m2_05_no_global_network_wake_and_all_host_socket_tasks_are_owned() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| panic!("workspace root"))
        .to_path_buf();

    // 1. No global network wake (`wake_tx`) or blind `arm_socket_notifiers` anywhere in `crates/`.
    fn walk_rs(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir: {e}")) {
            let p = entry.unwrap_or_else(|e| panic!("entry: {e}")).path();
            if p.is_dir() && p.file_name().and_then(|n| n.to_str()) != Some("target") {
                walk_rs(&p, out);
            } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.push(p);
            }
        }
    }
    let mut files = Vec::new();
    walk_rs(&root.join("crates"), &mut files);
    for f in &files {
        let rel = f.strip_prefix(&root).unwrap_or(f).to_string_lossy().replace('\\', "/");
        if rel == "crates/vm/tests/per_socket_wakeups.rs" { continue; }
        let raw = fs::read_to_string(f).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        for (idx, line) in raw.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            for forbidden in ["wake_tx", "arm_socket_notifiers"] {
                assert!(!code.contains(forbidden), "{rel}:{} references `{forbidden}` (M2-05)", idx.saturating_add(1));
            }
        }
    }

    // 2. Zero detached `tokio::spawn` in production `crates/kernel/src/net/`.
    for rel in [
        "crates/kernel/src/net/mod.rs",
        "crates/kernel/src/net/host_tcp.rs",
        "crates/kernel/src/net/host_udp.rs",
        "crates/kernel/src/net/provider.rs",
        "crates/kernel/src/net/tasks.rs",
    ] {
        let src = fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        let prod = src.split("#[cfg(test)]").next().unwrap_or(&src);
        assert!(
            !prod.contains("tokio::spawn("),
            "{rel} must spawn host socket tasks via `SocketTaskRegistry::spawn`, not detached `tokio::spawn` (M2-05)"
        );
    }

    // 3. `NetSubsystem`, `HostTcpSocket`, and `SocketTaskHandle` implement `Drop`, and VM teardown
    //    aborts `host_socket_tasks`.
    let net_mod = fs::read_to_string(root.join("crates/kernel/src/net/mod.rs"))
        .unwrap_or_else(|e| panic!("read net/mod.rs: {e}"));
    let host_tcp = fs::read_to_string(root.join("crates/kernel/src/net/host_tcp.rs"))
        .unwrap_or_else(|e| panic!("read host_tcp.rs: {e}"));
    let tasks_rs = fs::read_to_string(root.join("crates/kernel/src/net/tasks.rs"))
        .unwrap_or_else(|e| panic!("read tasks.rs: {e}"));
    let teardown_rs = fs::read_to_string(root.join("crates/vm/src/teardown.rs"))
        .unwrap_or_else(|e| panic!("read teardown.rs: {e}"));
    assert!(net_mod.contains("impl Drop for NetSubsystem"));
    assert!(host_tcp.contains("impl Drop for HostTcpSocket"));
    assert!(tasks_rs.contains("impl Drop for SocketTaskHandle"));
    assert!(teardown_rs.contains("host_socket_tasks().abort_all()"));
}
