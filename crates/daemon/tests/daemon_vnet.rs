//! Integration test for named multi-OS virtual networks shared across `wasmos-daemon`
//! (`docs/arch.md` §12.8, §13.1, §13.5; `docs/arch-plan.md` M8-06).

#![cfg(unix)]
#![allow(clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use wasmos_daemon::{
    AttachFrame, Client, CreateSpec, DaemonConfig, DaemonPaths, DaemonServer, NetModeSpec,
    PullPolicy, RootfsSpec, ServerExit,
};
use wasmos_oci::{ImageStore, OciRuntimeConfig};

const APPLETS: &[&str] = &["echo", "nc", "sh", "sleep", "usleep"];

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let path = PathBuf::from("/tmp").join(format!("wdv-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap_or_else(|e| panic!("mkdir {}: {e}", path.display()));
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn seed_busybox_image(store_dir: &Path) -> String {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures/dyncall/busybox-v2.wasm");
    let wasm = fs::read(&fixture).unwrap_or_else(|e| panic!("read {}: {e}", fixture.display()));

    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(u64::try_from(wasm.len()).unwrap_or(0));
        hdr.set_mode(0o755);
        hdr.set_cksum();
        builder
            .append_data(&mut hdr, "bin/busybox", wasm.as_slice())
            .unwrap_or_else(|e| panic!("tar busybox: {e}"));
        for applet in APPLETS {
            let mut shdr = tar::Header::new_gnu();
            shdr.set_entry_type(tar::EntryType::Symlink);
            shdr.set_size(0);
            shdr.set_mode(0o777);
            shdr.set_cksum();
            builder
                .append_link(&mut shdr, format!("bin/{applet}"), "/bin/busybox")
                .unwrap_or_else(|e| panic!("tar symlink {applet}: {e}"));
        }
        builder.finish().unwrap_or_else(|e| panic!("tar finish: {e}"));
    }

    let store = ImageStore::new(store_dir);
    let reference = "local/busybox:v2";
    store
        .import_rootfs_archive(
            reference,
            tar_bytes.as_slice(),
            OciRuntimeConfig {
                env: vec!["PATH=/bin".to_string()],
                cmd: vec!["/bin/sh".to_string()],
                working_dir: "/".to_string(),
                ..OciRuntimeConfig::default()
            },
        )
        .unwrap_or_else(|e| panic!("import busybox: {e}"));
    reference.to_string()
}

async fn wait_for_socket(
    sock: &Path,
    server_task: &mut tokio::task::JoinHandle<Result<ServerExit, wasmos_daemon::DaemonError>>,
) -> Client {
    for _ in 0..200 {
        if let Ok(c) = Client::connect(sock).await {
            return c;
        }
        if server_task.is_finished() {
            let res = server_task.await;
            panic!("DaemonServer::serve exited early for {}: {res:?}", sock.display());
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    panic!("daemon socket {} never became ready", sock.display());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_oses_communicate_by_name_over_shared_daemon_virtual_network() {
    let dir = TempDirGuard::new("vnet");
    let store_dir = dir.path().join("store");
    let image = seed_busybox_image(&store_dir);
    let paths = DaemonPaths::from_socket(dir.path().join("d.sock"));

    let mut cfg = DaemonConfig::new(paths.clone(), store_dir);
    cfg.cache_dir = None;
    cfg.task_size = 1 << 30;
    cfg.workers = 2;
    cfg.idle_timeout = None;

    let mut server_task = tokio::spawn(async move { DaemonServer::serve(cfg).await });
    let mut client = wait_for_socket(&paths.socket, &mut server_task).await;

    client
        .create_network("mesh")
        .await
        .unwrap_or_else(|e| panic!("create_network: {e}"));
    assert_eq!(
        client
            .list_networks()
            .await
            .unwrap_or_else(|e| panic!("list_networks: {e}")),
        vec!["mesh".to_string()]
    );

    let srv = client
        .create(CreateSpec {
            name: Some("srv".into()),
            rm: true,
            hostname: "srv".into(),
            rootfs: RootfsSpec::Image {
                reference: image.clone(),
                pull_policy: PullPolicy::Never,
            },
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "(echo listening; echo pong-from-srv | nc -l -p 9000) & wait".into(),
            ],
            memory_max: 64 << 20,
            net_mode: NetModeSpec::Named {
                network: "mesh".into(),
                aliases: vec!["api".into()],
            },
            ..CreateSpec::default()
        })
        .await
        .unwrap_or_else(|e| panic!("create srv: {e}"));
    let mut srv_att = client
        .attach("srv", false)
        .await
        .unwrap_or_else(|e| panic!("attach srv: {e}"));
    client
        .start(&srv.id.to_string())
        .await
        .unwrap_or_else(|e| panic!("start srv: {e}"));

    let mut srv_out = String::new();
    while !srv_out.contains("listening\n") {
        if let Some(AttachFrame::Stdout(b)) = srv_att
            .next_frame()
            .await
            .unwrap_or_else(|e| panic!("srv frame: {e}"))
        {
            srv_out.push_str(&String::from_utf8_lossy(&b));
        }
    }
    drop(srv_att);

    let cli_os = client
        .create(CreateSpec {
            name: Some("cli".into()),
            rm: true,
            hostname: "cli".into(),
            rootfs: RootfsSpec::Image {
                reference: image,
                pull_policy: PullPolicy::Never,
            },
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "for i in 1 2 3 4 5 6 7 8 9 10; do \
                   out=$(nc api 9000 2>/dev/null || true); \
                   if [ \"$out\" = \"pong-from-srv\" ]; then echo ok:$out; exit 0; fi; \
                   usleep 50000; \
                 done; exit 1"
                    .into(),
            ],
            memory_max: 64 << 20,
            net_mode: NetModeSpec::Named {
                network: "mesh".into(),
                aliases: Vec::new(),
            },
            ..CreateSpec::default()
        })
        .await
        .unwrap_or_else(|e| panic!("create cli: {e}"));
    let mut cli_att = client
        .attach("cli", false)
        .await
        .unwrap_or_else(|e| panic!("attach cli: {e}"));
    client
        .start("cli")
        .await
        .unwrap_or_else(|e| panic!("start cli: {e}"));

    let mut cli_out = String::new();
    let mut cli_exit = None;
    while let Some(frame) = cli_att
        .next_frame()
        .await
        .unwrap_or_else(|e| panic!("cli frame: {e}"))
    {
        match frame {
            AttachFrame::Stdout(b) => cli_out.push_str(&String::from_utf8_lossy(&b)),
            AttachFrame::Exit(ex) => {
                cli_exit = Some(ex);
                break;
            }
            _ => {}
        }
    }
    let cli_exit =
        cli_exit.unwrap_or_else(|| panic!("missing cli Exit frame; cli_out={cli_out:?}"));
    assert_eq!(cli_exit.exit_code, 0, "cli_out={cli_out:?}");
    assert!(cli_out.contains("ok:pong-from-srv\n"), "cli_out={cli_out:?}");
    let _ = cli_os;

    let _ = client.stop(&srv.id.to_string(), None).await;
    for _ in 0..40 {
        if client.list().await.is_ok_and(|l| l.is_empty()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    client
        .delete_network("mesh")
        .await
        .unwrap_or_else(|e| panic!("delete_network: {e}"));

    client
        .shutdown_daemon()
        .await
        .unwrap_or_else(|e| panic!("shutdown: {e}"));
    let _ = server_task.await;
}
