//! `wasmos inspect` handler: displays OCI image config plus load-time fork classification
//! (`docs/arch.md` §8.7, §8.12; `docs/arch-plan.md` M3-08).

#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;
use std::sync::Arc;

use serde_json::{Map, Value, json};
use wasmos_oci::ImageStore;
use wasmos_vm::{Host, HostConfig, ImageFormat, LoadedModuleForkInfo, OsConfig, ProcessForkInfo};

use crate::args::{resolve_cache_dir, resolve_image_ref};
use crate::commands::ensure_env_base_image;

const INSPECT_MEMORY_LIMIT_BYTES: u64 = 512 << 20;

fn format_label(info: &ProcessForkInfo) -> &'static str {
    if info.is_riscv_aot {
        "riscv64-elf"
    } else if info.is_aarch64_aot {
        "aarch64-elf"
    } else if info.is_dynamic {
        "wasm-dynamic"
    } else {
        "wasm-static"
    }
}

fn module_to_json(m: &LoadedModuleForkInfo) -> Value {
    let mut obj = Map::new();
    obj.insert("path".to_string(), json!(m.display_name()));
    if let Some(soname) = &m.soname {
        obj.insert("soname".to_string(), json!(soname));
    }
    obj.insert("flags".to_string(), json!(m.flag_names()));
    obj.insert("is_riscv_aot".to_string(), json!(m.is_riscv_aot));
    obj.insert("is_aarch64_aot".to_string(), json!(m.is_aarch64_aot));
    obj.insert("fork_from_table".to_string(), json!(m.fork_from_table()));
    obj.insert("dylink_table_slots".to_string(), json!(m.dylink_table_slots));
    Value::Object(obj)
}

pub(crate) fn fork_info_to_json(executable: &str, info: &ProcessForkInfo) -> Value {
    let modules: Vec<Value> = info.modules.iter().map(module_to_json).collect();
    json!({
        "executable": executable,
        "format": format_label(info),
        "class": info.class.as_str(),
        "is_dynamic": info.is_dynamic,
        "is_riscv_aot": info.is_riscv_aot,
        "is_aarch64_aot": info.is_aarch64_aot,
        "any_fork_instrumented": info.any_fork_instrumented,
        "all_dyncall_may_fork": info.all_dyncall_may_fork,
        "any_fork_from_table": info.any_fork_from_table,
        "modules": modules,
    })
}

fn open_inspect_host() -> Result<Arc<Host>, String> {
    let cache_dir = resolve_cache_dir(None, false);
    Host::new(HostConfig { cache_dir: cache_dir.as_deref(), ..HostConfig::default() })
        .or_else(|_| Host::new(HostConfig::default()))
        .map(Arc::new)
        .map_err(|e| e.to_string())
}

pub(crate) async fn inspect_value(
    store: &ImageStore,
    image: &str,
    exe: Option<&str>,
) -> Result<Value, String> {
    if exe.is_none() && Path::new(image).is_file() {
        let bytes = fs::read(image).map_err(|e| format!("read {image}: {e}"))?;
        if ImageFormat::sniff(&bytes).is_some() {
            let label = image.to_string();
            return tokio::task::spawn_blocking(move || -> Result<Value, String> {
                let info = open_inspect_host()?
                    .inspect_binary(&label, &bytes)
                    .map_err(|e| e.to_string())?;
                Ok(fork_info_to_json(&label, &info))
            })
            .await
            .map_err(|e| format!("inspect task failed: {e}"))?;
        }
    }

    ensure_env_base_image(store);
    let image = resolve_image_ref(store, image);
    let (base_image, runtime_cfg, mut raw_oci_doc) = store.load(&image)?;

    let explicit_exe = exe.is_some();
    let target_exe = exe.map(str::to_string).or_else(|| {
        runtime_cfg
            .entrypoint
            .first()
            .or_else(|| runtime_cfg.cmd.first())
            .cloned()
    });

    if let Some(target_exe) = target_exe {
        let env_owned = runtime_cfg.env.clone();
        let workdir = runtime_cfg.working_dir.clone();
        let target_exe_cl = target_exe.clone();
        let inspect_res = tokio::task::spawn_blocking(move || -> Result<ProcessForkInfo, String> {
            let os = open_inspect_host()?
                .create_os(OsConfig {
                    rootfs: base_image,
                    argv: vec![target_exe_cl],
                    env: env_owned,
                    cwd: workdir,
                    memory_max: INSPECT_MEMORY_LIMIT_BYTES,
                    ..OsConfig::default()
                })
                .map_err(|e| e.to_string())?;
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            rt.block_on(os.inspect()).map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("inspect task failed: {e}"))?;

        match inspect_res {
            Ok(info) => {
                if let Some(obj) = raw_oci_doc.as_object_mut() {
                    obj.insert("fork".to_string(), fork_info_to_json(&target_exe, &info));
                }
            }
            Err(e) if explicit_exe => return Err(e),
            Err(_) => {}
        }
    }

    Ok(raw_oci_doc)
}

pub(crate) async fn cmd_inspect(
    store: &ImageStore,
    image: &str,
    exe: Option<&str>,
) -> Result<u8, String> {
    let doc = inspect_value(store, image, exe).await?;
    let json = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
    println!("{json}");
    Ok(0)
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use wasmos_vm::ForkClass;

    fn fixture_path(rel: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../kernel/tests/fixtures")
            .join(rel)
    }

    #[test]
    fn inspect_formats_riscv_and_wasm_binaries_without_postlink_report() {
        let os = Host::new(HostConfig::default()).unwrap_or_else(|e| panic!("Host::new: {e:?}"));

        // Translated RISC-V executable: "fork not reachable from dynamic code", no postlink report.
        let rv_path = fixture_path("rv64/process.elf");
        let rv_bytes = fs::read(&rv_path).unwrap_or_else(|e| panic!("read rv64: {e}"));
        let rv_info = os
            .inspect_binary("/bin/process", &rv_bytes)
            .unwrap_or_else(|e| panic!("inspect rv64: {e:?}"));
        assert_eq!(rv_info.class, ForkClass::NotReachableFromDynamic);
        let rv_doc = fork_info_to_json("/bin/process", &rv_info);
        assert_eq!(rv_doc.get("format"), Some(&json!("riscv64-elf")));
        assert_eq!(
            rv_doc.get("class"),
            Some(&json!("fork not reachable from dynamic code"))
        );
        assert_eq!(rv_doc.get("is_riscv_aot"), Some(&json!(true)));
        assert_eq!(
            rv_doc
                .get("modules")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|m| m.get("flags")),
            Some(&json!(["FORK_INSTRUMENTED"]))
        );

        // Wasm binary with no fork instrumentation -> "cannot fork".
        let sp_bytes = fs::read(fixture_path("spawn/spawn.wasm"))
            .unwrap_or_else(|e| panic!("read spawn.wasm: {e}"));
        let sp_info = os
            .inspect_binary("/bin/spawn", &sp_bytes)
            .unwrap_or_else(|e| panic!("inspect spawn: {e:?}"));
        let sp_doc = fork_info_to_json("/bin/spawn", &sp_info);
        assert_eq!(sp_doc.get("format"), Some(&json!("wasm-static")));
        assert_eq!(sp_doc.get("class"), Some(&json!("cannot fork")));

        // Wasm busybox -> "reachable, not instrumented".
        let bb_bytes = fs::read(fixture_path("dyncall/busybox-v2.wasm"))
            .unwrap_or_else(|e| panic!("read busybox: {e}"));
        let bb_info = os
            .inspect_binary("/bin/busybox", &bb_bytes)
            .unwrap_or_else(|e| panic!("inspect busybox: {e:?}"));
        let bb_doc = fork_info_to_json("/bin/busybox", &bb_info);
        assert_eq!(bb_doc.get("format"), Some(&json!("wasm-static")));
        assert_eq!(
            bb_doc.get("class"),
            Some(&json!("reachable, not instrumented"))
        );
    }

    fn build_single_file_tar(name: &str, mode: u32, body: &[u8]) -> Vec<u8> {
        let mut hdr = [0_u8; 512];
        let name_bytes = name.as_bytes();
        if let Some(dst) = hdr.get_mut(..name_bytes.len()) {
            dst.copy_from_slice(name_bytes);
        }
        let write_octal = |buf: &mut [u8], val: u64, width: usize| {
            let s = format!("{val:0width$o}\0");
            let bytes = s.as_bytes();
            if let Some(dst) = buf.get_mut(..bytes.len()) {
                dst.copy_from_slice(bytes);
            }
        };
        if let Some(s) = hdr.get_mut(100..108) {
            write_octal(s, u64::from(mode), 7);
        }
        if let Some(s) = hdr.get_mut(108..116) {
            write_octal(s, 0, 7);
        }
        if let Some(s) = hdr.get_mut(116..124) {
            write_octal(s, 0, 7);
        }
        if let Some(s) = hdr.get_mut(124..136) {
            write_octal(s, u64::try_from(body.len()).unwrap_or(0), 11);
        }
        if let Some(s) = hdr.get_mut(136..148) {
            write_octal(s, 0, 11);
        }
        if let Some(s) = hdr.get_mut(148..156) {
            s.fill(b' ');
        }
        if let Some(t) = hdr.get_mut(156) {
            *t = b'0';
        }
        if let Some(m) = hdr.get_mut(257..263) {
            m.copy_from_slice(b"ustar\0");
        }
        if let Some(v) = hdr.get_mut(263..265) {
            v.copy_from_slice(b"00");
        }
        let cksum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
        if let Some(s) = hdr.get_mut(148..156) {
            let formatted = format!("{cksum:06o}\0 ");
            s.copy_from_slice(formatted.as_bytes());
        }
        let mut out = Vec::new();
        out.extend_from_slice(&hdr);
        out.extend_from_slice(body);
        let pad = 512_usize.saturating_sub(body.len() % 512) % 512;
        out.resize(out.len().saturating_add(pad), 0);
        out.resize(out.len().saturating_add(1024), 0);
        out
    }

    #[tokio::test]
    async fn cmd_inspect_succeeds_for_standalone_and_oci_image_binaries() {
        let store_dir = std::env::temp_dir().join(format!(
            "wasmos-cli-inspect-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&store_dir);
        let store = ImageStore::new(store_dir.clone());

        let rv_path = fixture_path("rv64/torture.elf");
        let rv_str = rv_path.to_string_lossy();
        let rv_val = inspect_value(&store, &rv_str, None)
            .await
            .unwrap_or_else(|e| panic!("inspect rv64 standalone: {e}"));
        assert_eq!(rv_val.get("format"), Some(&json!("riscv64-elf")));
        assert_eq!(
            rv_val.get("class"),
            Some(&json!("fork not reachable from dynamic code"))
        );
        assert_eq!(cmd_inspect(&store, &rv_str, None).await, Ok(0));

        let bb_path = fixture_path("dyncall/busybox-v2.wasm");
        let bb_str = bb_path.to_string_lossy();
        let bb_val = inspect_value(&store, &bb_str, None)
            .await
            .unwrap_or_else(|e| panic!("inspect busybox standalone: {e}"));
        assert_eq!(bb_val.get("format"), Some(&json!("wasm-static")));
        assert_eq!(
            bb_val.get("class"),
            Some(&json!("reachable, not instrumented"))
        );

        // Import a rootfs archive with the RISC-V ELF and inspect it via OCI image + --exe.
        let rv_bytes = fs::read(&rv_path).unwrap_or_else(|e| panic!("read rv64: {e}"));
        let tar = build_single_file_tar("bin/torture", 0o755, &rv_bytes);
        let cfg = wasmos_oci::OciRuntimeConfig {
            working_dir: "/".to_string(),
            cmd: vec!["/bin/torture".to_string()],
            ..wasmos_oci::OciRuntimeConfig::default()
        };
        store
            .import_rootfs_archive("local/rv64-test:latest", tar.as_slice(), cfg)
            .unwrap_or_else(|e| panic!("import rootfs: {e}"));
        let oci_val = inspect_value(&store, "local/rv64-test:latest", Some("/bin/torture"))
            .await
            .unwrap_or_else(|e| panic!("inspect OCI image: {e}"));
        assert_eq!(
            oci_val.get("fork").and_then(|f| f.get("class")),
            Some(&json!("fork not reachable from dynamic code"))
        );
        assert_eq!(
            oci_val.get("fork").and_then(|f| f.get("format")),
            Some(&json!("riscv64-elf"))
        );

        let _ = fs::remove_dir_all(&store_dir);
    }
}
