//! Clean, isolated preparation of reusable Node.js runtime snapshots (`Host::prepare_node_snapshot`).
//!
//! Runs `/usr/bin/node --build-snapshot` inside an ephemeral, network-denied, secret-free OS
//! using an in-memory [`MemHostFs`] output directory so preparation writes nothing to the host
//! filesystem and never inherits caller environment variables, host mounts, or network access.

#![forbid(unsafe_code)]

use std::sync::Arc;

use wasmos_kernel::net::NetworkConfig;
use wasmos_kernel::vfs::{BaseImage, MemHostFs, normalize_lexical};

use super::codec::{parse_node_blob_header, sha256_bytes};
use super::compat::{compute_builder_sha256, compute_node_compat_key};
use super::{
    MAX_BUILDER_SCRIPT_BYTES, MAX_RUNTIME_SNAPSHOT_BYTES, NodeSnapshotOptions, RuntimeSnapshot,
    RuntimeSnapshotError,
};
use crate::error::{KernelError, OsOutcome};
use crate::host::Host;
use crate::host_fs::Mount;
use crate::os_config::OsConfig;

const PREP_MOUNT_PATH: &str = "/.wasmos-snap-prep";
const PREP_BUILDER_NAME: &str = "builder.js";
const PREP_CONFIG_NAME: &str = "snapshot-config.json";
const PREP_OUTPUT_NAME: &str = "snapshot.blob";

fn clean_prep_env() -> Vec<String> {
    vec![
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
        "HOME=/root".to_string(),
        "TZ=UTC".to_string(),
        "LC_ALL=C".to_string(),
    ]
}

fn prep_error(msg: impl Into<String>) -> KernelError {
    KernelError::invalid_config(RuntimeSnapshotError::PreparationFailed(msg.into()).to_string())
}

impl Host {
    /// Prepares a clean, reusable Node.js runtime snapshot from `base` (`docs/arch.md` §13.8).
    ///
    /// Runs Node's snapshot builder inside an isolated ephemeral OS with:
    /// - a minimal, secret-free environment (`PATH`, `HOME`, `TZ=UTC`, `LC_ALL=C`),
    /// - no host filesystem mounts (an in-memory [`MemHostFs`] captures the output blob),
    /// - no network access (`NetworkConfig::default()`),
    /// - bounded memory (`options.memory_max`) and wall-clock timeout (`options.timeout`).
    ///
    /// The returned [`RuntimeSnapshot`] is cryptographically verified and keyed to the exact
    /// Node binary, its `DT_NEEDED` libraries, ABI version, guest architecture, and builder
    /// inputs, and can be cloned cheaply (`Arc`) to restore many independent fresh OSes.
    pub async fn prepare_node_snapshot(
        self: &Arc<Self>,
        base: &BaseImage,
        options: NodeSnapshotOptions,
    ) -> Result<RuntimeSnapshot, KernelError> {
        if options.builder_script.len() > MAX_BUILDER_SCRIPT_BYTES {
            return Err(KernelError::invalid_config(
                RuntimeSnapshotError::Oversized {
                    len: u64::try_from(options.builder_script.len()).unwrap_or(u64::MAX),
                    max: u64::try_from(MAX_BUILDER_SCRIPT_BYTES).unwrap_or(u64::MAX),
                }
                .to_string(),
            ));
        }
        let exe_path = normalize_lexical(&options.exe_path);
        let builder_sha256 =
            compute_builder_sha256(options.without_code_cache, &options.builder_script);
        // Validate executable, ABI, and DSOs once up front before spawning the preparation OS.
        let mut key = compute_node_compat_key(base, &exe_path, String::new(), builder_sha256)
            .map_err(|e| KernelError::invalid_config(e.to_string()))?;

        let prep_fs = MemHostFs::new();
        let builder_guest = format!("{PREP_MOUNT_PATH}/{PREP_BUILDER_NAME}");
        let output_guest = format!("{PREP_MOUNT_PATH}/{PREP_OUTPUT_NAME}");
        prep_fs
            .write(PREP_BUILDER_NAME, &options.builder_script)
            .map_err(|e| prep_error(format!("stage builder script in memory: {e:?}")))?;

        let argv = if options.without_code_cache {
            let cfg_json = format!(
                "{{\"builder\":\"{builder_guest}\",\"withoutCodeCache\":true}}"
            );
            prep_fs
                .write(PREP_CONFIG_NAME, cfg_json.as_bytes())
                .map_err(|e| prep_error(format!("stage snapshot config in memory: {e:?}")))?;
            vec![
                exe_path.clone(),
                "--snapshot-blob".to_string(),
                output_guest,
                "--build-snapshot-config".to_string(),
                format!("{PREP_MOUNT_PATH}/{PREP_CONFIG_NAME}"),
            ]
        } else {
            vec![
                exe_path.clone(),
                "--snapshot-blob".to_string(),
                output_guest,
                "--build-snapshot".to_string(),
                builder_guest,
            ]
        };

        let os = self.create_os(OsConfig {
            rootfs: base.clone(),
            mounts: vec![Mount::dir(PREP_MOUNT_PATH, prep_fs.root(), false)],
            argv,
            env: clean_prep_env(),
            cwd: PREP_MOUNT_PATH.to_string(),
            memory_max: options.memory_max,
            net: NetworkConfig::default(),
            ..OsConfig::default()
        })?;
        let handle = os.start().await?;
        let os_ref = Arc::clone(handle.os());

        let outcome = match tokio::time::timeout(options.timeout, handle.wait()).await {
            Ok(out) => out,
            Err(_) => {
                os_ref.kill();
                return Err(prep_error(format!(
                    "snapshot preparation timed out after {:?}",
                    options.timeout
                )));
            }
        };
        let prep_duration_ms = u64::try_from(os_ref.stats().uptime.as_millis()).unwrap_or(u64::MAX);
        if outcome.outcome != OsOutcome::Exited(0) {
            let stderr = String::from_utf8_lossy(&outcome.stderr);
            let detail = stderr.trim();
            return Err(prep_error(format!(
                "Node snapshot builder exited with {}{}",
                outcome.outcome,
                if detail.is_empty() {
                    String::new()
                } else {
                    format!(": {detail}")
                }
            )));
        }

        let blob_bytes = prep_fs.read(PREP_OUTPUT_NAME).ok_or_else(|| {
            prep_error(format!(
                "Node snapshot builder succeeded but produced no `{PREP_OUTPUT_NAME}`"
            ))
        })?;
        let blob_len = u64::try_from(blob_bytes.len()).unwrap_or(u64::MAX);
        if blob_len > MAX_RUNTIME_SNAPSHOT_BYTES {
            return Err(KernelError::invalid_config(
                RuntimeSnapshotError::Oversized {
                    len: blob_len,
                    max: MAX_RUNTIME_SNAPSHOT_BYTES,
                }
                .to_string(),
            ));
        }

        let header = parse_node_blob_header(&blob_bytes)
            .map_err(|e| prep_error(format!("generated snapshot blob failed validation: {e}")))?;
        key.runtime_version = header.node_version;
        let payload_sha256 = sha256_bytes(&blob_bytes);
        Ok(RuntimeSnapshot::new_verified(
            key,
            Arc::from(blob_bytes),
            payload_sha256,
            prep_duration_ms,
        ))
    }
}
