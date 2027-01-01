//! Workload definitions, `OsConfig` builders, and output validation for `capacity_bench`.

#![forbid(unsafe_code)]

use clap::ValueEnum;
use serde::Serialize;
use wasmos_kernel::vfs::BaseImage;
use wasmos_vm::{Console, ConsoleInput, ConsoleOutput, NetPolicy, NetworkConfig, OsConfig, OsOutcome};

/// Supported benchmark workloads matching `SUB-2761`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadKind {
    IdleShell,
    ShellPipeline,
    PythonJson,
    NodeVersion,
    NodeScript,
}

impl WorkloadKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IdleShell => "idle_shell",
            Self::ShellPipeline => "shell_pipeline",
            Self::PythonJson => "python_json",
            Self::NodeVersion => "node_version",
            Self::NodeScript => "node_script",
        }
    }

    pub const fn is_idle(self) -> bool {
        matches!(self, Self::IdleShell)
    }

    pub fn argv(self) -> Vec<String> {
        match self {
            Self::IdleShell => vec![
                "/bin/sh".into(),
                "-c".into(),
                "printf 'READY\\n'; read line; printf 'BYE:%s\\n' \"$line\"".into(),
            ],
            Self::ShellPipeline => vec![
                "/bin/sh".into(),
                "-c".into(),
                "printf 'alpha\\nbeta\\ngamma\\nalpha\\ndelta\\nbeta\\n' | sort | uniq | wc -l"
                    .into(),
            ],
            Self::PythonJson => vec![
                "/usr/bin/python3".into(),
                "-c".into(),
                "import json; d = json.loads('{\"items\":[1,2,3,4,5,6,7,8],\"tag\":\"wasmos\"}'); \
                 print(json.dumps({'count': len(d['items']), 'sum': sum(d['items']), \
                 'tag': d['tag'].upper()}, sort_keys=True))"
                    .into(),
            ],
            Self::NodeVersion => vec!["/usr/bin/node".into(), "--version".into()],
            Self::NodeScript => vec![
                "/usr/bin/node".into(),
                "-e".into(),
                "const d = JSON.parse('{\"items\":[1,2,3,4,5,6,7,8],\"tag\":\"wasmos\"}'); \
                 console.log(JSON.stringify({count: d.items.length, \
                 sum: d.items.reduce((a,b)=>a+b,0), tag: d.tag.toUpperCase()}))"
                    .into(),
            ],
        }
    }

    pub const fn default_memory_mb(self) -> u64 {
        match self {
            Self::IdleShell | Self::ShellPipeline => 32,
            Self::PythonJson => 64,
            Self::NodeVersion | Self::NodeScript => 256,
        }
    }

    /// Marker bytes waited on for interactive idle workloads before entering the idle window.
    pub const fn idle_ready_marker(self) -> &'static [u8] {
        b"READY\n"
    }

    /// Payload written to wake an idle workload after the idle measurement window.
    pub const fn idle_wake_input(self) -> &'static [u8] {
        b"ok\n"
    }

    /// Validates both exit status and stdout content for this workload.
    pub fn validate(self, outcome: &OsOutcome, stdout: &[u8], stderr: &[u8]) -> Result<(), String> {
        if *outcome != OsOutcome::Exited(0) {
            let err_tail = String::from_utf8_lossy(stderr);
            return Err(format!("unexpected outcome {outcome:?} (stderr: {})", err_tail.trim()));
        }
        let text = String::from_utf8_lossy(stdout);
        let ok = match self {
            Self::IdleShell => text.as_ref() == "READY\nBYE:ok\n",
            Self::ShellPipeline => text.trim() == "4",
            Self::PythonJson => text.trim() == "{\"count\": 8, \"sum\": 36, \"tag\": \"WASMOS\"}",
            Self::NodeVersion => {
                let t = text.trim();
                t.starts_with('v') && t.contains('.') && t.len() >= 4
            }
            Self::NodeScript => text.trim() == "{\"count\":8,\"sum\":36,\"tag\":\"WASMOS\"}",
        };
        if ok {
            Ok(())
        } else {
            Err(format!("unexpected stdout: {:?}", text.trim()))
        }
    }
}

/// Builds an isolated [`OsConfig`] from a prepared `BaseImage` and explicit resource bounds.
pub fn build_os_config(
    workload: WorkloadKind,
    base_image: &BaseImage,
    vcpus: usize,
    memory_max: u64,
    input: Option<ConsoleInput>,
    stdout: ConsoleOutput,
) -> OsConfig {
    let mut env = base_image.env.clone();
    if !env.iter().any(|kv| kv.starts_with("PATH=")) {
        env.push("PATH=/usr/local/bin:/usr/bin:/bin".into());
    }
    let cwd = if base_image.workdir.is_empty() {
        "/".to_string()
    } else {
        base_image.workdir.clone()
    };
    OsConfig {
        rootfs: base_image.clone(),
        argv: workload.argv(),
        env,
        cwd,
        vcpus,
        memory_max,
        net: NetworkConfig {
            policy: NetPolicy::deny_all(),
            ..NetworkConfig::default()
        },
        console: Console {
            input,
            stdout: Some(stdout),
            ..Console::default()
        },
        ..OsConfig::default()
    }
}
