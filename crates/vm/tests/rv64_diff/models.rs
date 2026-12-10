//! Execution drivers for `wasmos_rv64::run`, `wasmos_rv64::run_cached`, `wasmos-rv64-aot`
//! in a WasmOS `Os`, Sail (`sail_riscv_sim`), and Spike (`riscv-isa-sim`), plus bit-for-bit
//! signature comparison.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use wasmos_rv64::{run, run_cached, Bus, BusFault, Cpu, DecodeCache, Event};
use wasmos_kernel::vfs::BaseImage;
use wasmos_vm::{Host, OsConfig};

use super::elf::{htif_elf, BuiltImage};
use super::gen::Batch;
use super::state::{slot_name, SIG_WORDS};

struct FlatRam {
    base: u64,
    bytes: Vec<u8>,
}

impl FlatRam {
    fn from_image(img: &BuiltImage) -> Self {
        let size = (img.mem_end - img.text_addr) as usize;
        let mut ram = Self { base: img.text_addr, bytes: vec![0; size] };
        ram.store(img.text_addr, &img.text_bytes)
            .unwrap_or_else(|f| panic!("load text at {:#x}", f.addr));
        ram.store(img.data_addr, &img.data_bytes)
            .unwrap_or_else(|f| panic!("load data at {:#x}", f.addr));
        ram
    }

    fn span(&self, addr: u64, len: usize) -> Result<std::ops::Range<usize>, BusFault> {
        let start = addr.checked_sub(self.base).ok_or(BusFault { addr })? as usize;
        match start.checked_add(len) {
            Some(end) if end <= self.bytes.len() => Ok(start..end),
            _ => Err(BusFault { addr }),
        }
    }
}

impl Bus for FlatRam {
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        self.load(addr, buf)
    }

    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        let span = self.span(addr, buf.len())?;
        buf.copy_from_slice(&self.bytes[span]);
        Ok(())
    }

    fn store(&mut self, addr: u64, bytes: &[u8]) -> Result<(), BusFault> {
        let span = self.span(addr, bytes.len())?;
        self.bytes[span].copy_from_slice(bytes);
        Ok(())
    }

    fn compare_exchange(&mut self, addr: u64, old: &mut [u8], new: &[u8]) -> Result<bool, BusFault> {
        if !addr.is_multiple_of(new.len() as u64) {
            return Err(BusFault { addr });
        }
        let span = self.span(addr, new.len())?;
        let held = &mut self.bytes[span];
        if held == old {
            held.copy_from_slice(new);
            Ok(true)
        } else {
            old.copy_from_slice(held);
            Ok(false)
        }
    }

    fn time(&mut self) -> u64 {
        0
    }
}

fn words_from_le_bytes(bytes: &[u8], label: &str, expected_words: usize) -> Vec<u64> {
    assert_eq!(
        bytes.len(),
        expected_words * 8,
        "{label}: expected {} signature bytes, got {}",
        expected_words * 8,
        bytes.len()
    );
    bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|&c| u64::from_le_bytes(c))
        .collect()
}

/// Runs `img` through `wasmos_rv64::run` or `wasmos_rv64::run_cached` in slices of `budget`.
pub fn interpret_image(img: &BuiltImage, cached: bool, budget: u64, expected_words: usize) -> Vec<u64> {
    let mut ram = FlatRam::from_image(img);
    let mut cpu = Cpu::new(img.text_addr);
    cpu.set_pc(img.text_addr);
    let mut cache = DecodeCache::new();
    let mut stdout = Vec::with_capacity(expected_words * 8);
    let max_slices = 2_000_000_u64;
    for _ in 0..max_slices {
        let ev = if cached {
            run_cached(&mut cpu, &mut ram, &mut cache, budget)
        } else {
            run(&mut cpu, &mut ram, budget)
        };
        match ev {
            Event::Budget => continue,
            Event::Ecall if cpu.x(17) == 64 => {
                let (addr, len) = (cpu.x(11), cpu.x(12) as usize);
                let span = ram
                    .span(addr, len)
                    .unwrap_or_else(|f| panic!("SYS_write fault at {:#x}", f.addr));
                stdout.extend_from_slice(&ram.bytes[span]);
                cpu.set_x(10, len as u64);
            }
            Event::Ecall if cpu.x(17) == 93 => {
                assert_eq!(cpu.x(10), 0, "interpreted batch exited with {}", cpu.x(10));
                let mode = if cached { "run_cached" } else { "run" };
                return words_from_le_bytes(&stdout, mode, expected_words);
            }
            other => {
                let mut raw = [0_u8; 4];
                let _ = ram.load(cpu.pc(), &mut raw);
                let dec = wasmos_rv64::decode::decode(&raw);
                panic!(
                    "interpreter (cached={cached}) stopped with {other:?} at pc={:#x} (inst={dec:?}, raw={raw:02x?}, sp={:#x}, s_scratch={:#x}, vtype={:#x}, vl={}) after {} insts",
                    cpu.pc(),
                    cpu.x(2),
                    cpu.x(18),
                    cpu.vregs().vtype(),
                    cpu.vregs().vl(),
                    cpu.instret()
                );
            }
        }
    }
    panic!("interpreter exceeded {max_slices} budget slices");
}

/// Translates `elf` via `wasmos-rv64-aot` and runs it as `/bin/diff` in an `Os` on `host`.
pub fn run_translated(
    host: &Arc<Host>,
    runtime: &tokio::runtime::Runtime,
    elf: &[u8],
    expected_words: usize,
) -> Vec<u64> {
    let mut rootfs = BaseImage::new();
    rootfs.insert_file("/bin/diff", 0o755, Arc::<[u8]>::from(elf));
    let config = OsConfig {
        rootfs,
        argv: vec!["/bin/diff".to_string()],
        memory_max: 128 << 20,
        ..OsConfig::default()
    };
    let out = runtime
        .block_on(async { host.create_os(config)?.run().await })
        .unwrap_or_else(|e| panic!("translated run failed: {e:?}"));
    assert!(
        out.stderr.is_empty(),
        "translated stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.exit_code, 0, "translated batch exited with {}", out.exit_code);
    words_from_le_bytes(&out.stdout, "translated", expected_words)
}

fn parse_hex_signature(path: &Path, model: &str, expected_words: usize) -> Vec<u64> {
    let raw = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("{model}: read signature {}: {e}", path.display()));
    let words: Vec<u64> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|line| {
            u64::from_str_radix(line, 16)
                .unwrap_or_else(|e| panic!("{model}: invalid hex signature line `{line}`: {e}"))
        })
        .collect();
    assert_eq!(
        words.len(),
        expected_words,
        "{model}: expected {expected_words} signature words, got {}",
        words.len()
    );
    words
}

fn temp_dir(prefix: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = env::temp_dir().join(format!("wasmos-{prefix}-{}-{id}", std::process::id()));
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {}: {e}", dir.display()));
    dir
}

pub struct ReferenceModels {
    pub sail_bin: PathBuf,
    pub sail_config: PathBuf,
    pub spike_bin: PathBuf,
}

impl ReferenceModels {
    /// Resolves `sail_riscv_sim`, its `rv64d_v128_e64.json` config, and `spike` from
    /// `SAIL_RISCV_SIM`, `SAIL_RISCV_CONFIG`, `SPIKE` or `PATH`.
    pub fn resolve() -> Self {
        let sail_bin = find_tool("SAIL_RISCV_SIM", "sail_riscv_sim");
        let sail_config = match env::var_os("SAIL_RISCV_CONFIG") {
            Some(cfg) => PathBuf::from(cfg),
            None => sail_bin
                .parent()
                .and_then(Path::parent)
                .map(|root| root.join("share/sail-riscv/config/rv64d_v128_e64.json"))
                .filter(|p| p.is_file())
                .unwrap_or_else(|| {
                    panic!(
                        "could not locate `rv64d_v128_e64.json` relative to {}; set SAIL_RISCV_CONFIG",
                        sail_bin.display()
                    )
                }),
        };
        let spike_bin = find_tool("SPIKE", "spike");
        Self { sail_bin, sail_config, spike_bin }
    }

    pub fn run_spike(&self, batch: &Batch) -> Vec<u64> {
        let dir = temp_dir("spike-diff");
        let elf_path = dir.join("batch.elf");
        let sig_path = dir.join("spike.sig");
        fs::write(&elf_path, htif_elf(batch)).unwrap_or_else(|e| panic!("write elf: {e}"));

        let out = Command::new(&self.spike_bin)
            .arg("--isa=rv64imafdcv_zicsr_zifencei_zba_zbb_zbs_zicclsm")
            .arg("--disable-dtb")
            .arg(format!("+signature={}", sig_path.display()))
            .arg("+signature-granularity=8")
            .arg(&elf_path)
            .output()
            .unwrap_or_else(|e| panic!("spawn {}: {e}", self.spike_bin.display()));
        assert!(
            out.status.success(),
            "spike failed ({}):\nstdout: {}\nstderr: {}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let words = parse_hex_signature(&sig_path, "spike", batch.expected_sig_words());
        let _ = fs::remove_dir_all(&dir);
        words
    }

    pub fn run_sail(&self, batch: &Batch) -> Vec<u64> {
        let dir = temp_dir("sail-diff");
        let elf_path = dir.join("batch.elf");
        let sig_path = dir.join("sail.sig");
        let override_path = dir.join("override.json");
        fs::write(&elf_path, htif_elf(batch)).unwrap_or_else(|e| panic!("write elf: {e}"));
        // Match Spike and WasmOS exact-address reservation matching (`lr.w` at +0 vs `sc.w` at +4).
        fs::write(
            &override_path,
            r#"{"platform":{"reservation":{"require_exact_reservation_addr":true}}}"#,
        )
        .unwrap_or_else(|e| panic!("write sail override: {e}"));

        let out = Command::new(&self.sail_bin)
            .arg("--config")
            .arg(&self.sail_config)
            .arg("--config-override")
            .arg(&override_path)
            .arg("--test-signature")
            .arg(&sig_path)
            .arg("--signature-granularity")
            .arg("8")
            .arg(&elf_path)
            .output()
            .unwrap_or_else(|e| panic!("spawn {}: {e}", self.sail_bin.display()));
        assert!(
            out.status.success(),
            "sail_riscv_sim failed ({}):\nstdout: {}\nstderr: {}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let words = parse_hex_signature(&sig_path, "sail", batch.expected_sig_words());
        let _ = fs::remove_dir_all(&dir);
        words
    }
}

fn find_tool(env_key: &str, default_name: &str) -> PathBuf {
    if let Some(val) = env::var_os(env_key) {
        let path = PathBuf::from(val);
        assert!(path.is_file(), "{env_key}={} does not exist", path.display());
        return path;
    }
    let path_var = env::var_os("PATH").unwrap_or_default();
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(default_name);
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!("`{default_name}` not found on PATH and `{env_key}` is not set");
}

pub fn diff_signatures(
    batch: &Batch,
    lhs_name: &str,
    lhs: &[u64],
    rhs_name: &str,
    rhs: &[u64],
) -> Option<String> {
    if lhs.len() != rhs.len() {
        return Some(format!(
            "{}: signature length mismatch ({} != {})",
            batch.name,
            lhs.len(),
            rhs.len()
        ));
    }
    let mut diffs = Vec::new();
    for (idx, (&a, &b)) in lhs.iter().zip(rhs.iter()).enumerate() {
        if a != b {
            let prog_idx = idx / SIG_WORDS;
            let slot = idx % SIG_WORDS;
            let prog = &batch.programs[prog_idx];
            diffs.push(format!(
                "  prog #{prog_idx} ({:?}, seed={:#x}) {}: {lhs_name}={a:#018x} != {rhs_name}={b:#018x}",
                prog.profile,
                prog.seed,
                slot_name(slot)
            ));
        }
    }
    if diffs.is_empty() {
        None
    } else {
        Some(format!(
            "{}: {} of {} signature words differ between {lhs_name} and {rhs_name} (first 20):\n{}",
            batch.name,
            diffs.len(),
            lhs.len(),
            diffs.into_iter().take(20).collect::<Vec<_>>().join("\n")
        ))
    }
}

pub fn assert_signatures_match(
    batch: &Batch,
    lhs_name: &str,
    lhs: &[u64],
    rhs_name: &str,
    rhs: &[u64],
) {
    if let Some(report) = diff_signatures(batch, lhs_name, lhs, rhs_name, rhs) {
        panic!("{report}");
    }
}
