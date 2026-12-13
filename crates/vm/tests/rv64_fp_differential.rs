//! Floating point means the same interpreted and translated (`arch-plan.md` M4-03, `docs/arch.md`
//! §8.4): one program executes every F and D instruction on a table of operands, NaNs of every
//! kind included, once through the interpreter (`wasmos-rv64`) and once translated and run
//! under the kernel, and the two outputs are compared bit for bit. CI runs this on every host
//! a release is built for, so translated code also gives the same bits on each of them; the
//! NaN of `0.0 / 0.0`, which differs between x86-64 and arm64 hardware, is checked by value.

// A failed step in a test should stop it with a message; offsets are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

mod rv64_fp;

use rv64_fp::{cases, elf, operands, output_addr, output_len, program, DATA, TEXT};
use wasmos_rv64::{run, Bus, BusFault, Cpu, Event};
use std::sync::Arc;

use wasmos_kernel::vfs::BaseImage;
use wasmos_vm::{Host, HostConfig, OsConfig};

/// The image's memory, all of it readable, writable and executable.
struct Ram {
    base: u64,
    bytes: Vec<u8>,
}

impl Ram {
    fn span(&self, addr: u64, len: usize) -> Result<std::ops::Range<usize>, BusFault> {
        let start = addr.checked_sub(self.base).ok_or(BusFault { addr })? as usize;
        match start.checked_add(len) {
            Some(end) if end <= self.bytes.len() => Ok(start..end),
            _ => Err(BusFault { addr }),
        }
    }
}

impl Bus for Ram {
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

/// Runs `code` and the table through the interpreter, with `write` and `exit` done here, and
/// returns what it wrote.
fn interpret(code: &[u32], table: &[u8], records: usize) -> Vec<u8> {
    let end = output_addr(records) + output_len(records) as u64;
    let mut ram = Ram { base: TEXT, bytes: vec![0; (end - TEXT) as usize] };
    let text: Vec<u8> = code.iter().flat_map(|w| w.to_le_bytes()).collect();
    ram.store(TEXT, &text).unwrap_or_else(|f| panic!("load text at {:#x}", f.addr));
    ram.store(DATA, table).unwrap_or_else(|f| panic!("load table at {:#x}", f.addr));
    let mut cpu = Cpu::new(TEXT);
    cpu.set_pc(TEXT);
    let mut stdout = Vec::new();
    loop {
        match run(&mut cpu, &mut ram, u64::MAX) {
            Event::Ecall if cpu.x(17) == 64 => {
                let (addr, len) = (cpu.x(11), cpu.x(12) as usize);
                let span = ram.span(addr, len).unwrap_or_else(|f| panic!("write from {:#x}", f.addr));
                stdout.extend_from_slice(&ram.bytes[span]);
                cpu.set_x(10, len as u64);
            }
            Event::Ecall if cpu.x(17) == 93 => {
                assert_eq!(cpu.x(10), 0, "the interpreted program failed");
                return stdout;
            }
            other => panic!("interpreter stopped with {other:?} at {:#x}", cpu.pc()),
        }
    }
}

/// Translates the image and runs it under the kernel; returns its stdout.
fn translate_and_run(image: &[u8]) -> Vec<u8> {
    let host = Arc::new(
        Host::new(HostConfig::default()).unwrap_or_else(|e| panic!("create host: {e:?}")),
    );
    let mut rootfs = BaseImage::new();
    rootfs.insert_file("/bin/fp", 0o755, image.to_vec());
    let config = OsConfig {
        rootfs,
        argv: vec!["/bin/fp".to_string()],
        memory_max: 256 << 20,
        ..OsConfig::default()
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap_or_else(|e| panic!("create runtime: {e}"));
    let out = runtime
        .block_on(async { host.create_os(config)?.run().await })
        .unwrap_or_else(|e| panic!("run: {e:?}"));
    assert!(out.stderr.is_empty(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.exit_code, 0, "the translated program failed");
    out.stdout
}

fn slot(output: &[u8], index: usize) -> u64 {
    let at = index * 8;
    u64::from_le_bytes(output[at..at + 8].try_into().unwrap_or_default())
}

#[test]
fn floating_point_is_the_same_interpreted_and_translated() {
    let (table, records) = operands::table();
    let code = program(records);
    let interpreted = interpret(&code, &table, records);
    let translated = translate_and_run(&elf(&code, &table, records));
    let cases = cases();
    assert_eq!(interpreted.len(), output_len(records));
    assert_eq!(translated.len(), interpreted.len(), "the translated program wrote a different amount");

    let mut differences = Vec::new();
    for index in 0..interpreted.len() / 8 {
        let (want, got) = (slot(&interpreted, index), slot(&translated, index));
        if want != got {
            let (record, case) = (index / cases.len(), &cases[index % cases.len()]);
            let operands: Vec<String> = (0..7)
                .map(|i| format!("{:#x}", u64::from_le_bytes(table[record * 56 + i * 8..][..8].try_into().unwrap_or_default())))
                .collect();
            differences.push(format!("{}: interpreted {want:#x}, translated {got:#x}, record {record} {operands:?}", case.name));
        }
    }
    assert!(
        differences.is_empty(),
        "{} of {} results differ, the first:\n{}",
        differences.len(),
        interpreted.len() / 8,
        differences.iter().take(20).cloned().collect::<Vec<_>>().join("\n")
    );

    // Record 0 divides zero by zero in both precisions, and record `3 n` takes the square
    // root of -1: the canonical NaN, on every host.
    let n = (1..).find(|n| n * n >= records).unwrap_or(0);
    let named = |name: &str| cases.iter().position(|c| c.name == name).unwrap_or_else(|| panic!("no case {name}"));
    assert_eq!(slot(&translated, named("fdiv.d")), 0x7ff8_0000_0000_0000);
    assert_eq!(slot(&translated, named("fdiv.s")), 0xffff_ffff_7fc0_0000);
    assert_eq!(slot(&translated, named("fsqrt.d") + cases.len() * 3 * n), 0x7ff8_0000_0000_0000, "sqrt(-1)");
}
