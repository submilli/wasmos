/** End-to-end Node.js test suite for `@submilli/wasmos` (embedded FFI) and `@submilli/wasmos-client` (daemon UDS).
 *
 *  Designed to run from a clean isolated `npm install` directory outside the repository
 *  (via `WASMOS_TEST_BUSYBOX_WASM` and optional `WASMOS_TEST_BIN`).
 */

import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import * as zlib from "node:zlib";

import { DaemonHost } from "@submilli/wasmos-client";
import {
  CancelledError,
  GuestExitError,
  ImageBootError,
  ImageSpec,
  InvalidConfigError,
  MemoryAdmission,
  NetPolicy,
  OomKilledError,
  OversubscribedError,
  WasmOS,
} from "@submilli/wasmos";

const APPLETS = ["cat", "echo", "head", "nc", "sh", "sleep", "tr", "uname", "usleep", "wc"];

function locateBusyboxWasm() {
  if (process.env.WASMOS_TEST_BUSYBOX_WASM) {
    return fs.readFileSync(process.env.WASMOS_TEST_BUSYBOX_WASM);
  }
  const here = path.dirname(fileURLToPath(import.meta.url));
  const cand = path.resolve(
    here,
    "..",
    "..",
    "..",
    "crates",
    "kernel",
    "tests",
    "fixtures",
    "dyncall",
    "busybox-v2.wasm",
  );
  if (fs.existsSync(cand)) {
    return fs.readFileSync(cand);
  }
  throw new Error("Set WASMOS_TEST_BUSYBOX_WASM when running clean-install tests outside the repo");
}

function locateWasmosCli() {
  if (process.env.WASMOS_TEST_BIN && fs.existsSync(process.env.WASMOS_TEST_BIN)) {
    return process.env.WASMOS_TEST_BIN;
  }
  const here = path.dirname(fileURLToPath(import.meta.url));
  for (const prof of ["release", "debug"]) {
    const cand = path.resolve(here, "..", "..", "..", "target", prof, "wasmos");
    if (fs.existsSync(cand)) return cand;
  }
  return null;
}

/** Minimal POSIX ustar builder (zero external dependencies) for `.tar.gz` image archive tests. */
function writeTarHeader(name, size, mode, typeflag, linkname = "") {
  const hdr = Buffer.alloc(512, 0);
  hdr.write(name, 0, 100, "utf8");
  hdr.write(mode.toString(8).padStart(7, "0") + "\0", 100, 8, "ascii");
  hdr.write("0000000\0", 108, 8, "ascii");
  hdr.write("0000000\0", 116, 8, "ascii");
  hdr.write(size.toString(8).padStart(11, "0") + "\0", 124, 12, "ascii");
  hdr.write("14632100000\0", 136, 12, "ascii");
  hdr.fill(0x20, 148, 156);
  hdr[156] = typeflag.charCodeAt(0);
  if (linkname) {
    hdr.write(linkname, 157, 100, "utf8");
  }
  hdr.write("ustar\0", 257, 6, "ascii");
  hdr.write("00", 263, 2, "ascii");
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += hdr[i];
  hdr.write(sum.toString(8).padStart(6, "0") + "\0 ", 148, 8, "ascii");
  return hdr;
}

function buildBusyboxTarGz(busyboxBytes, destDir) {
  const blocks = [];
  blocks.push(writeTarHeader("bin/busybox", busyboxBytes.length, 0o755, "0"));
  blocks.push(busyboxBytes);
  const rem = busyboxBytes.length % 512;
  if (rem !== 0) {
    blocks.push(Buffer.alloc(512 - rem, 0));
  }
  for (const applet of APPLETS) {
    blocks.push(writeTarHeader(`bin/${applet}`, 0, 0o777, "2", "/bin/busybox"));
  }
  blocks.push(Buffer.alloc(1024, 0));
  const gz = zlib.gzipSync(Buffer.concat(blocks));
  const outPath = path.join(destDir, "busybox-rootfs.tar.gz");
  fs.writeFileSync(outPath, gz);
  return outPath;
}

async function exerciseCommonWorkflow(host, archivePath, workDir) {
  const image = await host.prepareImage(archivePath);
  try {
    // Verify JS event loop continues ticking while 6 concurrent OSes execute.
    let ticks = 0;
    const ticker = setInterval(() => {
      ticks += 1;
    }, 10);

    try {
      await Promise.all(
        Array.from({ length: 6 }, async (_, idx) => {
          const res = await host.run({
            image,
            argv: [
              "/bin/sh",
              "-c",
              `echo worker-${idx} > /tmp/local_only && usleep 40000 && cat /in/data.txt | tr a-z A-Z && echo $GREETING >&2`,
            ],
            env: { PATH: "/bin", GREETING: `hi-${idx}` },
            files: { "/in/data.txt": `payload-${idx}\n` },
            memoryMax: 64 * 1024 * 1024,
            net: NetPolicy.denyAll(),
          });
          assert.equal(res.ok, true);
          assert.equal(res.exitCode, 0);
          assert.equal(res.stdoutText, `PAYLOAD-${idx}\n`);
          assert.equal(res.stderrText, `hi-${idx}\n`);
        }),
      );
    } finally {
      clearInterval(ticker);
    }
    assert.ok(ticks > 0, "Node.js event loop must proceed concurrently with OS runs");

    // Filesystem isolation across OSes sharing the same PreparedImage.
    const iso = await host.run({
      image,
      argv: ["/bin/sh", "-c", "test ! -e /tmp/local_only && echo clean"],
      env: { PATH: "/bin" },
      memoryMax: 64 * 1024 * 1024,
    });
    assert.equal(iso.stdoutText, "clean\n");

    // Read-only bind mount.
    fs.writeFileSync(path.join(workDir, "host_note.txt"), "from-host\n", "utf8");
    const mntRes = await host.run({
      image,
      argv: [
        "/bin/sh",
        "-c",
        "cat /mnt/host_note.txt && (echo x > /mnt/ro_fail 2>/dev/null || echo ro_ok)",
      ],
      env: { PATH: "/bin" },
      mounts: [{ hostPath: workDir, guestPath: "/mnt", readOnly: true }],
      memoryMax: 64 * 1024 * 1024,
    });
    assert.equal(mntRes.stdoutText, "from-host\nro_ok\n");

    // Distinguish non-zero guest exit vs resource limits vs host faults.
    const guestFail = await host.run({
      image,
      argv: ["/bin/sh", "-c", "echo bad >&2; exit 42"],
      env: { PATH: "/bin" },
      memoryMax: 64 * 1024 * 1024,
    });
    assert.equal(guestFail.ok, false);
    assert.equal(guestFail.isGuestExit, true);
    assert.equal(guestFail.isResourceLimit, false);
    assert.equal(guestFail.isHostFault, false);
    assert.equal(guestFail.exitCode, 42);
    assert.throws(() => guestFail.check({ checkExitCode: true }), GuestExitError);

    // Denied network access.
    const netDenied = await host.run({
      image,
      argv: ["/bin/sh", "-c", "nc -w 1 1.1.1.1 80 >/dev/null 2>&1"],
      env: { PATH: "/bin" },
      net: NetPolicy.denyAll(),
      memoryMax: 64 * 1024 * 1024,
    });
    assert.notEqual(netDenied.exitCode, 0);

    // Runtime OOM limit (`OomKilledError`).
    const oomRes = await host.run({
      image,
      argv: ["/bin/sh", "-c", 'x=aaaaaaaaaaaaaaaa; while true; do x="$x$x"; done'],
      env: { PATH: "/bin" },
      memoryMax: 24 * 1024 * 1024,
    });
    assert.equal(oomRes.isResourceLimit, true);
    assert.equal(oomRes.outcome.kind, "oom_killed");
    assert.equal(oomRes.exitCode, 137);
    assert.throws(() => oomRes.check(), OomKilledError);

    // Timeout & AbortController cancellation reclaim resources cleanly.
    await assert.rejects(
      () =>
        host.run({
          image,
          argv: ["/bin/sh", "-c", "sleep 30"],
          env: { PATH: "/bin" },
          memoryMax: 64 * 1024 * 1024,
          timeoutMs: 120,
        }),
      CancelledError,
    );

    const ac = new AbortController();
    setTimeout(() => ac.abort(), 80);
    await assert.rejects(
      () =>
        host.run({
          image,
          argv: ["/bin/sh", "-c", "while true; do :; done"],
          env: { PATH: "/bin" },
          memoryMax: 64 * 1024 * 1024,
          signal: ac.signal,
        }),
      CancelledError,
    );

    // Interactive streaming OS lifecycle (`createOs` -> `start` -> `writeStdin` -> `stdoutChunks` -> `wait`).
    const osInst = await host.createOs({
      image,
      argv: ["/bin/sh", "-c", "tr a-z A-Z"],
      env: { PATH: "/bin" },
      openStdin: true,
      streamOutput: true,
      memoryMax: 64 * 1024 * 1024,
    });
    try {
      await osInst.start();
      await osInst.writeStdin("hello ts stream\n");
      await osInst.closeStdin();
      const chunks = [];
      for await (const chunk of osInst.stdoutChunks()) {
        chunks.push(Buffer.from(chunk));
      }
      const waited = await osInst.wait();
      assert.equal(waited.exitCode, 0);
      assert.equal(Buffer.concat(chunks).toString("utf8"), "HELLO TS STREAM\n");
    } finally {
      await osInst.close();
    }
  } finally {
    await image.close();
  }
}

test("embedded mode (default): image reuse, concurrent OSes, limits, cancellation, reclamation", async () => {
  const bb = locateBusyboxWasm();
  const tmpDir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "wasmos-ts-sdk-")));
  try {
    const archive = buildBusyboxTarGz(bb, tmpDir);
    const workDir = path.join(tmpDir, "work");
    fs.mkdirSync(workDir, { recursive: true });

    const host = await WasmOS.connect({
      storeDir: path.join(tmpDir, "store"),
      noCache: true,
      workers: 4,
      memoryAdmission: MemoryAdmission.bytes(480 * 1024 * 1024),
    });
    try {
      assert.equal(host.mode, "embedded");
      await exerciseCommonWorkflow(host, archive, workDir);

      const spec = ImageSpec.fromFiles(
        { "/bin/busybox": { data: bb, mode: 0o755 } },
        {
          symlinks: APPLETS.map((a) => [`/bin/${a}`, "/bin/busybox"]),
          env: { PATH: "/bin" },
        },
      );
      const img2 = await host.prepareImage(spec);
      try {
        await assert.rejects(
          () =>
            host.run({
              image: img2,
              argv: ["/bin/sh", "-c", "true"],
              memoryMax: 600 * 1024 * 1024,
            }),
          OversubscribedError,
        );
        await assert.rejects(
          () =>
            host.run({
              image: img2,
              argv: ["/bin/sh"],
              vcpus: 0,
              memoryMax: 64 * 1024 * 1024,
            }),
          InvalidConfigError,
        );
        await assert.rejects(
          () =>
            host.run({
              image: img2,
              argv: ["/bin/does-not-exist"],
              memoryMax: 64 * 1024 * 1024,
            }),
          ImageBootError,
        );
      } finally {
        await img2.close();
      }

      const info = await host.info();
      assert.equal(info.admittedMemory, 0);
      assert.equal(info.osCount, 0);
      assert.equal(info.liveAddressSpaces, 0);
      assert.equal(info.moduleCacheEntries, 1);
      assert.ok(info.moduleCacheHits >= 8);
    } finally {
      await host.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("daemon client mode (@submilli/wasmos-client): Unix socket parity", async (t) => {
  if (process.platform === "win32") {
    t.skip("Unix socket daemon is Unix-only");
    return;
  }
  const cli = locateWasmosCli();
  if (!cli) {
    t.skip("wasmos CLI binary not available");
    return;
  }
  const bb = locateBusyboxWasm();
  const tmpDir = fs.mkdtempSync("/tmp/wd-ts-");
  try {
    const archive = buildBusyboxTarGz(bb, tmpDir);
    const workDir = path.join(tmpDir, "work");
    const rtDir = path.join(tmpDir, "rt");
    fs.mkdirSync(workDir, { recursive: true });
    fs.mkdirSync(rtDir, { recursive: true });
    const sock = path.join(rtDir, "d.sock");

    let daemonHost;
    try {
      daemonHost = await DaemonHost.connect({
        socketPath: sock,
        storeDir: path.join(tmpDir, "store"),
        noCache: true,
        autoStart: true,
        wasmosBin: cli,
      });
    } catch (err) {
      if (String(err).includes("EPERM") || String(err).includes("Operation not permitted")) {
        t.skip("Unix domain socket blocked by sandbox");
        return;
      }
      throw err;
    }

    try {
      assert.equal(daemonHost.mode, "daemon");
      await exerciseCommonWorkflow(daemonHost, archive, workDir);
      const info = await daemonHost.info();
      assert.equal(info.admittedMemory, 0);
      assert.equal(info.osCount, 0);
    } finally {
      await daemonHost.shutdownDaemon();
      await daemonHost.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
