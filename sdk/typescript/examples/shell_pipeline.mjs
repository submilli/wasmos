#!/usr/bin/env node
/** End-to-end example: Concurrent POSIX shell pipelines sharing one embedded WasmOS Host & image. */

import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import {
  CancelledError,
  ImageSpec,
  MemoryAdmission,
  NetPolicy,
  WasmOS,
} from "../wasmos/dist/index.js";

const APPLETS = ["cat", "echo", "grep", "sed", "sh", "sleep", "sort", "tr", "uniq", "wc"];

function defaultImageSource() {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const repoBb = path.resolve(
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
  if (fs.existsSync(repoBb)) {
    return ImageSpec.fromFiles(
      { "/bin/busybox": { data: fs.readFileSync(repoBb), mode: 0o755 } },
      {
        symlinks: APPLETS.map((a) => [`/bin/${a}`, "/bin/busybox"]),
        env: { PATH: "/bin" },
      },
    );
  }
  return "ghcr.io/wasmos-pkgs/wasmos:v2";
}

const imageArgIdx = process.argv.indexOf("--image");
const source =
  imageArgIdx !== -1 && process.argv[imageArgIdx + 1]
    ? process.argv[imageArgIdx + 1]
    : defaultImageSource();

const modeIdx = process.argv.indexOf("--mode");
const mode = modeIdx !== -1 && process.argv[modeIdx + 1] ? process.argv[modeIdx + 1] : "embedded";

const host = await WasmOS.connect({
  mode,
  memoryAdmission: MemoryAdmission.hostShare(80),
});

try {
  const image = await host.prepareImage(source);
  try {
    const batches = {
      "auth-service": "info login ok\nerror bad token\nerror bad token\ninfo logout\n",
      "billing-api": "error card declined\ninfo invoice sent\nerror timeout\n",
      "edge-proxy": "info 200 GET /\nerror 502 upstream\nerror 502 upstream\n",
    };

    const summaries = await Promise.all(
      Object.entries(batches).map(async ([service, logText]) => {
        const res = await host.run({
          image,
          argv: [
            "/bin/sh",
            "-c",
            "cat /in/app.log | grep '^error ' | tr 'a-z' 'A-Z' | sort | uniq -c",
          ],
          env: { PATH: "/usr/bin:/bin", SERVICE_NAME: service },
          files: { "/in/app.log": logText },
          memoryMax: 64 * 1024 * 1024,
          net: NetPolicy.denyAll(),
          timeoutMs: 5_000,
        });
        res.check({ checkExitCode: true });
        return [service, res.stdoutText.trim()];
      }),
    );

    for (const [svc, summary] of summaries) {
      console.log(`[${svc}]\n  ${summary}`);
    }

    try {
      await host.run({
        image,
        argv: ["/bin/sh", "-c", "sleep 10"],
        env: { PATH: "/usr/bin:/bin" },
        memoryMax: 64 * 1024 * 1024,
        signal: AbortSignal.timeout(100),
      });
    } catch (err) {
      if (err instanceof CancelledError) {
        const info = await host.info();
        console.log(`[cancelled cleanly] ${err.message} (admittedMemory=${info.admittedMemory})`);
      } else {
        throw err;
      }
    }
  } finally {
    await image.close();
  }
} finally {
  await host.close();
}
