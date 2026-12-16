#!/usr/bin/env node
/** End-to-end example: Execute untrusted guest Node.js scripts inside isolated WasmOS instances. */

import {
  MemoryAdmission,
  NetPolicy,
  OomKilledError,
  WasmOS,
} from "../wasmos/dist/index.js";

const GUEST_SCRIPT = `
import fs from "node:fs";

const items = JSON.parse(fs.readFileSync("/work/input.json", "utf8"));
const scale = Number(process.env.SCALE_FACTOR ?? "1");
const totals = Object.fromEntries(
  items.map((row) => [row.name, row.values.reduce((a, b) => a + b, 0) * scale]),
);
console.log(JSON.stringify({ pid: process.pid, totals }));
console.error(\`processed \${items.length} records\`);
`;

const imgIdx = process.argv.indexOf("--image");
const imageRef =
  imgIdx !== -1 && process.argv[imgIdx + 1]
    ? process.argv[imgIdx + 1]
    : "ghcr.io/wasmos-pkgs/wasmos-node:v2-26";

const modeIdx = process.argv.indexOf("--mode");
const mode = modeIdx !== -1 && process.argv[modeIdx + 1] ? process.argv[modeIdx + 1] : "embedded";

const host = await WasmOS.connect({
  mode,
  memoryAdmission: MemoryAdmission.hostShare(80),
});

try {
  const nodeImage = await host.prepareImage(imageRef);
  try {
    const payload = [
      { name: "alpha", values: [3, 5, 7] },
      { name: "beta", values: [10, 20] },
    ];
    const res = await host.run({
      image: nodeImage,
      init: true,
      argv: ["/usr/bin/node", "/work/job.mjs"],
      env: { SCALE_FACTOR: "3" },
      files: {
        "/work/job.mjs": GUEST_SCRIPT,
        "/work/input.json": JSON.stringify(payload),
      },
      memoryMax: 4 * 1024 * 1024 * 1024,
      net: NetPolicy.denyAll(),
      timeoutMs: 60_000,
    });
    try {
      res.check({ checkExitCode: true });
    } catch (err) {
      if (err instanceof OomKilledError) {
        console.error("Guest exceeded memory limit:", err.message);
        process.exitCode = 1;
      } else {
        throw err;
      }
    }
    console.log("Guest stdout:", res.stdoutText.trim());
    console.log("Guest stderr:", res.stderrText.trim());
  } finally {
    await nodeImage.close();
  }
} finally {
  await host.close();
}
