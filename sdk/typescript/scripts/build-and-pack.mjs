#!/usr/bin/env node
/** Builds `@submilli/wasmos-client`, `@submilli/wasmos`, and the active
 *  `@submilli/wasmos-<platform>-<arch>` native binary package, emitting installable `.tgz`
 *  tarballs into `--out-dir <dir>`.
 */

import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const tsRoot = path.resolve(here, "..");
const repoRoot = path.resolve(tsRoot, "..", "..");
const isWin = process.platform === "win32";

function runTool(cmd, args, opts = {}) {
  const bin = isWin ? `${cmd}.cmd` : cmd;
  execFileSync(bin, args, {
    stdio: "inherit",
    shell: isWin,
    ...opts,
  });
}

function parseFlag(flag) {
  const idx = process.argv.indexOf(flag);
  if (idx !== -1 && process.argv[idx + 1]) {
    return process.argv[idx + 1];
  }
  return undefined;
}

function parseOutDir() {
  const raw = parseFlag("--out-dir");
  return raw ? path.resolve(raw) : path.join(tsRoot, "dist-pkgs");
}

function nativeLibFilename() {
  if (process.platform === "darwin") return "libwasmos.dylib";
  if (process.platform === "win32") return "wasmos.dll";
  return "libwasmos.so";
}

function locateNativeLib() {
  const libName = nativeLibFilename();
  const candidates = [
    process.env.WASMOS_STAGE_FFI_LIB,
    process.env.WASMOS_FFI_LIB,
    path.join(repoRoot, "target", "release", libName),
    path.join(repoRoot, "target", "debug", libName),
  ].filter(Boolean);
  for (const c of candidates) {
    if (fs.existsSync(c) && fs.statSync(c).isFile()) {
      return c;
    }
  }
  throw new Error(
    `Cannot pack TypeScript SDK without ${libName} (run \`cargo build --release -p wasmos-ffi\` first).`,
  );
}

function stagePackageCopy(srcDir, dstDir, mutatePkgJson) {
  fs.mkdirSync(dstDir, { recursive: true });
  for (const rel of ["dist", "README.md"]) {
    const from = path.join(srcDir, rel);
    if (fs.existsSync(from)) {
      fs.cpSync(from, path.join(dstDir, rel), { recursive: true });
    }
  }
  const pkg = JSON.parse(fs.readFileSync(path.join(srcDir, "package.json"), "utf8"));
  mutatePkgJson(pkg);
  fs.writeFileSync(path.join(dstDir, "package.json"), JSON.stringify(pkg, null, 2) + "\n");
}

const outDir = parseOutDir();
fs.mkdirSync(outDir, { recursive: true });

const clientDir = path.join(tsRoot, "client");
const wasmosDir = path.join(tsRoot, "wasmos");

runTool("tsc", ["-p", path.join(clientDir, "tsconfig.json")]);
runTool("tsc", ["-p", path.join(wasmosDir, "tsconfig.json")]);

// Ensure in-tree `node sdk/typescript/examples/*.mjs` resolves `@submilli/wasmos-client`.
try {
  fs.rmSync(path.join(wasmosDir, "node_modules", "@wasmos"), { recursive: true, force: true });
} catch {}
const inTreeScope = path.join(wasmosDir, "node_modules", "@submilli");
fs.mkdirSync(inTreeScope, { recursive: true });
const inTreeLink = path.join(inTreeScope, "wasmos-client");
try {
  fs.rmSync(inTreeLink, { recursive: true, force: true });
} catch {}
fs.symlinkSync(clientDir, inTreeLink, isWin ? "junction" : "dir");

const platKey = `${process.platform}-${process.arch}`;
const libName = nativeLibFilename();
const libSrc = locateNativeLib();
const basePkgJson = JSON.parse(fs.readFileSync(path.join(wasmosDir, "package.json"), "utf8"));
const version = parseFlag("--version") ?? process.env.WASMOS_NPM_VERSION ?? basePkgJson.version;

const stageBase = fs.mkdtempSync(path.join(os.tmpdir(), "wasmos-npm-stage-"));
try {
  const stagedClientDir = path.join(stageBase, "client");
  stagePackageCopy(clientDir, stagedClientDir, (pkg) => {
    pkg.version = version;
  });

  const stagedWasmosDir = path.join(stageBase, "wasmos");
  stagePackageCopy(wasmosDir, stagedWasmosDir, (pkg) => {
    pkg.version = version;
    if (pkg.dependencies?.["@submilli/wasmos-client"]) {
      pkg.dependencies["@submilli/wasmos-client"] = version;
    }
    if (pkg.optionalDependencies) {
      for (const k of Object.keys(pkg.optionalDependencies)) {
        pkg.optionalDependencies[k] = version;
      }
    }
  });

  const platPkgDir = path.join(stageBase, platKey);
  fs.mkdirSync(platPkgDir, { recursive: true });
  fs.writeFileSync(
    path.join(platPkgDir, "package.json"),
    JSON.stringify(
      {
        name: `@submilli/wasmos-${platKey}`,
        version,
        description: `Prebuilt libwasmos native library for ${platKey}`,
        license: "Apache-2.0",
        os: [process.platform],
        cpu: [process.arch],
        main: libName,
        files: [libName],
        repository: {
          type: "git",
          url: "git+https://github.com/submilli/wasmos.git",
          directory: "sdk/typescript/wasmos",
        },
        publishConfig: {
          access: "public",
        },
      },
      null,
      2,
    ) + "\n",
  );
  fs.copyFileSync(libSrc, path.join(platPkgDir, libName));

  const npmCache = path.join(stageBase, "npm-cache");
  for (const dir of [stagedClientDir, platPkgDir, stagedWasmosDir]) {
    runTool("npm", ["pack", "--cache", npmCache, "--pack-destination", outDir], { cwd: dir });
  }
} finally {
  fs.rmSync(stageBase, { recursive: true, force: true });
}
