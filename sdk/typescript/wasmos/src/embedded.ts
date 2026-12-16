/** In-process embedded `EmbeddedHost`, `EmbeddedPreparedImage`, and `EmbeddedOs` over `libwasmos`. */

import * as fs from "node:fs";
import * as path from "node:path";

import {
  type HostBackend,
  type HostInfo,
  ImageSpec,
  InvalidConfigError,
  MemoryAdmission,
  type OsConfig,
  type OsInstance,
  type OsSummary,
  type PrepareImageOptions,
  type PreparedImage,
  type PullPolicy,
  RunResult,
  type WaitOptions,
  type WinSize,
  mountToWire,
  normalizeEnv,
  normalizeInputFiles,
  parseHostInfo,
  parseOsSummary,
  parseOutcome,
  toUtf8Bytes,
  winSizeToWire,
} from "@submilli/wasmos-client";

import { FfiBridge } from "./ffi.js";

const HOST_FINALIZER = new FinalizationRegistry<{ bridge: FfiBridge; hostId: number }>(
  ({ bridge, hostId }) => {
    bridge.tryCallSyncQuiet({ op: "host_drop", host_id: hostId });
  },
);

export class EmbeddedPreparedImage implements PreparedImage {
  readonly hostId: number;
  readonly imageId: number;
  readonly reference: string | null;
  readonly entrypoint: readonly string[];
  readonly cmd: readonly string[];
  readonly env: readonly string[];
  readonly workingDir: string;
  private readonly bridge: FfiBridge;
  private closed = false;

  constructor(
    bridge: FfiBridge,
    params: {
      hostId: number;
      imageId: number;
      reference: string | null;
      entrypoint: readonly string[];
      cmd: readonly string[];
      env: readonly string[];
      workingDir: string;
    },
  ) {
    this.bridge = bridge;
    this.hostId = params.hostId;
    this.imageId = params.imageId;
    this.reference = params.reference;
    this.entrypoint = params.entrypoint;
    this.cmd = params.cmd;
    this.env = params.env;
    this.workingDir = params.workingDir;
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    this.bridge.tryCallSyncQuiet({ op: "image_close", image_id: this.imageId });
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

export class EmbeddedOs implements OsInstance {
  readonly id: number;
  summary: OsSummary;
  private readonly bridge: FfiBridge;
  private closed = false;

  constructor(bridge: FfiBridge, osId: number, summary: OsSummary) {
    this.bridge = bridge;
    this.id = osId;
    this.summary = summary;
  }

  async start(): Promise<OsSummary> {
    const { payload } = await this.bridge.callAsync({ op: "os_start", os_id: this.id });
    this.summary = parseOsSummary(payload.summary as Record<string, unknown>);
    return this.summary;
  }

  async wait(opts?: WaitOptions): Promise<RunResult> {
    const { payload, blobs } = await this.bridge.callAsync(
      { op: "os_wait", os_id: this.id },
      [],
      opts?.signal,
      opts?.timeoutMs,
    );
    return decodeRunResult(payload.result as Record<string, unknown>, blobs);
  }

  async stop(graceMs: number | null = 5_000): Promise<OsSummary> {
    const { payload } = await this.bridge.callAsync({
      op: "os_stop",
      os_id: this.id,
      grace_ms: graceMs === null ? null : Math.max(0, Math.trunc(graceMs)),
    });
    this.summary = parseOsSummary(payload.summary as Record<string, unknown>);
    return this.summary;
  }

  async kill(): Promise<void> {
    this.bridge.callSync({ op: "os_kill", os_id: this.id });
  }

  async signal(sig: number, pid?: number): Promise<boolean> {
    const { payload } = this.bridge.callSync({
      op: "os_signal",
      os_id: this.id,
      signal: sig,
      pid: pid ?? null,
    });
    return Boolean(payload.delivered);
  }

  async resize(winsize: WinSize): Promise<void> {
    this.bridge.callSync({
      op: "os_resize",
      os_id: this.id,
      winsize: winSizeToWire(winsize),
    });
  }

  async writeStdin(data: Uint8Array | string): Promise<void> {
    const bytes = toUtf8Bytes(data);
    await this.bridge.callAsync(
      { op: "os_stdin_write", os_id: this.id, blob_index: 0 },
      [bytes],
    );
  }

  async closeStdin(): Promise<void> {
    this.bridge.callSync({ op: "os_stdin_close", os_id: this.id });
  }

  async *stdoutChunks(): AsyncIterable<Uint8Array> {
    for (;;) {
      const { payload, blobs } = await this.bridge.callAsync({
        op: "os_stdout_read",
        os_id: this.id,
      });
      if (payload.eof) break;
      yield blobs[0] ?? new Uint8Array(0);
    }
  }

  async *stderrChunks(): AsyncIterable<Uint8Array> {
    for (;;) {
      const { payload, blobs } = await this.bridge.callAsync({
        op: "os_stderr_read",
        os_id: this.id,
      });
      if (payload.eof) break;
      yield blobs[0] ?? new Uint8Array(0);
    }
  }

  async stats(): Promise<Record<string, unknown>> {
    const { payload } = this.bridge.callSync({ op: "os_stats", os_id: this.id });
    return (payload.stats ?? {}) as Record<string, unknown>;
  }

  async events(sinceSeq?: number): Promise<Array<Record<string, unknown>>> {
    const { payload } = this.bridge.callSync({
      op: "os_events",
      os_id: this.id,
      since_seq: sinceSeq ?? null,
    });
    return (payload.events ?? []) as Array<Record<string, unknown>>;
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    try {
      await this.bridge.callAsync({ op: "os_stop", os_id: this.id, grace_ms: 0 });
    } catch {
      // Already ended.
    }
    this.bridge.tryCallSyncQuiet({ op: "os_close", os_id: this.id });
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

function decodeRunResult(res: Record<string, unknown>, blobs: readonly Uint8Array[]): RunResult {
  // Copy slices out of the envelope buffer so the whole envelope is not retained in memory.
  const stdout = blobs[0] ? new Uint8Array(blobs[0]) : new Uint8Array(0);
  const stderr = blobs[1] ? new Uint8Array(blobs[1]) : new Uint8Array(0);
  return new RunResult({
    osId: Number(res.os_id),
    exitCode: Number(res.exit_code),
    outcome: parseOutcome(res.outcome as Record<string, unknown>),
    stdout,
    stderr,
    mainPid: Number(res.main_pid ?? 1),
    crashes: Array.isArray(res.crashes) ? res.crashes.map(String) : [],
    mainCrash: res.main_crash ? String(res.main_crash) : null,
    forkRefusals: Array.isArray(res.fork_refusals) ? res.fork_refusals.map(String) : [],
    oomCount: Number(res.oom_count ?? 0),
  });
}

export interface EmbeddedHostOptions {
  storeDir?: string;
  cacheDir?: string;
  noCache?: boolean;
  diskCacheMaxBytes?: number;
  moduleCacheBytes?: number;
  taskSize?: number;
  workers?: number;
  fiberStackSize?: number;
  memoryAdmission?: MemoryAdmission;
  libPath?: string;
}

export class EmbeddedHost implements HostBackend {
  readonly mode = "embedded" as const;
  readonly hostId: number;
  private readonly bridge: FfiBridge;
  private closed = false;

  private constructor(bridge: FfiBridge, hostId: number) {
    this.bridge = bridge;
    this.hostId = hostId;
    HOST_FINALIZER.register(this, { bridge, hostId }, this);
  }

  static async create(opts?: EmbeddedHostOptions): Promise<EmbeddedHost> {
    const bridge = FfiBridge.load(opts?.libPath);
    const spec: Record<string, unknown> = {
      no_cache: Boolean(opts?.noCache),
      memory_admission: (opts?.memoryAdmission ?? MemoryAdmission.default()).toWire(),
    };
    if (opts?.storeDir) spec.store_dir = path.resolve(opts.storeDir);
    if (opts?.cacheDir) spec.cache_dir = path.resolve(opts.cacheDir);
    if (opts?.diskCacheMaxBytes !== undefined) spec.disk_cache_max_bytes = opts.diskCacheMaxBytes;
    if (opts?.moduleCacheBytes !== undefined) spec.module_cache_bytes = opts.moduleCacheBytes;
    if (opts?.taskSize !== undefined) spec.task_size = opts.taskSize;
    if (opts?.workers !== undefined) spec.workers = opts.workers;
    if (opts?.fiberStackSize !== undefined) spec.fiber_stack_size = opts.fiberStackSize;

    const { payload } = bridge.callSync({ op: "host_create", spec });
    const rawInfo = payload.info as Record<string, unknown>;
    return new EmbeddedHost(bridge, Number(rawInfo.host_id));
  }

  async info(): Promise<HostInfo> {
    const { payload } = this.bridge.callSync({ op: "host_info", host_id: this.hostId });
    return parseHostInfo(payload.info as Record<string, unknown>);
  }

  private coerceImageSpec(source: string | ImageSpec, pullPolicy: PullPolicy): ImageSpec {
    if (source instanceof ImageSpec) return source;
    try {
      if (fs.existsSync(source) && fs.statSync(source).isFile()) {
        return ImageSpec.fromArchive(source);
      }
    } catch {
      // Treat as OCI reference.
    }
    return ImageSpec.fromReference(source, pullPolicy);
  }

  async prepareImage(
    source: string | ImageSpec,
    opts?: PrepareImageOptions,
  ): Promise<EmbeddedPreparedImage> {
    const spec = this.coerceImageSpec(source, opts?.pullPolicy ?? "missing");
    const blobs: Uint8Array[] = [];
    let srcWire: Record<string, unknown>;

    if (spec.kind === "empty") {
      srcWire = { kind: "empty" };
    } else if (spec.kind === "archive") {
      srcWire = { kind: "archive", path: spec.archivePath };
    } else if (spec.kind === "image") {
      srcWire = {
        kind: "image",
        reference: spec.reference ?? "",
        pull_policy: spec.pullPolicy,
      };
    } else {
      const seedMeta = normalizeInputFiles(spec.files).map((f) => {
        const idx = blobs.length;
        blobs.push(f.data);
        return { guest_path: f.guestPath, blob_index: idx, mode: f.mode };
      });
      srcWire = {
        kind: "files",
        files: seedMeta,
        symlinks: spec.symlinks.map(([a, b]) => [a, b]),
        entrypoint: [...spec.entrypoint],
        cmd: [...spec.cmd],
        env: normalizeEnv(spec.env),
        working_dir: spec.workingDir,
      };
    }

    const { payload } = await this.bridge.callAsync(
      {
        op: "image_prepare",
        host_id: this.hostId,
        source: srcWire,
        precompile_entrypoint: opts?.precompileEntrypoint ?? true,
      },
      blobs,
    );
    const img = payload.image as Record<string, unknown>;
    return new EmbeddedPreparedImage(this.bridge, {
      hostId: this.hostId,
      imageId: Number(img.image_id),
      reference: img.reference ? String(img.reference) : null,
      entrypoint: Array.isArray(img.entrypoint) ? img.entrypoint.map(String) : [],
      cmd: Array.isArray(img.cmd) ? img.cmd.map(String) : [],
      env: Array.isArray(img.env) ? img.env.map(String) : [],
      workingDir: String(img.working_dir ?? "/"),
    });
  }

  private async encodeOsSpec(config: OsConfig): Promise<{
    spec: Record<string, unknown>;
    blobs: Uint8Array[];
    tempImage: EmbeddedPreparedImage | null;
  }> {
    const blobs: Uint8Array[] = [];
    let tempImage: EmbeddedPreparedImage | null = null;
    let rootfs: Record<string, unknown>;

    if (!config.image) {
      rootfs = { kind: "empty" };
    } else if (config.image instanceof EmbeddedPreparedImage) {
      rootfs = { kind: "prepared", image_id: config.image.imageId };
    } else if (config.image instanceof ImageSpec) {
      tempImage = await this.prepareImage(config.image, { precompileEntrypoint: false });
      rootfs = { kind: "prepared", image_id: tempImage.imageId };
    } else if (typeof config.image === "string") {
      rootfs = {
        kind: "image",
        reference: config.image,
        pull_policy: config.pullPolicy ?? "missing",
      };
    } else {
      throw new InvalidConfigError(
        "PreparedImage belongs to a DaemonHost and cannot be used with EmbeddedHost",
      );
    }

    const fileMeta = normalizeInputFiles(config.files).map((f) => {
      const idx = blobs.length;
      blobs.push(f.data);
      return { guest_path: f.guestPath, blob_index: idx, mode: f.mode };
    });

    let stdinBlob: number | null = null;
    if (config.stdin !== undefined) {
      stdinBlob = blobs.length;
      blobs.push(toUtf8Bytes(config.stdin));
    }

    const netCfg = config.net;
    const spec: Record<string, unknown> = {
      host_id: this.hostId,
      name: config.name ?? null,
      rootfs,
      files: fileMeta,
      symlinks: (config.symlinks ?? []).map(([a, b]) => [a, b]),
      mounts: (config.mounts ?? []).map(mountToWire),
      argv: config.argv ? [...config.argv] : [],
      entrypoint: config.entrypoint ?? null,
      env: normalizeEnv(config.env),
      cwd: config.cwd ?? null,
      init: Boolean(config.init),
      vcpus: config.vcpus ?? 1,
      memory_max: config.memoryMax ?? 512 * 1024 * 1024,
      oom_policy: config.oomPolicy ?? "kill_os",
      max_vmas: config.maxVmas ?? 65_536,
      pids_max: config.pidsMax ?? 4_096,
      hostname: config.hostname ?? "wasmos",
      machine: config.machine ?? "wasm64",
      net_mode: netCfg ? netCfg.toNetModeWire() : { mode: "none" },
      net_allow: netCfg ? [...netCfg.allow] : [],
      net_deny: netCfg ? [...netCfg.deny] : [],
      publish: netCfg ? [...netCfg.publish] : [],
      dns: netCfg ? [...netCfg.dns] : [],
      tty: Boolean(config.tty),
      raw_tty: Boolean(config.rawTty),
      open_stdin: Boolean(config.openStdin),
      stream_output: Boolean(config.streamOutput),
      winsize: winSizeToWire(config.winsize),
      stdin_blob: stdinBlob,
    };
    return { spec, blobs, tempImage };
  }

  async createOs(config: OsConfig): Promise<EmbeddedOs> {
    const { spec, blobs, tempImage } = await this.encodeOsSpec(config);
    try {
      const { payload } = this.bridge.callSync({ op: "os_create", spec }, blobs);
      return new EmbeddedOs(
        this.bridge,
        Number(payload.os_id),
        parseOsSummary(payload.summary as Record<string, unknown>),
      );
    } finally {
      if (tempImage) await tempImage.close();
    }
  }

  async run(config: OsConfig): Promise<RunResult> {
    if (config.openStdin || config.streamOutput) {
      const osInst = await this.createOs(config);
      try {
        await osInst.start();
        return await osInst.wait({ signal: config.signal, timeoutMs: config.timeoutMs });
      } finally {
        await osInst.close();
      }
    }

    const { spec, blobs, tempImage } = await this.encodeOsSpec(config);
    try {
      const { payload, blobs: outBlobs } = await this.bridge.callAsync(
        { op: "os_run", spec },
        blobs,
        config.signal,
        config.timeoutMs,
      );
      return decodeRunResult(payload.result as Record<string, unknown>, outBlobs);
    } finally {
      if (tempImage) await tempImage.close();
    }
  }

  async createNetwork(name: string): Promise<void> {
    this.bridge.callSync({ op: "network_create", host_id: this.hostId, name });
  }

  async deleteNetwork(name: string): Promise<void> {
    this.bridge.callSync({ op: "network_delete", host_id: this.hostId, name });
  }

  async listNetworks(): Promise<string[]> {
    const { payload } = this.bridge.callSync({ op: "network_list", host_id: this.hostId });
    return Array.isArray(payload.networks) ? payload.networks.map(String) : [];
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    HOST_FINALIZER.unregister(this);
    await this.bridge.callAsync({ op: "host_close", host_id: this.hostId, grace_ms: 0 });
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}
