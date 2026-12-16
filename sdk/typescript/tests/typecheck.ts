/** Strict compile-time consumer verification for `@submilli/wasmos` and `@submilli/wasmos-client` `.d.ts` exports. */

import {
  DaemonHost,
  EmbeddedHost,
  GuestExitError,
  type HostBackend,
  ImageSpec,
  MemoryAdmission,
  NetPolicy,
  OomKilledError,
  type OsConfig,
  OversubscribedError,
  type RunResult,
  WasmOS,
} from "../wasmos/dist/index.js";

export async function verifyPublicTypes(): Promise<RunResult> {
  const host: HostBackend = await WasmOS.connect({
    memoryAdmission: MemoryAdmission.hostShare(80),
  });
  const _emb: typeof EmbeddedHost = EmbeddedHost;
  const _dae: typeof DaemonHost = DaemonHost;
  const _errs = [GuestExitError, OomKilledError, OversubscribedError];
  void _emb;
  void _dae;
  void _errs;

  const img = await host.prepareImage(
    ImageSpec.fromFiles({ "/in.txt": "hello" }, { env: { PATH: "/bin" } }),
  );
  const cfg: OsConfig = {
    image: img,
    argv: ["/bin/sh", "-c", "cat /in.txt"],
    net: NetPolicy.denyAll(),
    memoryMax: 64 * 1024 * 1024,
  };
  const res = await host.run(cfg);
  await img.close();
  await host.close();
  return res.check();
}
