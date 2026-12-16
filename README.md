## Install

### macOS & Linux

```sh
curl -fsSL https://github.com/submilli/wasmos/releases/latest/download/install.sh | sh
```

### Windows (PowerShell)

```powershell
irm https://github.com/submilli/wasmos/releases/latest/download/install.ps1 | iex
```

## Run

```sh
wasmos pull wasmos
wasmos run -it --rm wasmos /bin/bash
```

Add `--init` when the command does not reap the processes it inherits (Node, Python): as with
`docker run --init`, a built-in init runs as PID 1, reaps orphans and forwards signals, and the
command runs as PID 2. Its exit status is still the run's.

Signals sent to the `wasmos` process (`SIGTERM`, `SIGINT`, `SIGHUP`, `SIGQUIT`, `SIGUSR1`,
`SIGUSR2`) are passed on to the command, as `docker run` does.

## Embed (Python & TypeScript SDKs)

Run isolated Linux/wasm64 OSes directly in-process via `libwasmos` (`mode="embedded"`, the default — no daemon, Docker, or root privileges required) or against `wasmosd` (`mode="daemon"`, available standalone via `wasmos-client` / `@submilli/wasmos-client` with zero native binaries). See [`sdk/README.md`](sdk/README.md) for full API details, trust-domain guidance, and benchmarks.

### Python

```python
import asyncio
from wasmos import NetPolicy, WasmOS

async def main() -> None:
    async with await WasmOS.connect() as host:  # mode="embedded" by default
        img = await host.prepare_image("ghcr.io/wasmos-pkgs/wasmos:v2")
        res = await host.run(
            image=img,
            argv=["/bin/sh", "-c", "tr a-z A-Z < /in/msg.txt"],
            files={"/in/msg.txt": b"hello from wasmos\n"},
            memory_max=256 * 1024 * 1024,
            net=NetPolicy.deny_all(),
        )
        print(res.check(check_exit_code=True).stdout_text, end="")

asyncio.run(main())
```

### TypeScript / Node.js

```ts
import { NetPolicy, WasmOS } from "@submilli/wasmos";

const host = await WasmOS.connect(); // mode: "embedded" by default
try {
  const img = await host.prepareImage("ghcr.io/wasmos-pkgs/wasmos:v2");
  const res = await host.run({
    image: img,
    argv: ["/bin/sh", "-c", "tr a-z A-Z < /in/msg.txt"],
    files: { "/in/msg.txt": "hello from wasmos\n" },
    memoryMax: 256 * 1024 * 1024,
    net: NetPolicy.denyAll(),
  });
  console.log(res.check({ checkExitCode: true }).stdoutText.trim());
} finally {
  await host.close();
}
```
