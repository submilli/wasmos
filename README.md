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
