#!/usr/bin/env python3
"""End-to-end example: Concurrent POSIX shell pipelines sharing one embedded WasmOS Host & image."""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

from wasmos import CancelledError, ImageSpec, InputFile, MemoryAdmission, NetPolicy, WasmOS

APPLETS = ("cat", "echo", "grep", " sed", "sh", "sleep", "sort", "tr", "uniq", "wc")


def _default_image_spec() -> ImageSpec | str:
    repo_bb = (
        Path(__file__).resolve().parents[3]
        / "crates"
        / "kernel"
        / "tests"
        / "fixtures"
        / "dyncall"
        / "busybox-v2.wasm"
    )
    if repo_bb.is_file():
        clean_applets = [a.strip() for a in APPLETS]
        return ImageSpec.from_files(
            {"/bin/busybox": InputFile(repo_bb.read_bytes(), mode=0o755)},
            symlinks=[(f"/bin/{a}", "/bin/busybox") for a in clean_applets],
            env={"PATH": "/bin"},
        )
    return "ghcr.io/wasmos-pkgs/wasmos:v2"


async def main() -> None:
    parser = argparse.ArgumentParser(description="Run isolated shell pipelines on one WasmOS Host")
    parser.add_argument("--image", help="OCI image reference or local .tar.gz archive")
    parser.add_argument("--mode", choices=("embedded", "daemon", "auto"), default="embedded")
    args = parser.parse_args()

    source: ImageSpec | str = args.image if args.image else _default_image_spec()

    async with await WasmOS.connect(
        mode=args.mode,
        memory_admission=MemoryAdmission.host_share(80),
    ) as host:
        async with await host.prepare_image(source) as image:
            batches = {
                "auth-service": "info login ok\nerror bad token\nerror bad token\ninfo logout\n",
                "billing-api": "error card declined\ninfo invoice sent\nerror timeout\n",
                "edge-proxy": "info 200 GET /\nerror 502 upstream\nerror 502 upstream\n",
            }

            async def analyze_batch(service: str, log_text: str) -> tuple[str, str]:
                result = await host.run(
                    image=image,
                    argv=[
                        "/bin/sh",
                        "-c",
                        "cat /in/app.log | grep '^error ' | tr 'a-z' 'A-Z' | sort | uniq -c",
                    ],
                    env={"PATH": "/usr/bin:/bin", "SERVICE_NAME": service},
                    files={"/in/app.log": log_text},
                    memory_max=64 << 20,
                    net=NetPolicy.deny_all(),
                    timeout=5.0,
                )
                result.check(check_exit_code=True)
                return service, result.stdout_text.strip()

            summaries = await asyncio.gather(
                *(analyze_batch(svc, logs) for svc, logs in batches.items())
            )
            for svc, summary in summaries:
                print(f"[{svc}]\n  {summary}")

            # Demonstrate deterministic timeout cancellation & cleanup.
            try:
                await host.run(
                    image=image,
                    argv=["/bin/sh", "-c", "sleep 10"],
                    env={"PATH": "/usr/bin:/bin"},
                    memory_max=64 << 20,
                    timeout=0.1,
                )
            except CancelledError as exc:
                info = await host.info()
                print(f"[cancelled cleanly] {exc} (admitted_memory={info.admitted_memory})")


if __name__ == "__main__":
    asyncio.run(main())
