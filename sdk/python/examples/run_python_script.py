#!/usr/bin/env python3
"""End-to-end example: Execute untrusted guest Python scripts inside isolated WasmOS instances."""

from __future__ import annotations

import argparse
import asyncio
import json

from wasmos import MemoryAdmission, NetPolicy, OomKilledError, WasmOS

GUEST_SCRIPT = """\
import json, os, sys

with open("/work/input.json", "r", encoding="utf-8") as f:
    items = json.load(f)

scale = int(os.environ.get("SCALE_FACTOR", "1"))
totals = {row["name"]: sum(row["values"]) * scale for row in items}
print(json.dumps({"pid": os.getpid(), "totals": totals}, sort_keys=True))
sys.stderr.write(f"processed {len(items)} records\\n")
"""


async def main() -> None:
    parser = argparse.ArgumentParser(description="Run isolated Python scripts inside WasmOS")
    parser.add_argument(
        "--image",
        default="wasmos-python:v2-3.13",
        help="OCI reference or local .tar.gz archive containing /usr/bin/python3",
    )
    parser.add_argument("--mode", choices=("embedded", "daemon", "auto"), default="embedded")
    args = parser.parse_args()

    async with await WasmOS.connect(
        mode=args.mode,
        memory_admission=MemoryAdmission.host_share(80),
    ) as host:
        async with await host.prepare_image(args.image) as py_image:
            payload = [
                {"name": "alpha", "values": [3, 5, 7]},
                {"name": "beta", "values": [10, 20]},
            ]
            result = await host.run(
                image=py_image,
                init=True,
                argv=["python3", "/work/job.py"],
                env={"SCALE_FACTOR": "2"},
                files={
                    "/work/job.py": GUEST_SCRIPT,
                    "/work/input.json": json.dumps(payload),
                },
                memory_max=256 << 20,
                net=NetPolicy.deny_all(),
                timeout=30.0,
            )
            try:
                result.check(check_exit_code=True)
            except OomKilledError as exc:
                print(f"Guest exceeded memory limit: {exc}")
                return

            print("Guest stdout:", result.stdout_text.strip())
            print("Guest stderr:", result.stderr_text.strip())


if __name__ == "__main__":
    asyncio.run(main())
