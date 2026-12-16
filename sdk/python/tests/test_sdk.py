"""End-to-end test suite for `wasmos` (embedded FFI) and `wasmos-client` (daemon UDS) packages.

Designed to run both in-tree and from a clean isolated wheel install outside the repository
(via `WASMOS_TEST_BUSYBOX_WASM` and optional `WASMOS_TEST_BIN`).
"""

from __future__ import annotations

import asyncio
import gzip
import io
import os
import shutil
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

import wasmos_client
from wasmos import (
    CancelledError,
    GuestExitError,
    HostBackend,
    ImageBootError,
    ImageSpec,
    InputFile,
    InvalidConfigError,
    MemoryAdmission,
    Mount,
    NetPolicy,
    OomKilledError,
    OsConfig,
    OversubscribedError,
    WasmOS,
)

APPLETS = ("cat", "echo", "head", "nc", "sh", "sleep", "tr", "uname", "usleep", "wc")


def _locate_busybox_wasm() -> bytes:
    if env_p := os.environ.get("WASMOS_TEST_BUSYBOX_WASM"):
        return Path(env_p).read_bytes()
    here = Path(__file__).resolve()
    repo_candidate = (
        here.parents[3] / "crates" / "kernel" / "tests" / "fixtures" / "dyncall" / "busybox-v2.wasm"
    )
    if repo_candidate.is_file():
        return repo_candidate.read_bytes()
    raise FileNotFoundError(
        "Set WASMOS_TEST_BUSYBOX_WASM when running clean-install tests outside the repo"
    )


def _locate_wasmos_cli() -> Path | None:
    if env_b := os.environ.get("WASMOS_TEST_BIN"):
        p = Path(env_b)
        return p if p.is_file() else None
    here = Path(__file__).resolve()
    if len(here.parents) >= 4:
        for profile in ("release", "debug"):
            cand = here.parents[3] / "target" / profile / "wasmos"
            if cand.is_file():
                return cand
    found = shutil.which("wasmos")
    return Path(found) if found else None


def _build_busybox_targz(busybox_bytes: bytes, dest: Path) -> Path:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb") as gz:
        with tarfile.open(fileobj=gz, mode="w") as tf:
            bb_info = tarfile.TarInfo(name="bin/busybox")
            bb_info.size = len(busybox_bytes)
            bb_info.mode = 0o755
            tf.addfile(bb_info, io.BytesIO(busybox_bytes))
            for applet in APPLETS:
                sym = tarfile.TarInfo(name=f"bin/{applet}")
                sym.type = tarfile.SYMTYPE
                sym.linkname = "/bin/busybox"
                tf.addfile(sym)
    archive = dest / "busybox-rootfs.tar.gz"
    archive.write_bytes(buf.getvalue())
    return archive


class TestPythonSdk(unittest.TestCase):
    def test_embedded_full_lifecycle_concurrency_limits_and_reclamation(self) -> None:
        asyncio.run(self._run_embedded_suite())

    def test_daemon_client_mode_parity(self) -> None:
        if sys.platform == "win32":
            self.skipTest("Unix socket daemon is Unix-only")
        cli = _locate_wasmos_cli()
        if cli is None:
            self.skipTest("wasmos CLI binary not available")
        try:
            asyncio.run(self._run_daemon_suite(cli))
        except Exception as exc:
            if "Operation not permitted" in str(exc):
                self.skipTest(f"Unix domain socket blocked by sandbox: {exc}")
            raise

    async def _exercise_common_workflow(self, host: HostBackend, archive_path: Path, work_dir: Path) -> None:
        # Prepare image ONCE from local `.tar.gz` archive and reuse across many independent OSes.
        async with await host.prepare_image(archive_path) as image:
            # Track background Python asyncio ticks to prove async APIs do not block the event loop.
            ticks = 0
            keep_ticking = True

            async def background_ticker() -> None:
                nonlocal ticks
                while keep_ticking:
                    await asyncio.sleep(0.01)
                    ticks += 1

            ticker_task = asyncio.create_task(background_ticker())
            try:
                async def run_worker(idx: int) -> None:
                    res = await host.run(
                        image=image,
                        argv=[
                            "/bin/sh",
                            "-c",
                            (
                                f"echo worker-{idx} > /tmp/local_only && "
                                "usleep 40000 && "
                                "cat /in/data.txt | tr a-z A-Z && "
                                "echo $GREETING >&2"
                            ),
                        ],
                        env={"PATH": "/bin", "GREETING": f"hi-{idx}"},
                        files={"/in/data.txt": f"payload-{idx}\n"},
                        memory_max=64 << 20,
                        net=NetPolicy.deny_all(),
                    )
                    self.assertTrue(res.ok)
                    self.assertEqual(res.exit_code, 0)
                    self.assertEqual(res.stdout_text, f"PAYLOAD-{idx}\n")
                    self.assertEqual(res.stderr_text, f"hi-{idx}\n")

                await asyncio.gather(*(run_worker(i) for i in range(6)))
            finally:
                keep_ticking = False
                await ticker_task

            self.assertGreater(ticks, 0, "asyncio event loop must proceed concurrently with OS runs")

            # Verify filesystem isolation: `/tmp/local_only` from previous OSes does not exist.
            iso = await host.run(
                image=image,
                argv=["/bin/sh", "-c", "test ! -e /tmp/local_only && echo clean"],
                env={"PATH": "/bin"},
                memory_max=64 << 20,
            )
            self.assertEqual(iso.stdout_text, "clean\n")

            # Bind mount read-only enforcement.
            mounted_file = work_dir / "host_note.txt"
            mounted_file.write_bytes(b"from-host\n")
            mnt_res = await host.run(
                image=image,
                argv=["/bin/sh", "-c", "cat /mnt/host_note.txt && (echo x > /mnt/ro_fail 2>/dev/null || echo ro_ok)"],
                env={"PATH": "/bin"},
                mounts=[Mount(work_dir, "/mnt", read_only=True)],
                memory_max=64 << 20,
            )
            self.assertEqual(mnt_res.stdout_text, "from-host\nro_ok\n")

            # Distinguish non-zero guest exit vs resource limits.
            guest_fail = await host.run(
                image=image,
                argv=["/bin/sh", "-c", "echo bad >&2; exit 42"],
                env={"PATH": "/bin"},
                memory_max=64 << 20,
            )
            self.assertFalse(guest_fail.ok)
            self.assertTrue(guest_fail.is_guest_exit)
            self.assertFalse(guest_fail.is_resource_limit)
            self.assertFalse(guest_fail.is_host_fault)
            self.assertEqual(guest_fail.exit_code, 42)
            with self.assertRaises(GuestExitError):
                guest_fail.check(check_exit_code=True)

            # Denied network access (`NetPolicy.deny_all()`).
            net_denied = await host.run(
                image=image,
                argv=["/bin/sh", "-c", "nc -w 1 1.1.1.1 80 >/dev/null 2>&1"],
                env={"PATH": "/bin"},
                net=NetPolicy.deny_all(),
                memory_max=64 << 20,
            )
            self.assertNotEqual(net_denied.exit_code, 0)

            # OOM resource limit (`OomKilledError` via `check()`).
            oom_res = await host.run(
                image=image,
                argv=["/bin/sh", "-c", 'x=aaaaaaaaaaaaaaaa; while true; do x="$x$x"; done'],
                env={"PATH": "/bin"},
                memory_max=24 << 20,
            )
            self.assertTrue(oom_res.is_resource_limit)
            self.assertEqual(oom_res.outcome.kind, "oom_killed")
            self.assertEqual(oom_res.exit_code, 137)
            with self.assertRaises(OomKilledError):
                oom_res.check()

            # Timeout & explicit task cancellation both reclaim resources cleanly.
            with self.assertRaises(CancelledError):
                await host.run(
                    image=image,
                    argv=["/bin/sh", "-c", "sleep 30"],
                    env={"PATH": "/bin"},
                    memory_max=64 << 20,
                    timeout=0.12,
                )

            spin_task = asyncio.create_task(
                host.run(
                    image=image,
                    argv=["/bin/sh", "-c", "while true; do :; done"],
                    env={"PATH": "/bin"},
                    memory_max=64 << 20,
                )
            )
            await asyncio.sleep(0.08)
            spin_task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await spin_task

            # Interactive streaming OS lifecycle (`create_os` -> `start` -> `write_stdin` -> `stdout_chunks` -> `wait`).
            async with await host.create_os(
                OsConfig(
                    image=image,
                    argv=["/bin/sh", "-c", "tr a-z A-Z"],
                    env={"PATH": "/bin"},
                    open_stdin=True,
                    stream_output=True,
                    memory_max=64 << 20,
                )
            ) as os_inst:
                await os_inst.start()
                await os_inst.write_stdin(b"hello stream\n")
                await os_inst.close_stdin()
                collected = bytearray()
                async for chunk in os_inst.stdout_chunks():
                    collected.extend(chunk)
                waited = await os_inst.wait()
                self.assertEqual(waited.exit_code, 0)
                self.assertEqual(bytes(collected), b"HELLO STREAM\n")

    async def _run_embedded_suite(self) -> None:
        bb = _locate_busybox_wasm()
        with tempfile.TemporaryDirectory(prefix="wasmos-py-sdk-") as tmp:
            tmp_path = Path(tmp).resolve()
            work_dir = tmp_path / "work"
            work_dir.mkdir(parents=True, exist_ok=True)
            archive = _build_busybox_targz(bb, tmp_path)

            # Default `WasmOS.connect()` uses embedded mode (no daemon!).
            async with await WasmOS.connect(
                store_dir=tmp_path / "store",
                no_cache=True,
                workers=4,
                memory_admission=MemoryAdmission.bytes(480 << 20),
            ) as host:
                self.assertEqual(host.mode, "embedded")
                await self._exercise_common_workflow(host, archive, work_dir)

                # Oversubscription admission check.
                spec = ImageSpec.from_files(
                    {"/bin/busybox": InputFile(bb, mode=0o755)},
                    symlinks=[(f"/bin/{a}", "/bin/busybox") for a in APPLETS],
                    env={"PATH": "/bin"},
                )
                async with await host.prepare_image(spec) as img2:
                    with self.assertRaises(OversubscribedError):
                        await host.run(
                            image=img2,
                            argv=["/bin/sh", "-c", "true"],
                            memory_max=600 << 20,
                        )

                    # Invalid config & missing executable errors.
                    with self.assertRaises(InvalidConfigError):
                        await host.run(image=img2, argv=["/bin/sh"], vcpus=0, memory_max=64 << 20)

                    with self.assertRaises(ImageBootError):
                        await host.run(
                            image=img2,
                            argv=["/bin/does-not-exist"],
                            memory_max=64 << 20,
                        )

                # Verify 100% resource reclamation after all runs, errors, OOMs, and cancellations!
                info = await host.info()
                self.assertEqual(info.admitted_memory, 0)
                self.assertEqual(info.os_count, 0)
                self.assertEqual(info.live_address_spaces, 0)
                self.assertEqual(info.module_cache_entries, 1)
                self.assertGreaterEqual(info.module_cache_hits, 8)

    async def _run_daemon_suite(self, wasmos_cli: Path) -> None:
        bb = _locate_busybox_wasm()
        with tempfile.TemporaryDirectory(prefix="wd-py-", dir="/tmp") as tmp:
            tmp_path = Path(tmp)
            work_dir = tmp_path / "work"
            work_dir.mkdir(parents=True, exist_ok=True)
            rt_dir = tmp_path / "rt"
            rt_dir.mkdir(parents=True, exist_ok=True)
            archive = _build_busybox_targz(bb, tmp_path)
            sock = rt_dir / "d.sock"

            # Connect using pure-Python `wasmos_client.DaemonHost` (auto-starting `wasmos daemon`).
            async with await wasmos_client.DaemonHost.connect(
                socket_path=sock,
                store_dir=tmp_path / "store",
                no_cache=True,
                auto_start=True,
                wasmos_bin=wasmos_cli,
            ) as daemon_host:
                self.assertEqual(daemon_host.mode, "daemon")
                try:
                    await self._exercise_common_workflow(daemon_host, archive, work_dir)
                    info = await daemon_host.info()
                    self.assertEqual(info.admitted_memory, 0)
                    self.assertEqual(info.os_count, 0)
                finally:
                    await daemon_host.shutdown_daemon()


if __name__ == "__main__":
    unittest.main()
