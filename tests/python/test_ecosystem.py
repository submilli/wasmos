"""End-to-end Python ecosystem verification suite inside WasmOS (SUB-2571).

Covers:
  1. Stdlib concurrency, shared memory, memfd_create, and sqlite3 (WAL + concurrent writers).
  2. Prebuilt Rust PyO3 (`pydantic` / `pydantic-core`) and OpenSSL (`cryptography`) wheels.
  3. Live web & HTTP stack: `fastapi` + `uvicorn` over loopback with `requests` and `httpx`
     (both synchronous and `asyncio` concurrent requests).
"""

from __future__ import annotations

import asyncio
import multiprocessing
import os
import socket
import sqlite3
import tempfile
import threading
import time
from concurrent.futures import ProcessPoolExecutor
from multiprocessing import shared_memory

import httpx
import pytest
import requests
import uvicorn
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, ValidationError, field_validator


class ItemIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    value: int = Field(ge=0)
    tags: list[str] = Field(default_factory=list)

    @field_validator("name")
    @classmethod
    def strip_name(cls, v: str) -> str:
        out = v.strip()
        if not out:
            raise ValueError("name must not be blank")
        return out


class ItemOut(ItemIn):
    doubled: int


def _square(x: int) -> int:
    return x * x


def _shm_writer(name: str, payload: bytes) -> None:
    shm = shared_memory.SharedMemory(name=name)
    try:
        shm.buf[: len(payload)] = payload
    finally:
        shm.close()


def _sqlite_writer(db_path: str, worker_id: int, count: int) -> int:
    con = sqlite3.connect(db_path, timeout=30.0)
    try:
        con.execute("PRAGMA busy_timeout=30000")
        rows = [(f"w{worker_id}_{i}", worker_id * 1000 + i) for i in range(count)]
        con.executemany("INSERT INTO events(k, v) VALUES (?, ?)", rows)
        con.commit()
        return count
    finally:
        con.close()


def test_memfd_create_and_io() -> None:
    fd = os.memfd_create("sub2571_probe")
    try:
        payload = b"wasmos-memfd-roundtrip"
        assert os.write(fd, payload) == len(payload)
        assert os.lseek(fd, 0, os.SEEK_SET) == 0
        assert os.read(fd, len(payload)) == payload
        os.ftruncate(fd, 6)
        assert os.fstat(fd).st_size == 6
        os.lseek(fd, 0, os.SEEK_SET)
        assert os.read(fd, 64) == b"wasmos"
    finally:
        os.close(fd)


@pytest.mark.parametrize("method", ["fork", "spawn", "forkserver"])
def test_multiprocessing_shared_memory_across_start_methods(method: str) -> None:
    ctx = multiprocessing.get_context(method)
    payload = f"shared-via-{method}".encode("ascii")
    shm = shared_memory.SharedMemory(create=True, size=4096)
    try:
        proc = ctx.Process(target=_shm_writer, args=(shm.name, payload))
        proc.start()
        proc.join(timeout=30)
        assert proc.exitcode == 0
        assert bytes(shm.buf[: len(payload)]) == payload
    finally:
        shm.close()
        shm.unlink()


def test_process_pool_executor() -> None:
    inputs = list(range(1, 13))
    with ProcessPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(_square, inputs))
    assert results == [x * x for x in inputs]


def test_sqlite3_wal_fts5_json_and_multiprocess_writers() -> None:
    with tempfile.TemporaryDirectory() as td:
        db_path = os.path.join(td, "ecosystem.db")
        con = sqlite3.connect(db_path)
        try:
            mode = con.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            assert mode.lower() == "wal"
            con.execute("CREATE TABLE events (k TEXT PRIMARY KEY, v INTEGER)")
            con.execute("CREATE VIRTUAL TABLE docs USING fts5(title, body)")
            con.execute(
                "INSERT INTO docs VALUES (?, ?)",
                ("wasmos", "linux wasm64 kernel with shared memory"),
            )
            con.commit()
            hit = con.execute(
                "SELECT title FROM docs WHERE docs MATCH 'shared'"
            ).fetchone()
            assert hit == ("wasmos",)
            jval = con.execute(
                "SELECT json_extract('{\"a\": [10, 20, 30]}', '$.a[1]')"
            ).fetchone()[0]
            assert jval == 20
        finally:
            con.close()

        with ProcessPoolExecutor(max_workers=3) as pool:
            futures = [pool.submit(_sqlite_writer, db_path, wid, 20) for wid in range(3)]
            written = [f.result(timeout=30) for f in futures]
        assert written == [20, 20, 20]

        con = sqlite3.connect(db_path)
        try:
            total = con.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            assert total == 60
        finally:
            con.close()


def test_pydantic_rust_core_validation_and_json() -> None:
    item = ItemIn(name="  wasmos  ", value=21, tags=["py", "rust", "wasm64"])
    assert item.name == "wasmos"
    raw = item.model_dump_json()
    reloaded = ItemIn.model_validate_json(raw)
    assert reloaded == item

    with pytest.raises(ValidationError):
        ItemIn(name="   ", value=1)
    with pytest.raises(ValidationError):
        ItemIn(name="bad", value=-5)


def test_cryptography_fernet_aesgcm_and_kdf() -> None:
    key = Fernet.generate_key()
    fernet = Fernet(key)
    token = fernet.encrypt(b"secret payload")
    assert fernet.decrypt(token) == b"secret payload"
    with pytest.raises(InvalidToken):
        fernet.decrypt(token[:-4] + b"AAAA")

    aes_key = AESGCM.generate_key(bit_length=256)
    aes = AESGCM(aes_key)
    nonce = os.urandom(12)
    ct = aes.encrypt(nonce, b"authenticated data", b"header")
    assert aes.decrypt(nonce, ct, b"header") == b"authenticated data"

    cbc_key = os.urandom(32)
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(cbc_key), modes.CBC(iv))
    enc = cipher.encryptor()
    ct_cbc = enc.update(b"0123456789abcdef") + enc.finalize()
    dec = cipher.decryptor()
    assert dec.update(ct_cbc) + dec.finalize() == b"0123456789abcdef"

    kdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"wasmos-salt", info=b"sub2571")
    derived = kdf.derive(b"passphrase")
    assert len(derived) == 32


def test_fastapi_uvicorn_live_http_requests_and_httpx() -> None:
    app = FastAPI()

    @app.get("/health")
    def health(x_client: str | None = Header(default=None)) -> dict[str, str | None]:
        return {"status": "ok", "client": x_client}

    @app.post("/items", response_model=ItemOut)
    def create_item(item: ItemIn) -> ItemOut:
        return ItemOut(
            name=item.name.upper(),
            value=item.value,
            tags=item.tags,
            doubled=item.value * 2,
        )

    @app.get("/stream")
    async def stream_chunks() -> StreamingResponse:
        async def gen():
            for idx in range(4):
                yield f"chunk-{idx}\n".encode("ascii")

        return StreamingResponse(gen(), media_type="text/plain")

    @app.get("/fail")
    def fail() -> None:
        raise HTTPException(status_code=418, detail="teapot")

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base = f"http://127.0.0.1:{port}"
    for _ in range(200):
        if server.started:
            break
        time.sleep(0.05)
    assert server.started, "uvicorn failed to start on loopback"

    try:
        # requests: Session keep-alive, headers, JSON POST, streaming, error status
        with requests.Session() as sess:
            r1 = sess.get(f"{base}/health", headers={"X-Client": "requests"}, timeout=10)
            assert r1.status_code == 200
            assert r1.json() == {"status": "ok", "client": "requests"}

            r2 = sess.post(
                f"{base}/items",
                json={"name": "widget", "value": 21, "tags": ["a", "b"]},
                timeout=10,
            )
            assert r2.status_code == 200
            assert r2.json() == {
                "name": "WIDGET",
                "value": 21,
                "tags": ["a", "b"],
                "doubled": 42,
            }

            r3 = sess.get(f"{base}/stream", stream=True, timeout=10)
            assert r3.status_code == 200
            assert b"".join(r3.iter_content(chunk_size=16)) == (
                b"chunk-0\nchunk-1\nchunk-2\nchunk-3\n"
            )

            r4 = sess.get(f"{base}/fail", timeout=10)
            assert r4.status_code == 418
            assert r4.json() == {"detail": "teapot"}

        # httpx: sync Client + concurrent AsyncClient over asyncio
        with httpx.Client(base_url=base, timeout=10) as client:
            h1 = client.get("/health", headers={"X-Client": "httpx-sync"})
            assert h1.status_code == 200
            assert h1.json() == {"status": "ok", "client": "httpx-sync"}

        async def _concurrent_httpx() -> list[int]:
            async with httpx.AsyncClient(base_url=base, timeout=10) as ac:
                tasks = [
                    ac.post("/items", json={"name": f"item-{i}", "value": i})
                    for i in range(6)
                ]
                responses = await asyncio.gather(*tasks)
                for resp in responses:
                    assert resp.status_code == 200
                return [resp.json()["doubled"] for resp in responses]

        assert asyncio.run(_concurrent_httpx()) == [0, 2, 4, 6, 8, 10]
    finally:
        server.should_exit = True
        thread.join(timeout=10)
