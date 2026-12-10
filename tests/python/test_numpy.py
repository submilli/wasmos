"""NumPy C/C++/Cython numeric extension and multi-threaded stress verification (SUB-2571)."""

from __future__ import annotations

import threading

import numpy as np


def test_numpy_core_linalg_and_fft() -> None:
    a = np.arange(12, dtype=np.float64).reshape(3, 4)
    b = np.arange(12, dtype=np.float64).reshape(4, 3)
    c = a @ b
    assert c.shape == (3, 3)
    assert np.allclose(c[0], [42.0, 48.0, 54.0])

    sym = np.array([[4.0, 1.0, 2.0], [1.0, 3.0, 0.5], [2.0, 0.5, 5.0]])
    vals, vecs = np.linalg.eigh(sym)
    assert np.allclose(sym @ vecs, vecs * vals)

    u, s, vh = np.linalg.svd(sym)
    assert np.allclose((u * s) @ vh, sym)

    x = np.sin(np.linspace(0.0, 2.0 * np.pi, 64, endpoint=False))
    fx = np.fft.rfft(x)
    assert np.allclose(np.fft.irfft(fx, n=64), x)


def test_numpy_multithreaded_stress() -> None:
    errors: list[str] = []

    def worker(tid: int) -> None:
        try:
            rng = np.random.default_rng(1000 + tid)
            eye = np.eye(32)
            for _ in range(25):
                mat = rng.standard_normal((32, 32)) + eye * 10.0
                inv = np.linalg.inv(mat)
                if not np.allclose(mat @ inv, eye, atol=1e-9):
                    errors.append(f"tid={tid}: mat @ inv != I")
                    return
        except Exception as exc:  # pragma: no cover - diagnostic
            errors.append(f"tid={tid}: {exc!r}")

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert not errors, errors
