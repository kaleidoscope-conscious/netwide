"""field_bridge.py -- ctypes bridge to the Tier VI F-chain (the sensorium).

This is the deep layer of the organism. Unlike ``spore_bridge`` (which only
reads ``FieldOracle.reward()``), this drives the real closed-form dynamical
core compiled from ``spore_step_api.cpp``:

    AAGC -> STFT -> entropy curvature -> L1 sparse prox -> iSTFT
         -> latent vmap (Stiefel/DCT-II) -> qpop -> eevo
         -> Kuramoto coherence + Prony / TD-DMD / Volterra readouts

The C++ side enforces the closure rule ``Xi_{t+1} = F(Xi_t)`` with a read-only
observation operator: running a step never feeds its output back into ``F``.
This bridge is a thin, dependency-free ctypes shim; it does not re-implement
any of the math.
"""

from __future__ import annotations

import ctypes as C
import math
import random
from pathlib import Path
from typing import Sequence

_NATIVE = Path(__file__).resolve().parent / "native" / "libspore_step.so"

# out[0:12]
_DIAG = (
    "gsafe",
    "mean_entropy",
    "mean_kappa",
    "sparse_J",
    "kuramoto_r",
    "kuramoto_psi",
    "frames",
    "k_dim",
    "q_mean",
    "q_max",
    "r_mean",
    "x_hat_norm",
)
# out[12 + k_dim : 12 + k_dim + 8]
_TAIL = (
    "prony_max",
    "prony_omega",
    "prony_n",
    "dmd_max",
    "dmd_n",
    "volterra_residual",
    "recon_rel_error",
    "peak_bin",
)


class FieldError(RuntimeError):
    """Raised when the native F-chain library cannot be loaded or run."""


class FieldBridge:
    """Drive one Tier VI F-chain step over a block of complex samples."""

    def __init__(self, lib_path: str | Path | None = None) -> None:
        self._lib: C.CDLL | None = None
        self._path = Path(lib_path) if lib_path else _NATIVE
        self.error: str | None = None
        try:
            self._load()
        except Exception as exc:  # degrade, never crash import
            self.error = f"{type(exc).__name__}: {exc}"

    # -- setup ---------------------------------------------------------------
    def _load(self) -> None:
        if not self._path.is_file():
            raise FileNotFoundError(f"native F-chain library not found: {self._path}")
        lib = C.CDLL(str(self._path))
        lib.spore_step_create.restype = C.c_void_p
        lib.spore_step_create.argtypes = [C.c_int, C.c_int, C.c_int]
        lib.spore_step_out_len.restype = C.c_int
        lib.spore_step_out_len.argtypes = [C.c_void_p]
        lib.spore_step_run.restype = C.c_int
        lib.spore_step_run.argtypes = [
            C.c_void_p,
            C.POINTER(C.c_double),
            C.POINTER(C.c_double),
            C.c_int,
            C.c_double,
            C.c_double,
            C.c_int,
            C.POINTER(C.c_double),
            C.c_int,
        ]
        lib.spore_step_destroy.restype = None
        lib.spore_step_destroy.argtypes = [C.c_void_p]
        self._lib = lib

    def available(self) -> dict:
        return {"lib": self._lib is not None, "path": str(self._path), "error": self.error}

    # -- signal helpers ------------------------------------------------------
    @staticmethod
    def carrier(
        n: int = 512,
        *,
        freq: float = 6.0,
        amplitude: float = 0.6,
        noise: float = 0.05,
        seed: int = 7,
    ) -> tuple[list[float], list[float]]:
        """A synthetic complex tone+drift+noise block (a 'carrier' to sense)."""
        rng = random.Random(seed)
        xr: list[float] = []
        xi: list[float] = []
        for i in range(n):
            t = i / float(n)
            ph = 2.0 * math.pi * freq * t
            xr.append(amplitude * math.cos(ph) + noise * rng.gauss(0, 1))
            xi.append(amplitude * math.sin(ph) + noise * rng.gauss(0, 1))
        return xr, xi

    # -- the step ------------------------------------------------------------
    def step(
        self,
        x_real: Sequence[float],
        x_imag: Sequence[float] | None = None,
        *,
        k_dim: int = 8,
        win: int = 32,
        hop: int = 16,
        alpha: float = 0.5,
        lambda_: float = 5e-4,
        iters: int = 40,
    ) -> dict:
        """Run one F-chain step and return a JSON-serialisable report."""
        if self._lib is None:
            raise FieldError(f"native F-chain unavailable: {self.error}")
        n = len(x_real)
        if n < win:
            raise ValueError(f"need at least win={win} samples, got {n}")
        if hop > win or hop <= 0:
            raise ValueError("hop must satisfy 0 < hop <= win")
        if x_imag is None:
            x_imag = [0.0] * n
        if len(x_imag) != n:
            raise ValueError("x_real and x_imag must have equal length")

        handle = self._lib.spore_step_create(int(k_dim), int(win), int(hop))
        if not handle:
            raise FieldError("spore_step_create returned NULL (bad geometry)")
        try:
            out_len = self._lib.spore_step_out_len(handle)
            buf_r = (C.c_double * n)(*map(float, x_real))
            buf_i = (C.c_double * n)(*map(float, x_imag))
            out = (C.c_double * out_len)()
            rc = self._lib.spore_step_run(
                handle, buf_r, buf_i, int(n),
                float(alpha), float(lambda_), int(iters), out, out_len,
            )
            if rc != 1:
                raise FieldError(f"spore_step_run failed (rc={rc})")
            diag = {name: out[i] for i, name in enumerate(_DIAG)}
            latent = [out[12 + i] for i in range(k_dim)]
            base = 12 + k_dim
            tail = {name: out[base + i] for i, name in enumerate(_TAIL)}
            return {
                "ok": True,
                "geometry": {"k_dim": k_dim, "win": win, "hop": hop, "n": n},
                "diag": diag,
                "latent": latent,
                "tfvpp": tail,
                # a single headline scalar for coarse reporting; not a proof
                "coherence": diag["kuramoto_r"],
            }
        finally:
            self._lib.spore_step_destroy(handle)

    def sense(self, n: int = 512, *, k_dim: int = 8, **carrier_kw) -> dict:
        """Convenience: synthesise a carrier and run one step over it."""
        xr, xi = self.carrier(n, **carrier_kw)
        return self.step(xr, xi, k_dim=k_dim)
