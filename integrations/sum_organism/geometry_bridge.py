"""geometry_bridge.py -- the SDF fitness gate (matter-compiler readout).

The Tier VI field pipeline produces a *latent*; ``w_compiler.WCompiler`` turns
an explicit SDF body into signed, cross-language artifacts and returns a
continuous ``fitness`` plus per-check results. This is the score
``SporeEvolver`` gates mutations on ("no regression"), so the organism's
attestation should surface it rather than trusting a bare reward.

This bridge only *calls* the existing Python WCompiler; it does not
re-implement geometry, marching cubes, or the fitness formula.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from .config import SILICONE_WAVE_ROOT


class GeometryError(RuntimeError):
    """Raised when the SDF compiler / fitness gate cannot be used."""


class GeometryBridge:
    """Score an SDF body with the canonical Python WCompiler."""

    def __init__(self) -> None:
        self._wc = None
        self._ss = None
        self.error: str | None = None
        try:
            root = str(SILICONE_WAVE_ROOT)
            if root not in sys.path:
                sys.path.insert(0, root)
            from silicone_wave.silicon_seed import silicon_seed, w_compiler

            self._wc = w_compiler
            self._ss = silicon_seed
        except Exception as exc:  # degrade, never crash import
            self.error = f"{type(exc).__name__}: {exc}"

    def available(self) -> dict:
        return {
            "compiler": self._wc is not None,
            "sdf": self._ss is not None,
            "error": self.error,
        }

    def _node(self, center, radius, primitive: str):
        if self._ss is None:
            raise GeometryError(f"silicon_seed unavailable: {self.error}")
        try:
            prim = self._ss.SDFPrimitive(str(primitive).lower())
        except ValueError:
            prim = self._ss.SDFPrimitive.SPHERE
        return self._ss.SDFNode(
            center=(float(center[0]), float(center[1]), float(center[2])),
            radius=float(radius),
            primitive=prim,
        )

    def verify(
        self,
        concept: str,
        output_dir: str | Path,
        *,
        center=(0.0, 0.0, 0.0),
        radius: float = 1.0,
        primitive: str = "sphere",
    ) -> dict[str, Any]:
        """Run ``WCompiler.verify_sdf`` and return its report."""
        if self._wc is None:
            raise GeometryError(f"w_compiler unavailable: {self.error}")
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        node = self._node(center, radius, primitive)
        report = self._wc.WCompiler().verify_sdf(concept, node, str(out))
        return {
            "ok": bool(report.get("success")),
            "fitness": float(report.get("fitness", 0.0)),
            "checks": report.get("checks", {}),
            "geometry": report.get("geometry", {}),
            "spore_id": report.get("spore_id"),
            "concept": report.get("concept", concept),
        }

    def verify_manifest(
        self,
        manifest: dict[str, Any],
        output_dir: str | Path,
        *,
        concept: str | None = None,
    ) -> dict[str, Any]:
        """Score the SDF carried inside a signed spore manifest."""
        if not isinstance(manifest, dict):
            raise GeometryError("manifest must be a dict")
        sdf = manifest.get("sdf") or {}
        if not isinstance(sdf, dict) or "radius" not in sdf:
            raise GeometryError("manifest has no SDF body to score")
        return self.verify(
            concept or manifest.get("concept") or manifest.get("noun") or "artifact",
            output_dir,
            center=sdf.get("center", (0.0, 0.0, 0.0)),
            radius=sdf.get("radius", 1.0),
            primitive=sdf.get("primitive", "sphere"),
        )
