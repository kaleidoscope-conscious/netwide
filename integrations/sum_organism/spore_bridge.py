"""Bridge between the SUM organism and the silicone-wave SporeManager.

The bridge deliberately *wires* upstream components instead of reimplementing
them:

    FieldOracle  -> perception/fitness source
    CarrierMesh  -> offline-first spool transport
    SporeManager -> create / record / propagate lifecycle

Construction is best-effort.  If an upstream module cannot be imported the
failure is captured in :attr:`SporeBridge.error`; :meth:`available` and the
read-only accessors (:meth:`sense`, :meth:`snapshot`, :meth:`reward`) keep
working against the oracle where possible.  Mutating operations
(:meth:`create`, :meth:`record`, :meth:`propagate`) raise :class:`RuntimeError`
with a clear message when the manager is missing.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

try:  # package import: sum_organism.spore_bridge
    from .config import (
        GOLDEN_SPORE_SRC,
        PERCEPTION_CORE,
        SILICONE_WAVE_ROOT,
        SumConfig,
    )
except ImportError:  # top-level import: spore_bridge (tests / ad-hoc use)
    from config import (  # type: ignore[no-redef]
        GOLDEN_SPORE_SRC,
        PERCEPTION_CORE,
        SILICONE_WAVE_ROOT,
        SumConfig,
    )


def _ensure_on_path(path: Path | str) -> None:
    """Append *path* to ``sys.path`` once, without shadowing local modules.

    Appending (rather than prepending) keeps the SUM package's own ``config``
    and ``spore_bridge`` importable when this module was loaded as a top-level
    module.
    """

    text = str(path)
    if text not in sys.path:
        sys.path.append(text)


def _fmt_error(stage: str, exc: BaseException) -> str:
    return f"{stage}: {type(exc).__name__}: {exc}"


class SporeBridge:
    """Thin, failure-tolerant facade over a real ``SporeManager``."""

    def __init__(self, config: SumConfig | None = None) -> None:
        self.config: SumConfig = config if config is not None else SumConfig()
        self.oracle: Any = None
        self.mesh: Any = None
        self.manager: Any = None
        self.error: str | None = None
        self._errors: list[str] = []

        try:
            self.config.ensure()
        except Exception as exc:  # filesystem/permission problems
            self._errors.append(_fmt_error("config.ensure", exc))

        # --- FieldOracle -------------------------------------------------
        try:
            _ensure_on_path(GOLDEN_SPORE_SRC)
            from golden_spore.field_oracle import FieldOracle

            self.oracle = FieldOracle(name="sum_organism")
        except Exception as exc:
            self._errors.append(_fmt_error("oracle", exc))

        # --- CarrierMesh (offline-first spool transport) -----------------
        if self.oracle is not None:
            try:
                _ensure_on_path(PERCEPTION_CORE)
                from carrier_mesh import CarrierMesh, SpoolCarrier

                self.mesh = CarrierMesh(
                    [SpoolCarrier(str(self.config.spool_dir))],
                    offline_first=True,
                )
            except Exception as exc:
                self._errors.append(_fmt_error("mesh", exc))

            # --- SporeManager --------------------------------------------
            try:
                _ensure_on_path(SILICONE_WAVE_ROOT)
                from golden_spore.integration import make_manager

                self.manager = make_manager(
                    self.oracle,
                    signing_key_path=str(self.config.signing_key_path),
                    silicone_wave_path=str(SILICONE_WAVE_ROOT),
                    mesh=self.mesh,
                )
            except Exception as exc:
                self._errors.append(_fmt_error("manager", exc))

        self.error = "; ".join(self._errors) or None

    # -- state ------------------------------------------------------------
    def available(self) -> dict:
        """Report which upstream pieces were constructed successfully."""

        return {
            "manager": self.manager is not None,
            "mesh": self.mesh is not None,
            "oracle": self.oracle is not None,
            "error": self.error,
        }

    def _require_manager(self) -> Any:
        if self.manager is None:
            detail = self.error or "unknown construction error"
            raise RuntimeError(f"SporeBridge manager unavailable: {detail}")
        return self.manager

    def _oracle_snapshot(self) -> dict:
        if self.oracle is None:
            return {
                "kind": "unavailable",
                "error": self.error or "FieldOracle unavailable",
            }
        try:
            snapshot = self.oracle.snapshot()
        except Exception as exc:
            return {
                "kind": "error",
                "error": _fmt_error("oracle.snapshot", exc),
            }
        return snapshot if isinstance(snapshot, dict) else {"snapshot": snapshot}

    # -- read-only --------------------------------------------------------
    def sense(self) -> dict:
        """Return the current field snapshot.

        Uses the manager's perception seam when available and degrades to the
        bare oracle snapshot otherwise, so sensing never breaks the loop.
        """

        if self.manager is not None and self.oracle is not None:
            try:
                from golden_spore.integration import sense as _sense

                snapshot = _sense(self.manager, self.oracle)
                if isinstance(snapshot, dict):
                    return snapshot
            except Exception:
                # Sensing is advisory: fall back to the oracle snapshot.
                pass
        return self._oracle_snapshot()

    def snapshot(self) -> dict:
        """Oracle snapshot (works even when the manager is unavailable)."""

        return self._oracle_snapshot()

    def reward(self) -> float:
        """Current oracle reward, or ``0.0`` when the oracle is unavailable."""

        if self.oracle is None:
            return 0.0
        try:
            return float(self.oracle.reward())
        except Exception:
            return 0.0

    # -- mutating lifecycle ----------------------------------------------
    def create(self, concept: str, output_dir: str | None = None) -> dict:
        """Create a signed spore from *concept*; returns the manager report."""

        manager = self._require_manager()
        destination = (
            Path(output_dir)
            if output_dir is not None
            else self.config.work_dir / "spores"
        )
        destination.mkdir(parents=True, exist_ok=True)

        from golden_spore.integration import create_field_spore

        result = dict(create_field_spore(manager, concept, str(destination)))

        # ``SporeManager.create_spore`` returns the id but keeps the signed
        # manifest on the active record; surface it for callers that need it.
        spore_id = result.get("spore_id")
        if spore_id and "manifest" not in result:
            try:
                record = getattr(manager, "active_spores", {}).get(spore_id)
            except Exception:
                record = None
            if isinstance(record, dict) and record.get("manifest") is not None:
                result["manifest"] = record["manifest"]

        result.setdefault("output_dir", str(destination))
        return result

    def record(self, spore_id: str, value: float | None = None) -> dict:
        """Append a field-fitness observation for *spore_id*."""

        manager = self._require_manager()
        if self.oracle is None:
            raise RuntimeError(
                f"SporeBridge oracle unavailable: {self.error or 'unknown error'}"
            )

        from golden_spore.integration import record_field_fitness

        return record_field_fitness(manager, spore_id, self.oracle, reward=value)

    def propagate(self, spore_id: str, target_dir: str | None = None) -> dict:
        """Propagate *spore_id* through the carrier mesh (or export it)."""

        manager = self._require_manager()
        destination = (
            Path(target_dir)
            if target_dir is not None
            else self.config.work_dir / "propagated"
        )
        destination.mkdir(parents=True, exist_ok=True)

        from golden_spore.integration import propagate as _propagate

        return _propagate(manager, spore_id, str(destination), mesh=self.mesh)


__all__ = ["SporeBridge"]
