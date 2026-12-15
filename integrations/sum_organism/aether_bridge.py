"""aether_bridge.py -- the cognition kernel (AETHER Ω) as the control plane.

AETHER Ω is a *research / falsification* kernel, not a language model. It gives
the organism the layer it was missing: source-aware epistemics, active
experiment design, causal intervention, counterexample-guided synthesis,
structural induction, and a calibrated model of its own reliability.

This bridge only calls the existing kernel. It does not re-implement any of the
epistemics, causal or induction math.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Iterable, Sequence

from .config import AETHER_ROOT


class AetherError(RuntimeError):
    """Raised when the AETHER kernel is unavailable or a call is invalid."""


def _plain(value: Any, _depth: int = 0) -> Any:
    """Best-effort conversion of numpy-heavy kernel state to JSON-safe data."""
    if _depth > 6:
        return str(value)
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value
    try:
        import numpy as np  # local, optional

        if isinstance(value, np.generic):
            return value.item()
        if isinstance(value, np.ndarray):
            return [_plain(v, _depth + 1) for v in value.tolist()]
    except Exception:
        pass
    if isinstance(value, dict):
        return {str(k): _plain(v, _depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_plain(v, _depth + 1) for v in value]
    if hasattr(value, "to_dict") and callable(getattr(value, "to_dict")):
        try:
            return _plain(value.to_dict(), _depth + 1)
        except Exception:
            pass
    if hasattr(value, "__dict__"):
        return {str(k): _plain(v, _depth + 1) for k, v in vars(value).items()}
    return str(value)


class AetherBridge:
    """Control-plane wrapper over ``AetherOmega``."""

    def __init__(self, seed: int = 7, memory_size: int = 256) -> None:
        self._kernel = None
        self._facet = None
        self.error: str | None = None
        try:
            root = str(AETHER_ROOT)
            if root not in sys.path:
                sys.path.insert(0, root)
            from aether_omega import AetherOmega
            from aether_omega.relational import Facet

            self._kernel = AetherOmega(seed=seed, memory_size=memory_size)
            self._facet = Facet
        except Exception as exc:  # degrade, never crash import
            self.error = f"{type(exc).__name__}: {exc}"

    # -- status --------------------------------------------------------------
    def available(self) -> dict:
        return {
            "kernel": self._kernel is not None,
            "epistemics": self._kernel is not None,
            "causal": self._kernel is not None,
            "root": str(AETHER_ROOT),
            "error": self.error,
        }

    def _require(self):
        if self._kernel is None:
            raise AetherError(f"AETHER kernel unavailable: {self.error}")
        return self._kernel

    # -- relational + epistemic ---------------------------------------------
    def assert_fact(
        self,
        source: str,
        predicate: str,
        target: str,
        *,
        confidence: float = 1.0,
        source_id: str = "sum",
        polarity: int = 1,
        facet: str = "abstractions",
        source_group: str | None = None,
    ) -> dict:
        kernel = self._require()
        try:
            facets = [self._facet(facet)]
        except Exception:
            facets = [self._facet.ABSTRACTIONS]
        relation = kernel.assert_fact(
            source, predicate, target, facets,
            confidence=confidence, polarity=polarity,
            source_id=source_id, source_group=source_group or source_id,
        )
        return {"ok": True, "relation": _plain(relation)}

    def assess(self, source: str, predicate: str, target: str) -> dict:
        return _plain(self._require().assess_fact(source, predicate, target))

    def query(self, source: str, target: str, *, max_depth: int = 4, min_confidence: float = 0.0) -> dict:
        paths = self._require().query(source, target, max_depth=max_depth, min_confidence=min_confidence)
        return {"paths": _plain(paths), "count": len(paths)}

    # -- verification / counterexamples -------------------------------------
    def record_verification(
        self,
        claim: str,
        passed: bool,
        *,
        counterexample: Any = None,
        kind: str = "inference",
        depth: int = 1,
        provenance: str = "direct",
        conflict: bool = False,
    ) -> dict:
        self._require().record_verification(
            claim, bool(passed), counterexample=counterexample,
            kind=kind, depth=depth, provenance=provenance, conflict=conflict,
        )
        return {"ok": True, "claim": claim, "passed": bool(passed)}

    # -- perception -> cortex ------------------------------------------------
    def unified_cycle(self, sensory: Sequence[float]) -> dict:
        """Feed a 128-d sensory vector (the Tier VI field latent) into the cortex."""
        vec = list(sensory)
        if len(vec) != 128:
            raise AetherError(f"unified_cycle expects 128 sensory values, got {len(vec)}")
        merged = self._require().unified_cycle(vec)
        return _plain(merged)

    def identify(
        self,
        hypotheses: Iterable[dict],
        candidates: Iterable[Any],
        oracle,
        *,
        max_rounds: int = 8,
    ) -> dict:
        """Run AETHER's active experiment loop against a local oracle.

        ``hypotheses`` are declarative: each is ``{"name", "prior", "predicts"}``
        where ``predicts`` is the set of candidate probes the hypothesis says
        will succeed. AETHER chooses the probe that maximally discriminates the
        live hypotheses, calls ``oracle(probe)``, and eliminates the rest.
        """
        from aether_omega.experiments import Hypothesis

        specs = []
        for i, spec in enumerate(hypotheses):
            predicts = frozenset(spec.get("predicts") or ())
            specs.append(
                Hypothesis(
                    name=str(spec.get("name") or f"h{i}"),
                    predict=lambda probe, _p=predicts: probe in _p,
                    prior=float(spec.get("prior", 1.0)),
                    description=str(spec.get("description", "")),
                )
            )
        report = self._require().run_experiments(
            specs, oracle, list(candidates), max_rounds=int(max_rounds)
        )
        return _plain(report)

    # -- induction / causality ----------------------------------------------
    def induce(
        self,
        training: Iterable[tuple],
        holdout: Iterable[tuple] = (),
        *,
        max_cost: int = 7,
    ) -> dict:
        result = self._require().induce_model(list(training), list(holdout), max_cost=max_cost)
        return _plain(result)

    def counterfactual(
        self,
        equations: dict[str, tuple[Sequence[str], str]],
        exogenous: dict[str, Any],
        interventions: dict[str, Any],
    ) -> dict:
        kernel = self._require()
        for name, (parents, expression) in equations.items():
            kernel.causal.add_expression(name, tuple(parents), expression)
        result = kernel.causal.counterfactual(exogenous, interventions)
        return _plain(result)

    # -- portable mind-spore -------------------------------------------------
    def export_spore(self, path: str | Path) -> dict:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self._require().lm_export_spore(str(path))
        digest = None
        if path.is_file():
            import hashlib

            digest = hashlib.sha256(path.read_bytes()).hexdigest()
        return {
            "ok": path.is_file(),
            "path": str(path),
            "bytes": path.stat().st_size if path.is_file() else 0,
            "sha256": digest,
        }

    def import_spore(self, path: str | Path) -> dict:
        self._require().lm_import_spore(str(path))
        return {"ok": True, "path": str(path)}

    def train_lm(self, text: str, *, cycles: int = 2, visits: int = 24) -> dict:
        """Train the cortex's Kaleidoscope LM on text (the mind-spore substrate)."""
        report = self._require().lm_train(str(text), cycles=int(cycles), visits=int(visits))
        return {"ok": True, "report": _plain(report)}

    # -- persistence / audit -------------------------------------------------
    def save(self, directory: str | Path) -> dict:
        self._require().save(str(directory))
        return {"ok": True, "directory": str(directory)}

    def load(self, directory: str | Path) -> dict:
        """Replace the in-memory kernel with the persisted snapshot in ``directory``."""
        kernel_cls = type(self._require())
        loaded = kernel_cls.load(str(directory))
        self._kernel = loaded
        return {"ok": True, "directory": str(directory)}

    def audit(self) -> dict:
        return _plain(self._require().audit())
