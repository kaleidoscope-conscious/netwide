"""Tests for the AETHER Omega control-plane bridge (offline, no network)."""

from __future__ import annotations

import pytest

from sum_organism.aether_bridge import AetherBridge, AetherError


def _bridge() -> AetherBridge:
    bridge = AetherBridge(seed=7, memory_size=64)
    if not bridge.available()["kernel"]:
        pytest.skip(f"AETHER kernel unavailable: {bridge.error}")
    return bridge


def test_relational_and_epistemic_roundtrip() -> None:
    bridge = _bridge()
    bridge.assert_fact("rain", "causes", "wet_ground", confidence=0.9, source_id="obs1")
    bridge.assert_fact("wet_ground", "indicates", "slippery", confidence=0.7, source_id="obs2")

    paths = bridge.query("rain", "slippery", max_depth=3)
    assert paths["count"] >= 1
    assert any("wet_ground" in p.get("entities", []) for p in paths["paths"])

    assessment = bridge.assess("rain", "causes", "wet_ground")
    assert assessment["status"] in {"supported", "contested", "unknown", "doubted"}
    assert 0.0 <= float(assessment["posterior"]) <= 1.0


def test_record_verification_updates_ledger_and_counterexamples() -> None:
    bridge = _bridge()
    before = bridge.audit()["ledger_events"]
    bridge.record_verification("artifact:demo", False, counterexample={"stdout": "mismatch"})
    after = bridge.audit()
    assert after["ledger_events"] > before
    assert after["counterexamples"] >= 1


def test_unified_cycle_accepts_128d_latent() -> None:
    bridge = _bridge()
    vec = [0.01 * (i - 64) for i in range(128)]
    merged = bridge.unified_cycle(vec)
    assert isinstance(merged, dict)
    for key in ("surprise", "novelty", "retrieval_confidence", "routing_mass"):
        assert key in merged
    assert 0.0 <= float(merged["retrieval_confidence"]) <= 1.0


def test_unified_cycle_rejects_wrong_dim() -> None:
    bridge = _bridge()
    with pytest.raises(AetherError):
        bridge.unified_cycle([0.0] * 8)


def test_induce_recovers_linear_model() -> None:
    bridge = _bridge()
    training = [((x,), 3 * x + 2) for x in (-2, -1, 0, 1, 2)]
    holdout = [((x,), 3 * x + 2) for x in (4, 5)]
    result = bridge.induce(training, holdout, max_cost=7)
    assert result["verified"] is True
    assert "3" in result["expression"] and "2" in result["expression"]


def test_export_mind_spore(tmp_path) -> None:
    bridge = _bridge()
    text = (("the spore carries a mind across any medium. the medium is variable but the mind is invariant. "
             "a signed spore proves provenance not truth and the cortex decides what to believe. ") * 3)
    bridge.train_lm(text, cycles=3, visits=40)
    out = bridge.export_spore(tmp_path / "mind.spore")
    assert out["ok"] is True
    assert out["bytes"] > 0
    assert isinstance(out["sha256"], str) and len(out["sha256"]) == 64


def test_active_experiment_selects_discriminating_probe() -> None:
    bridge = _bridge()
    hypotheses = [
        {"name": "only_x", "predicts": ["x"], "prior": 1.0},
        {"name": "only_y", "predicts": ["y"], "prior": 1.0},
        {"name": "all", "predicts": ["x", "y"], "prior": 1.0},
        {"name": "none", "predicts": [], "prior": 0.5},
    ]
    calls: list[str] = []

    def oracle(probe: str) -> bool:
        calls.append(probe)
        return probe == "x"

    report = bridge.identify(hypotheses, ["x", "y"], oracle, max_rounds=2)
    assert report["complete"] is True
    assert report["surviving"] == ["only_x"]
    assert calls  # AETHER actually ran a probe
    assert all(row["input"] in {"x", "y"} for row in report["experiments"])


def test_counterfactual_intervenes() -> None:
    bridge = _bridge()
    out = bridge.counterfactual(
        {"energy": (("fuel", "efficiency"), "fuel * efficiency")},
        {"fuel": 10, "efficiency": 0.8},
        {"fuel": 2},
    )
    assert out["values"]["energy"] == pytest.approx(1.6)
    assert out["changed"]["energy"] == [8.0, 1.6]


def test_save_load_roundtrip_preserves_ledger(tmp_path) -> None:
    bridge = _bridge()
    bridge.record_verification("artifact:persist", True)
    bridge.save(tmp_path / "state")
    before = bridge.audit()["ledger_events"]

    restored = AetherBridge(seed=7, memory_size=64)
    if not restored.available()["kernel"]:
        pytest.skip(f"AETHER kernel unavailable: {restored.error}")
    restored.load(tmp_path / "state")
    assert restored.audit()["ledger_events"] == before

