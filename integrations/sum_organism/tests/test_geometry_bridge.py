"""Tests for the SDF fitness gate (Python WCompiler), offline only."""

from __future__ import annotations

import pytest

from sum_organism.geometry_bridge import GeometryBridge, GeometryError


def _bridge() -> GeometryBridge:
    bridge = GeometryBridge()
    if not bridge.available()["compiler"]:
        pytest.skip(f"w_compiler unavailable: {bridge.error}")
    return bridge


def test_verify_sdf_scores_a_body(tmp_path) -> None:
    bridge = _bridge()
    report = bridge.verify(
        "mountain",
        tmp_path / "geo",
        center=(0.0, 0.0, 0.0),
        radius=1.0,
        primitive="sphere",
    )
    assert 0.0 <= report["fitness"] <= 1.0
    assert isinstance(report["checks"], dict)
    assert report["checks"].get("sdf_wire_roundtrip") is True
    assert report["checks"].get("spore_id_stable") is True


def test_verify_manifest_requires_sdf(tmp_path) -> None:
    bridge = _bridge()
    with pytest.raises(GeometryError):
        bridge.verify_manifest({"concept": "x"}, tmp_path)


def test_unknown_primitive_falls_back_to_sphere(tmp_path) -> None:
    bridge = _bridge()
    report = bridge.verify("thing", tmp_path / "geo2", primitive="not-a-primitive")
    assert isinstance(report["fitness"], float)
