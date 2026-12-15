"""Tests for the native Tier VI F-chain bridge (no network, no LLM)."""

from __future__ import annotations

import math

import pytest

from sum_organism.field_bridge import FieldBridge, FieldError


def _bridge() -> FieldBridge:
    bridge = FieldBridge()
    if not bridge.available()["lib"]:
        pytest.skip(f"native F-chain unavailable: {bridge.error}")
    return bridge


def test_carrier_is_deterministic() -> None:
    a = FieldBridge.carrier(64, seed=3)
    b = FieldBridge.carrier(64, seed=3)
    assert a == b
    assert len(a[0]) == len(a[1]) == 64


def test_single_step_reports_full_chain() -> None:
    bridge = _bridge()
    xr, xi = FieldBridge.carrier(512)
    report = bridge.step(xr, xi, k_dim=8)

    assert report["ok"] is True
    assert len(report["latent"]) == 8
    diag, tfvpp = report["diag"], report["tfvpp"]

    # Kuramoto coherence is a real readout in [0, 1]; a tone is coherent.
    assert 0.0 <= diag["kuramoto_r"] <= 1.0
    assert diag["kuramoto_r"] > 0.5
    # Stabilised DMD must keep poles inside (or on) the unit disk.
    assert tfvpp["dmd_max"] <= 1.0 + 1e-6
    # Prony magnitudes are bounded for a stable signal.
    assert tfvpp["prony_max"] <= 1.0 + 1e-3
    # Entropy curvature kappa = log(win) - H must be finite/non-negative-ish.
    assert math.isfinite(diag["mean_kappa"])


def test_geometry_validation() -> None:
    bridge = _bridge()
    with pytest.raises(ValueError):
        bridge.step([0.0] * 8, k_dim=4, win=32)  # too short
    with pytest.raises(ValueError):
        bridge.step([0.0] * 64, k_dim=4, win=32, hop=64)  # hop > win


def test_missing_library_degrades() -> None:
    bridge = FieldBridge(lib_path="/nonexistent/libspore_step.so")
    assert bridge.available()["lib"] is False
    assert bridge.error
    with pytest.raises(FieldError):
        bridge.step([0.0] * 64)
