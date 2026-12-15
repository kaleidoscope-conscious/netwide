"""Integration smoke tests for the SUM spore and mimic bridges.

These tests exercise the *real* upstream modules when they are importable and
skip with a clear message when they are not.  Run with:

    cd /home/jg/sum_organism && python3 -m pytest tests/test_bridges.py -q
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

# Import ``sum_organism`` as a package regardless of the pytest rootdir.
_PKG_DIR = Path(__file__).resolve().parents[1]
_REPO_ROOT = _PKG_DIR.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from sum_organism.config import SumConfig  # noqa: E402
from sum_organism.mimic_bridge import MimicBridge  # noqa: E402
from sum_organism.spore_bridge import SporeBridge  # noqa: E402


SAMPLE_SOURCE = '''def classify(x):
    if x > 100:
        return "high"
    if x > 10:
        return "medium"
    return "low"


for n in [5, 50, 500]:
    print(n, classify(n))
'''


def test_mimic_javascript_transpiles(tmp_path):
    """A tiny script must transpile to JavaScript (no compiler required)."""

    bridge = MimicBridge(timeout=30.0)
    try:
        report = bridge.mimic(
            SAMPLE_SOURCE,
            str(tmp_path / "mimic"),
            languages=["python", "javascript"],
            execute=True,
        )
    except RuntimeError as exc:  # code_weaver not importable
        pytest.skip(str(exc))

    assert set(report) >= {"original", "reference", "mimics"}
    assert Path(report["original"]).is_file()
    # Comparing the original run is part of the behaviour-rebuild contract.
    assert report["reference"] is not None
    assert report["reference"]["ok"] is True

    javascript = report["mimics"]["javascript"]
    assert javascript["transpiled"] is True
    assert Path(javascript["path"]).is_file()
    assert report["mimics"]["python"]["transpiled"] is True


def test_mimic_file_roundtrip(tmp_path):
    """``mimic_file`` reads the source and annotates the report."""

    source_path = tmp_path / "classify.py"
    source_path.write_text(SAMPLE_SOURCE, encoding="utf-8")

    bridge = MimicBridge(timeout=30.0)
    try:
        report = bridge.mimic_file(
            str(source_path),
            str(tmp_path / "mimic_file"),
            languages=["python"],
            execute=False,
        )
    except RuntimeError as exc:
        pytest.skip(str(exc))

    assert report["source_path"] == str(source_path)
    assert report["mimics"]["python"]["transpiled"] is True
    assert "javascript" in bridge.languages


def test_spore_bridge_smoke(tmp_path):
    """Sense/reward always work; lifecycle works when the manager is present."""

    config = SumConfig(
        work_dir=tmp_path / "work",
        spool_dir=tmp_path / "spool",
        signing_key_path=tmp_path / "keys" / "spore_signing.key",
        mimic_timeout=30.0,
        max_files=10,
    )
    bridge = SporeBridge(config)

    state = bridge.available()
    assert set(state) >= {"manager", "mesh", "oracle", "error"}

    # Read-only accessors degrade gracefully and never break the loop.
    assert isinstance(bridge.snapshot(), dict)
    assert isinstance(bridge.reward(), float)
    assert isinstance(bridge.sense(), dict)

    if not state["manager"]:
        pytest.skip(f"SporeManager unavailable: {state['error']}")

    created = bridge.create("smoke-test", str(tmp_path / "spores"))
    assert created["spore_id"]
    assert created.get("manifest")  # enriched from the manager's active record
    assert Path(created["output_dir"]).is_dir()

    recorded = bridge.record(created["spore_id"], 0.75)
    assert recorded["reward"] == pytest.approx(0.75)

    propagated = bridge.propagate(
        created["spore_id"], str(tmp_path / "propagated")
    )
    assert propagated["spore_id"] == created["spore_id"]
    assert propagated["status"] in {"propagated", "exported"}
    assert propagated["packet_size"] > 0
