"""Offline smoke test for the SUM organism composition layer.

This test must not require Spore/Mimic/Unravel upstream deps to be installed.
It exercises the orchestrator with offline_files and asserts the loop records
all steps. If sibling bridge modules are missing, the orchestrator should
degrade gracefully and the test asserts the errors were recorded.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

# Support running as `cd /home/jg/sum_organism && python3 -m pytest tests/test_smoke.py`.
_PKG_ROOT = Path(__file__).resolve().parents[1]
if str(_PKG_ROOT.parent) not in sys.path:
    sys.path.insert(0, str(_PKG_ROOT.parent))

from sum_organism.config import SumConfig
from sum_organism.orchestrator import SumOrganism


SAMPLE = """\
def add(a, b):
    return a + b


def greet(name):
    return f"Hello, {name}!"


if __name__ == "__main__":
    print(add(2, 3))
    print(greet("SUM"))
"""


def test_offline_smoke(tmp_path: Path) -> None:
    config = SumConfig(
        work_dir=tmp_path / "work",
        spool_dir=tmp_path / "spool",
        signing_key_path=tmp_path / "key" / "spore_signing.key",
    )
    organism = SumOrganism(config=config)
    brief = {
        "name": "smoke-artifact",
        "summary": "Offline smoke test artifact",
        "stack": "python",
        "features": ["add", "greet"],
    }

    report = asyncio.run(
        organism.run(
            brief,
            concept="smoke-artifact",
            offline_files={"main.py": SAMPLE},
            languages=["python", "javascript"],
        )
    )

    # Report must be JSON-serialisable.
    dumped = json.dumps(report)
    loaded = json.loads(dumped)
    assert isinstance(loaded, dict)

    steps = report.get("steps")
    assert isinstance(steps, list)
    names = [s.get("step") for s in steps]
    for required in ["sense", "invent", "mimic", "verify", "attest", "propagate"]:
        assert required in names, f"missing step {required!r} in {names!r}"

    step_map = {s["step"]: s for s in steps if isinstance(s, dict) and "step" in s}

    # Invent should succeed in offline mode (we provided files directly).
    # If the unravel bridge module is missing, orchestrator records an error but
    # still writes files via fallback in our implementation; accept either a
    # successful invent or an explicit error record.
    invent = step_map["invent"]
    assert isinstance(invent, dict)
    assert "ok" in invent
    if not invent.get("ok"):
        # Degraded path: must have an error recorded.
        assert "error" in invent
    else:
        assert invent.get("mode") == "offline"

    # Mimic step must include a report (possibly an error report).
    mimic = step_map["mimic"]
    assert isinstance(mimic, dict)
    assert "ok" in mimic
    # When mimic bridge is present, report should be a dict; when missing, error.
    assert ("report" in mimic) or ("error" in mimic)

    # Verify/attest/propagate must exist and be well-formed.
    for name in ["verify", "attest", "propagate"]:
        s = step_map[name]
        assert isinstance(s.get("ok"), bool)

    # Top-level keys
    assert "ok" in report
    assert "work_dir" in report
    assert "spool_dir" in report
