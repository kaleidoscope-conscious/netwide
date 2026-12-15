from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

# Support running as `pytest tests/test_unravel_bridge.py` from inside the package dir.
_PKG_PARENT = Path(__file__).resolve().parents[2]
if str(_PKG_PARENT) not in sys.path:
    sys.path.insert(0, str(_PKG_PARENT))

from sum_organism.config import SumConfig
from sum_organism.unravel_bridge import UnravelBridge


def _make_bridge(tmp_path: Path) -> UnravelBridge:
    cfg = SumConfig(
        work_dir=tmp_path / "work",
        spool_dir=tmp_path / "spool",
        signing_key_path=tmp_path / "keys" / "k.key",
    )
    return UnravelBridge(cfg)


def _require_pipeline(bridge: UnravelBridge) -> None:
    info = bridge.available()
    if not info.get("pipeline"):
        pytest.skip(f"Unravel pipeline unavailable: {info.get('error')}")


def test_available_shape(tmp_path: Path) -> None:
    bridge = _make_bridge(tmp_path)
    info = bridge.available()
    assert isinstance(info, dict)
    assert set(["pipeline", "sandbox", "llm", "error"]).issubset(info.keys())
    assert isinstance(info["pipeline"], bool)
    assert isinstance(info["sandbox"], bool)
    assert isinstance(info["llm"], bool)
    assert info["error"] is None or isinstance(info["error"], str)


def test_validate_files_ok_and_bad(tmp_path: Path) -> None:
    bridge = _make_bridge(tmp_path)
    _require_pipeline(bridge)

    root = tmp_path / "app"
    ok = bridge.validate_files(root, {"hello.py": "print('hi')\n"}, stack="python")
    assert ok["all_ok"] is True
    assert ok["files"]["hello.py"]["status"] == "ok"
    assert ok["files"]["hello.py"]["errors"] == []
    assert ok["errors"] == []
    assert (root / "hello.py").read_text(encoding="utf-8") == "print('hi')\n"

    bad = bridge.validate_files(root, {"bad.py": "def (:\n"}, stack="python")
    assert bad["all_ok"] is False
    assert bad["files"]["bad.py"]["status"] == "failed"
    assert bad["files"]["bad.py"]["errors"]
    # aggregate errors should mention the path
    assert any(e["path"] == "bad.py" for e in bad["errors"])


def test_validate_files_main_py_contract(tmp_path: Path) -> None:
    bridge = _make_bridge(tmp_path)
    _require_pipeline(bridge)

    root = tmp_path / "app2"
    # main.py missing top-level app should fail deterministic check
    bad = bridge.validate_files(root, {"main.py": "print('no app')\n"}, stack="python")
    assert bad["all_ok"] is False
    assert any("top-level `app`" in err for err in bad["files"]["main.py"]["errors"])


def test_write_files_uses_safe_path(tmp_path: Path) -> None:
    bridge = _make_bridge(tmp_path)
    _require_pipeline(bridge)

    root = tmp_path / "safe"
    written = bridge.write_files(root, {"a/b.txt": "hello", "c.py": "x=1\n"})
    assert sorted(written) == ["a/b.txt", "c.py"]
    assert (root / "a" / "b.txt").read_text(encoding="utf-8") == "hello"
    assert (root / "c.py").read_text(encoding="utf-8") == "x=1\n"


def test_write_files_rejects_escape(tmp_path: Path) -> None:
    bridge = _make_bridge(tmp_path)
    _require_pipeline(bridge)

    root = tmp_path / "safe2"
    with pytest.raises(Exception):
        bridge.write_files(root, {"../escape.txt": "nope"})


def test_sandbox_boot_reports_unavailable_when_missing(tmp_path: Path) -> None:
    bridge = _make_bridge(tmp_path)
    # If sandbox module is missing, should report unavailable gracefully.
    info = bridge.available()
    if info.get("sandbox"):
        pytest.skip("Sandbox module present; this test targets missing-sandbox path")
    result = asyncio.run(bridge.sandbox_boot("job123", str(tmp_path / "app")))
    assert result["available"] is False
    assert "error" in result
