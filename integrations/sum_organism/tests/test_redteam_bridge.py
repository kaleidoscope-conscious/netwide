"""Hermetic tests for the red-team bridge.

Uses tmp_path for audit log / backups and a fake platform root so no real
system is touched. Tests authorization gating, scope enforcement, dry-run
planning, bounded execution, and repair with backup/rollback.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import time
from pathlib import Path

import pytest

from sum_organism.config import SumConfig
from sum_organism.redteam_bridge import (
    Authorization,
    AuthorizationError,
    RedTeamBridge,
    ScopeError,
)


FAKE_PLATFORM = Path(__file__).parent / "fake_redteam_platform"


def _write_fake_platform(tmp_path: Path) -> Path:
    root = tmp_path / "platform"
    root.mkdir(parents=True, exist_ok=True)
    (root / "sovereign_operator.py").write_text(
        "import asyncio\n"
        'class SovereignCore:\n'
        "    def __init__(self, node_count=1024):\n"
        "        self.node_count = node_count\n"
        "        self.gcl = 0.0\n"
        "    def step(self, dt=0.05):\n"
        "        self.gcl = min(1.0, self.gcl + 0.1)\n"
        '\n'
        "class SovereignOperator:\n"
        '    def __init__(self, target_network="192.168.1.0/24"):\n'
        "        self.target_network = target_network\n"
        '        self.tactical = type("T", (), {"planner": type("P", (), '
        '{"current_phase": type("Ph", (), {"name": "RECONNAISSANCE"})()})()})\n'
        '\n'
        "    async def run_mission(self):\n"
        "        await asyncio.sleep(0.01)\n"
        "        self.tactical.planner.current_phase.name = 'CLEANUP_EXIT'\n",
        encoding="utf-8",
    )
    (root / "sovereign_prime.py").write_text(
        "import asyncio\n"
        'class SovereignPrime:\n'
        "    def __init__(self, target_network='192.168.1.0/24'):\n"
        "        self.target_network = target_network\n"
        "        self.gcl = 0.0\n"
        "        self.nodes = {}\n"
        '        self.planner = type("P", (), {"current_phase": type("Ph", (), {"name": "RECONNAISSANCE"})()})()\n'
        "\n"
        "    async def run_mission(self):\n"
        "        await asyncio.sleep(0.01)\n"
        "        self.planner.current_phase.name = 'CLEANUP_EXIT'\n",
        encoding="utf-8",
    )
    # A broken entrypoint that fails to import (missing dep).
    (root / "sovereign_offensive_system.py").write_text(
        "from capabilities.nation_state import NationStatePenetration\n",
        encoding="utf-8",
    )
    return root


def _auth(tmp_path: Path, scope=("192.168.12.0/24", "127.0.0.1"), ttl=3600.0) -> Authorization:
    return Authorization(owner="test", scope=scope, expiry=time.time() + ttl)


def test_inventory_no_auth_required(tmp_path):
    bridge = RedTeamBridge(platform_root=_write_fake_platform(tmp_path), config=SumConfig(work_dir=tmp_path / "work"))
    inv = bridge.inventory()
    assert inv["root_exists"] is True
    assert "sovereign_operator" in inv["entrypoints"]
    assert inv["entrypoints"]["sovereign_operator"]["imports"] is True
    assert inv["entrypoints"]["sovereign_offensive_system"]["imports"] is False
    assert 0.0 <= inv["health_score"] <= 1.0


def test_plan_without_auth_is_denied(tmp_path):
    bridge = RedTeamBridge(config=SumConfig(work_dir=tmp_path / "work"))
    with pytest.raises(AuthorizationError):
        bridge.plan("not-an-auth", targets=["127.0.0.1"])


def test_plan_expired_auth_is_denied(tmp_path):
    bridge = RedTeamBridge(config=SumConfig(work_dir=tmp_path / "work"))
    expired = Authorization(owner="test", scope=("127.0.0.1",), expiry=time.time() - 1)
    with pytest.raises(AuthorizationError):
        bridge.plan(expired, targets=["127.0.0.1"])


def test_plan_out_of_scope_target_is_denied(tmp_path):
    bridge = RedTeamBridge(config=SumConfig(work_dir=tmp_path / "work"))
    auth = Authorization(owner="test", scope=("10.0.0.0/8",), expiry=time.time() + 3600)
    with pytest.raises(ScopeError):
        bridge.plan(auth, targets=["192.168.12.99"])


def test_plan_dry_run_returns_plan(tmp_path):
    bridge = RedTeamBridge(config=SumConfig(work_dir=tmp_path / "work"))
    auth = Authorization(owner="test", scope=("192.168.12.0/24", "127.0.0.1"), expiry=time.time() + 3600)
    plan = bridge.plan(auth, targets=["192.168.12.1", "127.0.0.1"], dry_run=True)
    assert plan["authorized"] is True
    assert plan["dry_run"] is True
    assert plan["targets"] == ["192.168.12.1", "127.0.0.1"]
    assert "aether_plan" in plan
    audit = bridge.audit_tail(5)
    assert any(r["action"] == "plan" and r["decision"] == "allowed" for r in audit)


def test_execute_out_of_scope_is_denied(tmp_path):
    bridge = RedTeamBridge(config=SumConfig(work_dir=tmp_path / "work"))
    auth = Authorization(owner="test", scope=("10.0.0.0/8",), expiry=time.time() + 3600)
    with pytest.raises(ScopeError):
        bridge.execute(auth, "inventory", target="192.168.12.99")


def test_execute_inventory_ok(tmp_path):
    bridge = RedTeamBridge(platform_root=_write_fake_platform(tmp_path), config=SumConfig(work_dir=tmp_path / "work"))
    auth = Authorization(owner="test", scope=("127.0.0.1",), expiry=time.time() + 3600)
    res = bridge.execute(auth, "inventory", target="127.0.0.1")
    assert res["ok"] is True
    assert res["action"] == "inventory"


def test_execute_lattice_step_ok(tmp_path):
    bridge = RedTeamBridge(platform_root=_write_fake_platform(tmp_path), config=SumConfig(work_dir=tmp_path / "work"))
    auth = Authorization(owner="test", scope=("127.0.0.1",), expiry=time.time() + 3600)
    res = bridge.execute(auth, "lattice_step", target="127.0.0.1", lattice_steps=3)
    assert res["ok"] is True
    assert res["gcl"] > 0
    assert res["steps"] == 3


def test_execute_external_target_rejected(tmp_path):
    bridge = RedTeamBridge(config=SumConfig(work_dir=tmp_path / "work"))
    auth = Authorization(
        owner="test", scope=("192.168.12.0/24",), expiry=time.time() + 3600, allow_external=False
    )
    with pytest.raises(ScopeError):
        bridge.execute(auth, "inventory", target="8.8.8.8")


def test_execute_external_allowed_when_allow_external(tmp_path):
    bridge = RedTeamBridge(config=SumConfig(work_dir=tmp_path / "work"))
    auth = Authorization(
        owner="test", scope=("8.8.8.8",), expiry=time.time() + 3600, allow_external=True
    )
    res = bridge.execute(auth, "inventory", target="8.8.8.8")
    assert res["ok"] is True


def test_repair_creates_module_with_backup(tmp_path):
    platform = _write_fake_platform(tmp_path)
    target = platform / "new_module.py"
    bridge = RedTeamBridge(platform_root=platform, config=SumConfig(work_dir=tmp_path / "work"))
    auth = Authorization(owner="test", scope=("127.0.0.1",), expiry=time.time() + 3600)

    result = bridge.repair(auth, targets=["new_module.py"])
    # "new_module.py" is not a known repair target -> denied.
    assert result["results"]["new_module.py"]["ok"] is False


def test_repair_known_target_generates_and_applies(tmp_path):
    platform = _write_fake_platform(tmp_path)
    bridge = RedTeamBridge(platform_root=platform, config=SumConfig(work_dir=tmp_path / "work"))
    auth = Authorization(owner="test", scope=("127.0.0.1",), expiry=time.time() + 3600)

    result = bridge.repair(auth, targets=["godmode_unified.py"])
    r = result["results"]["godmode_unified.py"]
    assert r["ok"] is True, r
    assert r["backed_up"] is None  # file did not exist before
    applied = platform / "godmode_unified.py"
    assert applied.is_file()
    # It imports cleanly.
    import importlib.util

    spec = importlib.util.spec_from_file_location("rt_godmode_unified", applied)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    assert hasattr(mod, "NationStatePenetration")


def test_repair_backups_existing_file(tmp_path):
    platform = _write_fake_platform(tmp_path)
    target = platform / "godmode_unified.py"
    target.write_text("# original content\n", encoding="utf-8")
    bridge = RedTeamBridge(platform_root=platform, config=SumConfig(work_dir=tmp_path / "work"))
    auth = Authorization(owner="test", scope=("127.0.0.1",), expiry=time.time() + 3600)

    result = bridge.repair(auth, targets=["godmode_unified.py"])
    r = result["results"]["godmode_unified.py"]
    assert r["ok"] is True, r
    assert r["backed_up"] is not None
    assert Path(r["backed_up"]).read_text() == "# original content\n"


def test_audit_tail_records_actions(tmp_path):
    bridge = RedTeamBridge(config=SumConfig(work_dir=tmp_path / "work"))
    auth = Authorization(owner="test", scope=("127.0.0.1",), expiry=time.time() + 3600)
    bridge.plan(auth, targets=["127.0.0.1"])
    tail = bridge.audit_tail(3)
    assert len(tail) >= 1
    assert tail[-1]["action"] == "plan"
    assert tail[-1]["actor"] == "test"


def test_available_degrades_without_platform(tmp_path):
    bridge = RedTeamBridge(platform_root=tmp_path / "does_not_exist", config=SumConfig(work_dir=tmp_path / "work"))
    avail = bridge.available()
    assert avail["root_exists"] is False
    inv = bridge.inventory()
    assert inv["health_score"] == 0.0
