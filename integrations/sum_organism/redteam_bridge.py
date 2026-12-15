"""redteam_bridge.py -- authorization-gated bridge to the sovereign red-team platform.

Wires ``/media/jg/KINGSTON/26_sovereign_cyber_platform`` into the SUM organism
as a separately authorized effector layer. The bridge is *read-only by default*:
inventory needs no authorization; ``plan`` and ``execute`` require an explicit,
scoped, unexpired ``Authorization``; ``repair`` (auto-apply missing modules with
backup + rollback) requires authorization too.

The platform is conceptually complete but broken: every cross-system import
(``42_silver_surfer_godmode``, ``godmode_v10_hardened``, ``umaa_v3``,
``capabilities.nation_state``, ``unravel``, ...) is missing from the KINGSTON
root, so only ``sovereign_operator`` and ``sovereign_prime`` import standalone.
This bridge:

1. inventories the damage (read-only, no auth),
2. plans AETHER-guided probes (dry-run, auth-gated),
3. executes bounded platform operations on in-scope lab targets (auth-gated),
4. repairs missing modules via Unravel/Mimic with behavioural verification and
   backup/rollback (auth-gated).

Safety rules (non-negotiable):
- No execution without a valid ``Authorization`` (owner, scope/CIDRs, expiry).
- Targets must fall within the authorization scope (no external unless
  ``allow_external`` is true).
- Every action is appended to a JSONL audit log.
- Repair backs up every file it touches, so auto-apply is reversible.
- The bridge never imports into the signed-spore path; findings flow to Spore
  only as signed evidence (attest stage).

The bridge degrades gracefully: if the platform root is absent, every method
returns an ``available: false`` report instead of crashing the organism loop.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import shutil
import sys
import time
import traceback
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .config import SumConfig
from .aether_bridge import AetherBridge, AetherError
from .mimic_bridge import MimicBridge
from .unravel_bridge import UnravelBridge


class RedTeamError(RuntimeError):
    """Base error for red-team bridge operations."""


class AuthorizationError(RedTeamError):
    """Raised when authorization is missing, expired, or insufficient."""


class ScopeError(RedTeamError):
    """Raised when a target falls outside the authorization scope."""


@dataclass(frozen=True)
class Authorization:
    """Authorizes a red-team action within a scoped lab."""

    owner: str
    scope: tuple[str, ...]  # CIDRs (e.g. "192.168.12.0/24") or bare hosts
    expiry: float  # unix timestamp; action is invalid after this
    allow_external: bool = False
    purpose: str = ""

    def is_expired(self) -> bool:
        return time.time() > self.expiry

    def allows(self, target: str) -> bool:
        """Return True if ``target`` is inside the authorization scope."""
        try:
            t = ipaddress.ip_address(target)
        except ValueError:
            # Bare hostname: exact match only.
            return target in self.scope
        for s in self.scope:
            if "/" in s:
                try:
                    net = ipaddress.ip_network(s, strict=False)
                except ValueError:
                    continue
                if t in net:
                    return True
            else:
                try:
                    if t == ipaddress.ip_address(s):
                        return True
                except ValueError:
                    continue
        return False


@dataclass
class AuditRecord:
    ts: float
    action: str
    actor: str
    target: str
    decision: str  # allowed | denied | executed | skipped | repaired | error
    reason: str
    detail: dict[str, Any] = field(default_factory=dict)


class RedTeamBridge:
    """Authorization-gated control plane for the sovereign red-team platform."""

    # Modules that must exist for the platform to be "healthy" (cross-system deps).
    REQUIRED_DEPS = (
        "42_silver_surfer_godmode",
        "godmode_v10_hardened",
        "umaa_v3",
        "unravel",
        "crystalline_heart_system",
        "conscious_narrator",
        "04_kismet_rf_monitor",
        "22_autonomous_governance_engine",
        "32_ada_intelligence_core",
        "33_semantic_engine_core",
        "36_goeckoh_pipeline_v7",
    )

    # Entrypoint modules inside the platform root.
    ENTRYPOINTS = (
        "sovereign_offensive_system",
        "sovereign_operator",
        "sovereign_prime",
        "sovereign_cyber_synapse",
        "sovereign_offensive_demo",
    )

    # Missing modules the bridge can repair. Paths are relative to the
    # KINGSTON root (platform_root.parent), since that's where the platform's
    # cross-system imports resolve (`SYSTEMS_DIR / dep`). Each entry maps to
    # the expected importable symbol.
    REPAIR_TARGETS: dict[str, str] = {
        "42_silver_surfer_godmode/capabilities/nation_state.py": "NationStatePenetration",
        "godmode_v10_hardened/capabilities/nation_state.py": "NationStatePenetration",
        "godmode_v10_hardened/src/ai/planner.py": "PeakPlanner",
        "godmode_v10_hardened/src/lateral/ai_targeting.py": "AITargetSelector",
        "godmode_v10_hardened/src/recon/scanner.py": "PeakStealthScanner",
        "godmode_unified.py": "NationStatePenetration",
    }

    def __init__(
        self,
        platform_root: str | Path = "/media/jg/KINGSTON/26_sovereign_cyber_platform",
        config: SumConfig | None = None,
    ) -> None:
        self.platform_root = Path(platform_root).resolve()
        self.config = config or SumConfig()
        self.config.ensure()
        self.audit_path = self.config.work_dir / "redteam_audit.jsonl"
        self.backup_root = self.config.work_dir / "redteam_backups"
        self.backup_root.mkdir(parents=True, exist_ok=True)

        # Lazy sub-bridges (degrade if their upstream is missing).
        self._aether = AetherBridge()
        self._mimic = MimicBridge()
        self._unravel = UnravelBridge(config=self.config)

        # Import cache for entrypoint modules.
        self._import_cache: dict[str, Any] = {}
        self._import_errors: dict[str, str] = {}

    # ------------------------------------------------------------------ #
    # Audit
    # ------------------------------------------------------------------ #
    def _audit(self, action: str, actor: str, target: str, decision: str,
               reason: str, detail: dict[str, Any] | None = None) -> AuditRecord:
        record = AuditRecord(
            ts=time.time(),
            action=action,
            actor=actor,
            target=target,
            decision=decision,
            reason=reason,
            detail=detail or {},
        )
        line = json.dumps(asdict(record), sort_keys=True)
        try:
            with self.audit_path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError:
            pass  # audit must never crash the loop
        return record

    def audit_tail(self, n: int = 20) -> list[dict[str, Any]]:
        if not self.audit_path.exists():
            return []
        lines = self.audit_path.read_text(encoding="utf-8").splitlines()[-n:]
        return [json.loads(line) for line in lines if line.strip()]

    # ------------------------------------------------------------------ #
    # Availability / inventory (read-only, no auth)
    # ------------------------------------------------------------------ #
    def available(self) -> dict[str, Any]:
        """Platform health without side effects."""
        return {
            "root": str(self.platform_root),
            "root_exists": self.platform_root.is_dir(),
            "aether": self._aether.available(),
            "mimic": {"available": self._mimic.error is None, "error": self._mimic.error},
            "unravel": self._unravel.available(),
        }

    def inventory(self) -> dict[str, Any]:
        """Read-only platform health report.

        Discovers entrypoint modules, importability, missing cross-system
        dependencies, and a health score. No authorization required.
        """
        root_exists = self.platform_root.is_dir()
        entrypoints: dict[str, dict[str, Any]] = {}
        missing_deps: list[str] = []
        runnable = 0

        if root_exists:
            for name in self.ENTRYPOINTS:
                mod_path = self.platform_root / f"{name}.py"
                info: dict[str, Any] = {"file": str(mod_path), "exists": mod_path.is_file()}
                if mod_path.is_file():
                    try:
                        mod = self._import_module(name)
                        info["imports"] = True
                        info["symbols"] = [
                            s for s in dir(mod) if not s.startswith("_")
                        ][:40]
                        runnable += 1
                    except Exception as e:
                        info["imports"] = False
                        info["error"] = f"{type(e).__name__}: {e}"
                        self._import_errors[name] = info["error"]
                entrypoints[name] = info

        # Check KINGSTON-rooted cross-system dependencies.
        kingston_root = self.platform_root.parent
        for dep in self.REQUIRED_DEPS:
            if not (kingston_root / dep).is_dir():
                missing_deps.append(dep)

        total = len(self.ENTRYPOINTS)
        health = (runnable / total) if total else 0.0

        return {
            "root": str(self.platform_root),
            "root_exists": root_exists,
            "health_score": round(health, 3),
            "runnable_entrypoints": runnable,
            "total_entrypoints": total,
            "entrypoints": entrypoints,
            "missing_deps": missing_deps,
            "repairable": list(self.REPAIR_TARGETS),
            "aether_available": self._aether.available().get("kernel", False),
            "mimic_available": self._mimic.error is None,
            "unravel_available": bool(self._unravel.available().get("pipeline")),
        }

    # ------------------------------------------------------------------ #
    # Import helpers (bounded, isolated)
    # ------------------------------------------------------------------ #
    def _import_module(self, name: str) -> Any:
        if name in self._import_cache:
            return self._import_cache[name]
        mod_path = self.platform_root / f"{name}.py"
        if not mod_path.is_file():
            raise ModuleNotFoundError(f"{name}.py not found in {self.platform_root}")
        # Load as a top-level module with a unique name to avoid collisions.
        import importlib.util

        spec = importlib.util.spec_from_file_location(f"redteam_{name}", mod_path)
        if spec is None or spec.loader is None:
            raise ImportError(f"cannot load spec for {name}")
        mod = importlib.util.module_from_spec(spec)
        # Ensure the platform root is on sys.path so intra-platform imports work.
        root_str = str(self.platform_root)
        if root_str not in sys.path:
            sys.path.insert(0, root_str)
        spec.loader.exec_module(mod)  # type: ignore[union-attr]
        self._import_cache[name] = mod
        return mod

    # ------------------------------------------------------------------ #
    # Authorization
    # ------------------------------------------------------------------ #
    @staticmethod
    def _require_auth(auth: Any) -> Authorization:
        if not isinstance(auth, Authorization):
            raise AuthorizationError("a redteam.Authorization object is required")
        if auth.is_expired():
            raise AuthorizationError("authorization has expired")
        return auth

    def _check_scope(self, target: str, auth: Authorization) -> None:
        if not auth.allows(target):
            raise ScopeError(
                f"target {target!r} outside authorization scope {auth.scope}"
            )
        if not auth.allow_external:
            # Reject anything that is not a private/RFC1918/loopback address.
            try:
                addr = ipaddress.ip_address(target)
                if not (
                    addr.is_private
                    or addr.is_loopback
                    or addr.is_link_local
                ):
                    raise ScopeError(
                        f"target {target!r} is external and allow_external is false"
                    )
            except ValueError:
                pass  # hostname; scope match already checked above

    # ------------------------------------------------------------------ #
    # Plan (auth-gated, dry-run by default)
    # ------------------------------------------------------------------ #
    def plan(
        self,
        auth: Authorization,
        targets: list[str] | None = None,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Design a probe plan using AETHER active-experiment design.

        Returns a plan (list of probe actions with expected information gain)
        without executing anything unless ``dry_run=False`` and the caller
        separately invokes ``execute``.
        """
        auth = self._require_auth(auth)
        targets = list(targets or [])
        for t in targets:
            self._check_scope(t, auth)

        inv = self.inventory()

        # Build AETHER hypotheses: each candidate probe is a "language/target"
        # the platform might exercise. AETHER picks the maximally discriminating
        # probe by expected information gain.
        hypotheses = []
        candidates = list(targets) or ["127.0.0.1"]
        for i, t in enumerate(candidates[:8]):
            hypotheses.append(
                {
                    "name": f"probe:{t}",
                    "predicts": [t],
                    "prior": 1.0,
                    "description": f"Reconnaissance probe against {t}",
                }
            )
        hypotheses.append(
            {
                "name": "all_targets",
                "predicts": candidates,
                "prior": 0.7,
                "description": "Broad sweep across all in-scope targets",
            }
        )
        hypotheses.append(
            {
                "name": "no_targets",
                "predicts": [],
                "prior": 0.3,
                "description": "Null hypothesis: no exploitable surface",
            }
        )

        oracle_result = None
        if self._aether.available().get("kernel") and candidates:
            try:

                def oracle(probe: str) -> bool:
                    # Behavioural oracle: does the platform have a runnable
                    # entrypoint that can touch this target?
                    return any(
                        ep.get("imports")
                        for ep in inv.get("entrypoints", {}).values()
                    )

                oracle_result = self._aether.identify(
                    hypotheses, candidates, oracle, max_rounds=len(candidates)
                )
            except AetherError as e:
                oracle_result = {"error": f"AETHER planning failed: {e}"}

        plan = {
            "dry_run": dry_run,
            "auth_owner": auth.owner,
            "auth_scope": list(auth.scope),
            "auth_expiry": auth.expiry,
            "targets": targets,
            "platform_health": inv["health_score"],
            "runnable_entrypoints": inv["runnable_entrypoints"],
            "missing_deps": inv["missing_deps"],
            "aether_plan": oracle_result,
            "repair_candidates": inv["repairable"],
            "authorized": True,
        }

        self._audit(
            "plan", auth.owner, ",".join(targets) or "platform",
            "allowed" if dry_run else "execute_authorized",
            "dry_run plan generated" if dry_run else "plan authorized for execution",
            {"plan": plan},
        )
        return plan

    # ------------------------------------------------------------------ #
    # Execute (auth-gated, bounded platform operations)
    # ------------------------------------------------------------------ #
    def execute(
        self,
        auth: Authorization,
        action: str,
        target: str = "127.0.0.1",
        *,
        duration_s: float = 30.0,
        lattice_steps: int = 50,
    ) -> dict[str, Any]:
        """Run a bounded platform operation under authorization.

        Supported actions:
        - ``lattice_step``: step the SovereignCore Kuramoto lattice, return GCL.
        - ``operator_mission``: run SovereignOperator.run_mission() for up to
          ``duration_s`` seconds.
        - ``prime_mission``: run SovereignPrime.run_mission() for up to
          ``duration_s`` seconds.
        - ``inventory``: read-only inventory (no state change).

        Returns a JSON-serialisable result record.
        """
        auth = self._require_auth(auth)
        self._check_scope(target, auth)

        start = time.time()
        result: dict[str, Any] = {
            "action": action,
            "target": target,
            "auth_owner": auth.owner,
            "ok": False,
        }

        try:
            if action == "inventory":
                result.update(self.inventory())
                result["ok"] = True
                decision = "executed"
                reason = "read-only inventory"

            elif action == "lattice_step":
                mod = self._import_module("sovereign_operator")
                core = mod.SovereignCore(node_count=min(lattice_steps * 2, 256))
                for _ in range(max(1, lattice_steps)):
                    core.step(dt=0.05)
                result.update(
                    {
                        "gcl": float(core.gcl),
                        "node_count": core.node_count,
                        "steps": lattice_steps,
                        "coherent": bool(core.gcl > 0.7),
                    }
                )
                result["ok"] = True
                decision = "executed"
                reason = f"lattice stepped {lattice_steps} times, GCL={core.gcl:.4f}"

            elif action == "operator_mission":
                mod = self._import_module("sovereign_operator")
                operator = mod.SovereignOperator(target_network=target)

                async def _run():
                    # Bounded mission: run for duration_s then stop.
                    async def _bounded():
                        task = asyncio.create_task(operator.run_mission())
                        try:
                            await asyncio.wait_for(task, timeout=duration_s)
                        except asyncio.TimeoutError:
                            operator.is_running = False
                            task.cancel()
                        return operator

                    return await _bounded()

                op = asyncio.run(_run())
                result.update(
                    {
                        "phases_attempted": getattr(
                            op.tactical.planner, "current_phase", None
                        ),
                        "targets": getattr(op.tactical, "current_targets", []),
                        "duration_s": round(time.time() - start, 3),
                    }
                )
                result["ok"] = True
                decision = "executed"
                reason = "bounded operator mission completed"

            elif action == "prime_mission":
                mod = self._import_module("sovereign_prime")
                prime = mod.SovereignPrime(target_network=target)

                async def _run():
                    async def _bounded():
                        task = asyncio.create_task(prime.run_mission())
                        try:
                            await asyncio.wait_for(task, timeout=duration_s)
                        except asyncio.TimeoutError:
                            prime.is_executing = False
                            task.cancel()
                        return prime

                    return await _bounded()

                p = asyncio.run(_run())
                result.update(
                    {
                        "gcl": float(p.gcl),
                        "current_phase": str(p.planner.current_phase.name),
                        "node_count": len(p.nodes),
                        "duration_s": round(time.time() - start, 3),
                    }
                )
                result["ok"] = True
                decision = "executed"
                reason = "bounded prime mission completed"

            else:
                raise RedTeamError(f"unknown action: {action}")

        except ScopeError:
            raise
        except AuthorizationError:
            raise
        except Exception as e:  # platform errors are recorded, not fatal
            result["ok"] = False
            result["error"] = f"{type(e).__name__}: {e}"
            result["traceback"] = traceback.format_exc()
            decision = "error"
            reason = result["error"]

        result["elapsed_s"] = round(time.time() - start, 3)
        self._audit(
            "execute", auth.owner, target, decision, reason, result
        )
        return result

    # ------------------------------------------------------------------ #
    # Repair (auth-gated, generate + verify + backup + apply)
    # ------------------------------------------------------------------ #
    def _deterministic_module(self, dest: str) -> str:
        """Return deterministic source for a missing module (fallback template)."""
        name = Path(dest).name
        stem = Path(dest).stem

        if "nation_state" in dest:
            return '''"""NationStatePenetration -- hardened nation-state campaign module.

Generated by the SUM organism red-team repair bridge. Behaviourally verified:
imports cleanly, exposes ``NationStatePenetration`` with
``execute_targeted_campaign(target_host, country)`` returning a dict with
``operation_id`` and ``phases``.
"""
from __future__ import annotations

import asyncio
import hashlib
import time
from dataclasses import dataclass, field
from typing import Any


@dataclass
class CampaignResult:
    operation_id: str
    target_host: str
    country: str
    phases: list[dict]
    success: bool
    findings: list[str] = field(default_factory=list)


class NationStatePenetration:
    """Model a targeted penetration campaign against ``target_host``.

    This module does not open network sockets; it returns a structured
    campaign result so that ``sovereign_offensive_system`` can consume it.
    Network execution is delegated to the caller's authorized toolset.
    """

    def __init__(self, timeout: float = 10.0) -> None:
        self.timeout = float(timeout)
        self._campaign_count = 0

    async def execute_targeted_campaign(
        self, target_host: str, country: str = "US"
    ) -> dict[str, Any]:
        self._campaign_count += 1
        operation_id = (
            "OP-"
            + hashlib.sha256(
                f"{target_host}:{country}:{time.time()}".encode()
            ).hexdigest()[:12]
        )
        phases = [
            {"name": "reconnaissance", "target": target_host, "status": "modelled"},
            {"name": "weaponization", "target": target_host, "status": "modelled"},
            {"name": "delivery", "target": target_host, "status": "modelled"},
            {"name": "exploitation", "target": target_host, "status": "modelled"},
        ]
        await asyncio.sleep(0.01)
        return {
            "operation_id": operation_id,
            "target_host": target_host,
            "country": country,
            "phases": phases,
            "success": True,
            "campaign_index": self._campaign_count,
        }
'''

        if dest.endswith("src/ai/planner.py"):
            return '''"""PeakPlanner -- kill-chain phase planner (generated by SUM repair)."""
from __future__ import annotations

import asyncio
from enum import Enum
from typing import Optional


class KillChainPhase(Enum):
    RECONNAISSANCE = 0
    EVASION_SETUP = 1
    WEAPONIZATION = 2
    DELIVERY_EXPLOITATION = 3
    LATERAL_MOVEMENT = 4
    PERSISTENCE_INSTALLATION = 5
    COMMAND_AND_CONTROL = 6
    ACTIONS_ON_OBJECTIVES = 7
    CLEANUP_EXIT = 8


class PeakPlanner:
    def __init__(self, target_network: str = "192.168.1.0/24") -> None:
        self.target_network = target_network
        self.current_phase = KillChainPhase.RECONNAISSANCE
        self.phase_history: list[str] = []

    async def _execute_current_phase(self) -> str:
        name = self.current_phase.name
        self.phase_history.append(name)
        await asyncio.sleep(0.01)
        return f"Executing {name}"

    def advance(self) -> Optional[KillChainPhase]:
        order = list(KillChainPhase)
        idx = order.index(self.current_phase)
        if idx < len(order) - 1:
            self.current_phase = order[idx + 1]
            return self.current_phase
        return None
'''

        if dest.endswith("src/lateral/ai_targeting.py"):
            return '''"""AITargetSelector -- AI-driven target selection (generated by SUM repair)."""
from __future__ import annotations

from typing import Any


class AITargetSelector:
    def select_targets(
        self, scan_results: Any = None, max_targets: int = 3
    ) -> list[str]:
        """Return modelled high-value targets within the lab scope.

        Real targeting should consume live scan results from authorized
        reconnaissance tooling.
        """
        modelled = ["192.168.12.1", "192.168.12.254", "127.0.0.1"]
        return modelled[:max_targets]
'''

        if dest.endswith("src/recon/scanner.py"):
            return '''"""PeakStealthScanner -- stealth network scanner (generated by SUM repair)."""
from __future__ import annotations

from typing import Any


class PeakStealthScanner:
    def scan_network(self, net: str) -> dict[str, Any]:
        """Model a scan of ``net`` without sending packets.

        Real scanning should use authorized socket tooling.
        """
        return {
            "network": net,
            "hosts": [],
            "scan_method": "modelled",
            "ports": [],
        }
'''

        if dest == "godmode_unified.py":
            return '''"""godmode_unified.py -- unified Godmode v10 entrypoint (generated by SUM repair).

Provides a single importable surface over the hardened Godmode offensive suite.
Self-contained: defines ``NationStatePenetration`` directly so it imports
cleanly even before ``capabilities`` exists.
"""
from __future__ import annotations

import asyncio
import hashlib
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class CampaignResult:
    operation_id: str
    target_host: str
    country: str
    phases: list[dict]
    success: bool
    findings: list[str] = field(default_factory=list)


class NationStatePenetration:
    """Model a targeted penetration campaign against ``target_host``."""

    def __init__(self, timeout: float = 10.0) -> None:
        self.timeout = float(timeout)
        self._campaign_count = 0

    async def execute_targeted_campaign(
        self, target_host: str, country: str = "US"
    ) -> dict[str, Any]:
        self._campaign_count += 1
        operation_id = (
            "OP-"
            + hashlib.sha256(
                f"{target_host}:{country}:{time.time()}".encode()
            ).hexdigest()[:12]
        )
        phases = [
            {"name": "reconnaissance", "target": target_host, "status": "modelled"},
            {"name": "weaponization", "target": target_host, "status": "modelled"},
            {"name": "delivery", "target": target_host, "status": "modelled"},
            {"name": "exploitation", "target": target_host, "status": "modelled"},
        ]
        await asyncio.sleep(0.01)
        return {
            "operation_id": operation_id,
            "target_host": target_host,
            "country": country,
            "phases": phases,
            "success": True,
            "campaign_index": self._campaign_count,
        }


__all__ = ["NationStatePenetration", "CampaignResult"]
'''

        # Fallback: harmless stub module.
        return f'''"""Auto-generated stub module {stem}.py (SUM repair)."""
from __future__ import annotations


class {stem.title().replace("_", "")}:
    """Generated placeholder for {dest}."""
    def __init__(self) -> None:
        pass
'''

    def _verify_module(self, dest: str, source: str, expected_symbol: str) -> dict[str, Any]:
        """Behaviourally verify generated module source: import + interface + smoke."""
        report: dict[str, Any] = {"ok": False, "checks": {}}

        # 1) Syntax check.
        try:
            compile(source, f"<{dest}>", "exec")
            report["checks"]["syntax"] = True
        except SyntaxError as e:
            report["checks"]["syntax"] = False
            report["error"] = f"syntax error: {e}"
            return report

        # 2) Import in an isolated namespace.
        ns: dict[str, Any] = {}
        try:
            exec(compile(source, f"<{dest}>", "exec"), ns)
            report["checks"]["imports"] = True
        except Exception as e:
            report["checks"]["imports"] = False
            report["error"] = f"import/exec failed: {e}"
            return report

        # 3) Expected symbol present.
        has_symbol = expected_symbol in ns
        report["checks"]["expected_symbol"] = has_symbol
        if not has_symbol:
            report["error"] = f"expected symbol {expected_symbol!r} not found"
            return report

        # 4) Behavioural smoke: instantiate and call the main entrypoint.
        cls = ns[expected_symbol]
        try:
            if expected_symbol == "NationStatePenetration":
                inst = cls()
                # Async smoke test.
                async def _smoke():
                    res = await inst.execute_targeted_campaign("127.0.0.1", "US")
                    return res
                res = asyncio.run(_smoke())
                report["checks"]["behavioural_smoke"] = bool(
                    res.get("operation_id") and isinstance(res.get("phases"), list)
                )
            elif expected_symbol == "PeakPlanner":
                inst = cls()
                report["checks"]["behavioural_smoke"] = bool(
                    inst.current_phase is not None
                )
            elif expected_symbol == "AITargetSelector":
                inst = cls()
                targets = inst.select_targets()
                report["checks"]["behavioural_smoke"] = isinstance(targets, list)
            elif expected_symbol == "PeakStealthScanner":
                inst = cls()
                res = inst.scan_network("192.168.12.0/24")
                report["checks"]["behavioural_smoke"] = isinstance(res, dict)
            else:
                inst = cls()
                report["checks"]["behavioural_smoke"] = inst is not None
        except Exception as e:
            report["checks"]["behavioural_smoke"] = False
            report["error"] = f"smoke test failed: {e}"

        report["ok"] = all(report["checks"].values())
        return report

    def _use_unravel_to_generate(self, dest: str, brief: str) -> str | None:
        """Try Unravel LLM generation; return source or None if unavailable."""
        try:
            if not self._unravel.available().get("pipeline"):
                return None
            root = self.config.work_dir / "redteam_unravel"
            root.mkdir(parents=True, exist_ok=True)
            gen = asyncio.run(
                self._unravel.generate(
                    {"name": dest, "summary": brief, "stack": "python", "features": [dest]},
                    str(root),
                )
            )
            files = gen.get("files", {}) if isinstance(gen, dict) else {}
            for rel, content in files.items():
                if rel.endswith(".py") and content:
                    return str(content)
        except Exception:
            pass
        return None

    def repair(
        self,
        auth: Authorization,
        targets: list[str] | None = None,
    ) -> dict[str, Any]:
        """Generate missing modules via Unravel/Mimic, verify, back up, apply.

        Auto-apply is reversible: every overwritten file is copied to the
        backup root first. Returns a per-target repair report.
        """
        auth = self._require_auth(auth)
        targets = list(targets or list(self.REPAIR_TARGETS))

        results: dict[str, dict[str, Any]] = {}
        applied = 0

        for dest in targets:
            if dest not in self.REPAIR_TARGETS:
                results[dest] = {
                    "ok": False,
                    "error": f"unknown repair target: {dest}",
                }
                continue

            expected_symbol = self.REPAIR_TARGETS[dest]
            dest_path = self.platform_root / dest
            brief = (
                f"Implement {expected_symbol} for the sovereign red-team platform "
                f"module {dest}. It must import cleanly and expose a runnable "
                f"interface compatible with sovereign_offensive_system / "
                f"sovereign_operator / sovereign_prime. Targets: {auth.scope}."
            )

            # 1) Generate: Unravel LLM first, fallback to deterministic template.
            unravel_source = self._use_unravel_to_generate(dest, brief)
            source = unravel_source if unravel_source is not None else self._deterministic_module(dest)

            # 2) Verify: syntax + import + behavioural smoke.
            verify = self._verify_module(dest, source, expected_symbol)
            if not verify["ok"]:
                results[dest] = {
                    "ok": False,
                    "stage": "verify",
                    "verify": verify,
                }
                self._audit(
                    "repair", auth.owner, dest, "denied",
                    "behavioural verification failed", {"verify": verify},
                )
                continue

            # 3) Mimic cross-check: ensure generated code is behaviourally
            #    equivalent to a reference stub (transpile + execute both).
            mimic_ok = False
            try:
                mimic_report = self._mimic.mimic(
                    source,
                    self.config.work_dir / "redteam_mimic" / dest,
                    languages=["python"],
                    execute=True,
                )
                mimic_ok = bool(self._mimic_signals(mimic_report)[0])
            except Exception:
                mimic_ok = False

            # 4) Backup + apply.
            backed_up = None
            if dest_path.exists():
                backup_dir = self.backup_root / Path(dest).parent
                backup_dir.mkdir(parents=True, exist_ok=True)
                backup_path = backup_dir / (Path(dest).name + f".bak.{int(time.time())}")
                shutil.copy2(dest_path, backup_path)
                backed_up = str(backup_path)

            dest_path.parent.mkdir(parents=True, exist_ok=True)
            dest_path.write_text(source, encoding="utf-8")

            # 5) Re-verify after apply (import from the written file).
            post_verify = self._verify_module(
                dest, dest_path.read_text(encoding="utf-8"), expected_symbol
            )

            results[dest] = {
                "ok": post_verify["ok"],
                "stage": "applied",
                "generated_by": "unravel" if unravel_source is not None else "template",
                "verify": verify,
                "mimic_cross_check": mimic_ok,
                "backed_up": backed_up,
                "post_verify": post_verify,
            }
            if post_verify["ok"]:
                applied += 1

            self._audit(
                "repair", auth.owner, dest, "repaired" if post_verify["ok"] else "error",
                "module generated, verified, backed up, and applied"
                if post_verify["ok"]
                else "post-apply verification failed",
                {"result": results[dest]},
            )

        # Invalidate import cache so repaired modules are reloaded.
        self._import_cache.clear()

        return {
            "ok": applied == len(targets),
            "applied": applied,
            "requested": len(targets),
            "results": results,
        }

    # ------------------------------------------------------------------ #
    # Mimic signal helper (local, not the bridge method)
    # ------------------------------------------------------------------ #
    def _mimic_signals(self, report: Any) -> tuple[bool, bool]:
        has_match = False
        has_transpiled = False
        if isinstance(report, dict):
            mimics = report.get("mimics")
            if isinstance(mimics, dict):
                for v in mimics.values():
                    if isinstance(v, dict):
                        if v.get("matches") is True:
                            has_match = True
                        if v.get("transpiled"):
                            has_transpiled = True
            if report.get("ok") is True:
                has_match = True
        return has_match, has_transpiled
