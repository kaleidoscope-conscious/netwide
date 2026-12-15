"""Composition layer for the SUM organism.

Implements the closed loop:
    sense -> invent -> mimic -> verify -> attest -> propagate

All imports of sibling bridges are lazy so this module can be imported even
when a bridge file is missing or its upstream dependencies are unavailable.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .config import SumConfig


def _jsonable(value: Any) -> Any:
    """Best-effort conversion to JSON-serialisable data."""
    try:
        json.dumps(value)
        return value
    except Exception:
        if isinstance(value, Path):
            return str(value)
        if isinstance(value, dict):
            return {str(k): _jsonable(v) for k, v in value.items()}
        if isinstance(value, (list, tuple, set)):
            return [_jsonable(v) for v in value]
        return repr(value)


def _step(name: str, ok: bool, **data: Any) -> dict[str, Any]:
    step = {"step": name, "ok": bool(ok)}
    step.update(_jsonable(data))
    return step


def _mimic_signals(report: Any) -> tuple[bool, bool]:
    """Extract ``(any_behavioural_match, any_transpiled)`` from known shapes.

    The canonical ``code_weaver.mimic`` report is::

        {"mimics": {lang: {"transpiled": bool, "ran": bool, "matches": bool}}}

    Older/other shapes (``matches`` list, ``results`` map, top-level
    ``transpiled``) are also handled so the detector does not silently drop a
    genuine behavioural match.
    """
    has_match = False
    has_transpiled = False
    if not isinstance(report, dict):
        return has_match, has_transpiled

    mimics = report.get("mimics")
    if isinstance(mimics, dict):
        for value in mimics.values():
            if isinstance(value, dict):
                if value.get("matches") is True:
                    has_match = True
                if value.get("transpiled"):
                    has_transpiled = True

    if report.get("ok") is True:
        has_match = True

    matches = report.get("matches")
    if isinstance(matches, list):
        has_match = has_match or any(bool(m) for m in matches)
    elif isinstance(matches, dict):
        has_match = has_match or any(bool(v) for v in matches.values())

    results = report.get("results")
    if isinstance(results, dict):
        for value in results.values():
            if isinstance(value, dict):
                if value.get("match") is True or value.get("verified") is True or value.get("ok") is True:
                    has_match = True
                if value.get("transpiled") or value.get("code") or value.get("output"):
                    has_transpiled = True
            elif value:
                has_match = True

    transpiled = report.get("transpiled")
    if isinstance(transpiled, dict) and transpiled:
        has_transpiled = True
    elif isinstance(transpiled, list) and transpiled:
        has_transpiled = True

    return has_match, has_transpiled


class SumOrganism:
    """Runs one sense/invent/mimic/verify/attest/propagate cycle."""

    def __init__(self, config: SumConfig | None = None) -> None:
        self.config = (config or SumConfig()).ensure()
        self._aether_bridge = None
        self._redteam_bridge = None

    def _make_spore_bridge(self):
        from .spore_bridge import SporeBridge

        return SporeBridge(config=self.config)

    def _make_mimic_bridge(self):
        from .mimic_bridge import MimicBridge

        return MimicBridge(timeout=self.config.mimic_timeout)

    def _make_unravel_bridge(self):
        from .unravel_bridge import UnravelBridge

        return UnravelBridge(config=self.config)

    def _make_field_bridge(self):
        from .field_bridge import FieldBridge

        return FieldBridge()

    def _sense_field(self) -> dict[str, Any]:
        """Run the real Tier VI F-chain step so `sense` is not just oracle state.

        Degrades cleanly when the native library is absent: this is a *deepening*
        of sensing, not a hard dependency of the loop.
        """
        try:
            field = self._make_field_bridge()
            status = field.available()
            if not status.get("lib"):
                return {"available": False, "detail": _jsonable(status)}
            report = field.sense(n=512, k_dim=8)
            return {
                "available": True,
                "coherence": report["coherence"],
                "diag": _jsonable(report["diag"]),
                "latent": _jsonable(report["latent"]),
                "tfvpp": _jsonable(report["tfvpp"]),
            }
        except Exception as e:  # never break the loop on the deep layer
            return {"available": False, "error": str(e)}

    def _make_aether_bridge(self):
        """Return the *same* cortex instance for every stage of the organism.

        The cortex is the control plane: the kernel that senses must be the
        kernel that verifies, retains counterexamples and attests. A per-stage
        ``AetherBridge()`` would throw that accumulated state away. State is
        loaded from / saved to ``work_dir/cortex_state`` so successive runs
        sharing a work dir continue the same epistemic history.
        """
        if self._aether_bridge is not None:
            return self._aether_bridge
        from .aether_bridge import AetherBridge

        bridge = AetherBridge()
        state_dir = self.config.work_dir / "cortex_state"
        if (state_dir / "state.json").is_file():
            try:
                bridge.load(state_dir)
            except Exception as e:  # a corrupt snapshot must not kill the loop
                bridge.error = f"cortex load failed: {type(e).__name__}: {e}"
        self._aether_bridge = bridge
        return bridge

    def _make_redteam_bridge(self):
        """Return the red-team bridge, lazily constructed and cached."""
        if self._redteam_bridge is not None:
            return self._redteam_bridge
        from .redteam_bridge import RedTeamBridge

        self._redteam_bridge = RedTeamBridge(config=self.config)
        return self._redteam_bridge

    def _sense_cortex(self) -> dict[str, Any]:
        """Feed the 128-d Tier VI latent into AETHER's ``unified_cycle``.

        This is the sensorium -> cortex seam: the field's last-frame latent is
        the sensory vector; the cortex returns surprise/novelty/retrieval and
        the merged relational/Kaleidoscope state.
        """
        try:
            aether = self._make_aether_bridge()
            status = aether.available()
            if not status.get("kernel"):
                return {"available": False, "detail": _jsonable(status)}
            field = self._make_field_bridge()
            if not field.available().get("lib"):
                return {"available": False, "error": "field bridge unavailable"}
            report = field.sense(n=512, k_dim=128)
            merged = aether.unified_cycle(report["latent"])
            return {"available": True, "latent_dim": len(report["latent"]), "cycle": merged}
        except Exception as e:  # cortex is an enhancement, not a hard dependency
            return {"available": False, "error": str(e)}

    async def run(
        self,
        brief: dict,
        *,
        concept: str | None = None,
        languages: list[str] | None = None,
        offline_files: dict[str, str] | None = None,
        run_sandbox: bool = False,
        redteam_auth: Any = None,
    ) -> dict[str, Any]:
        """Execute the organism loop and return a JSON-serialisable report."""
        steps: list[dict[str, Any]] = []
        report: dict[str, Any] = {
            "ok": False,
            "concept": concept or (brief.get("name") if isinstance(brief, dict) else None),
            "brief": _jsonable(brief),
            "work_dir": str(self.config.work_dir),
            "spool_dir": str(self.config.spool_dir),
            "steps": steps,
        }

        # ------------------------------------------------------------------
        # 1. SENSE
        # ------------------------------------------------------------------
        spore = None
        spore_available: dict[str, Any] = {}
        sense_data: dict[str, Any] = {}
        reward: float | None = None
        snapshot: dict[str, Any] | None = None
        try:
            spore = self._make_spore_bridge()
            try:
                spore_available = _jsonable(spore.available())
            except Exception as e:
                spore_available = {"error": str(e)}
            try:
                sense_data = _jsonable(spore.sense())
            except Exception as e:
                sense_data = {"error": str(e)}
            try:
                reward_val = spore.reward()
                reward = float(reward_val)
            except Exception as e:
                reward = None
                sense_data.setdefault("reward_error", str(e))
            try:
                snap = spore.snapshot()
                snapshot = _jsonable(snap) if isinstance(snap, dict) else {"value": _jsonable(snap)}
            except Exception as e:
                snapshot = {"error": str(e)}
            # Deep sensing: drive the compiled Tier VI F-chain over a carrier.
            field_sense = self._sense_field()
            # Cortex: feed the 128-d latent into AETHER's unified cycle.
            cortex_sense = self._sense_cortex()
            steps.append(
                _step(
                    "sense",
                    True,
                    available=spore_available,
                    sense=sense_data,
                    reward=reward,
                    snapshot=snapshot,
                    field=field_sense,
                    cortex=cortex_sense,
                )
            )
        except Exception as e:
            steps.append(
                _step(
                    "sense",
                    False,
                    error=str(e),
                    note="Spore unavailable; continuing in degraded mode.",
                )
            )

        # ------------------------------------------------------------------
        # 2. INVENT
        # ------------------------------------------------------------------
        root = self.config.work_dir / "generated" / str(report["concept"] or "artifact")
        root.mkdir(parents=True, exist_ok=True)
        invent_files: dict[str, str] = {}
        invent_validation: dict[str, Any] = {}
        invent_ok = False
        sandbox_result: dict[str, Any] | None = None
        try:
            unravel = self._make_unravel_bridge()
            if offline_files:
                try:
                    written = unravel.write_files(root, offline_files)
                except Exception:
                    # Fall back to direct write if bridge method fails.
                    written = []
                    for rel, content in offline_files.items():
                        p = root / rel
                        p.parent.mkdir(parents=True, exist_ok=True)
                        p.write_text(content, encoding="utf-8")
                        written.append(str(p))
                try:
                    invent_validation = _jsonable(unravel.validate_files(root, offline_files, stack="python"))
                except Exception as e:
                    invent_validation = {"ok": False, "error": str(e)}
                invent_files = dict(offline_files)
                validation_ok = bool(invent_validation.get("ok", True)) if isinstance(invent_validation, dict) else True
                # Offline invention succeeds when requested files were written; validation is advisory.
                invent_ok = len(invent_files) > 0
                steps.append(
                    _step(
                        "invent",
                        invent_ok,
                        mode="offline",
                        root=str(root),
                        files=_jsonable(list(invent_files.keys())),
                        written=_jsonable(written),
                        validation=invent_validation,
                        validation_ok=validation_ok,
                    )
                )
            else:
                gen = await unravel.generate(brief, root)
                gen = _jsonable(gen) if isinstance(gen, dict) else {"result": _jsonable(gen)}
                invent_files = gen.get("files") if isinstance(gen.get("files"), dict) else {}
                # Some generators may not return file contents; discover on disk.
                if not invent_files:
                    for p in sorted(root.rglob("*.py")):
                        try:
                            invent_files[str(p.relative_to(root))] = p.read_text(encoding="utf-8")
                        except Exception:
                            pass
                invent_validation = gen.get("validation", {})
                invent_ok = bool(gen.get("ok", False))
                if run_sandbox:
                    try:
                        job_id = str(gen.get("job_id") or report["concept"] or "sum-job")
                        sandbox_result = _jsonable(await unravel.sandbox_boot(job_id, root))
                    except Exception as e:
                        sandbox_result = {"ok": False, "error": str(e)}
                steps.append(
                    _step(
                        "invent",
                        invent_ok,
                        mode="generate",
                        root=str(root),
                        files=_jsonable(list(invent_files.keys())),
                        validation=_jsonable(invent_validation),
                        generate=_jsonable({k: v for k, v in gen.items() if k != "files"}),
                        sandbox=_jsonable(sandbox_result),
                    )
                )
        except Exception as e:
            steps.append(_step("invent", False, mode="offline" if offline_files else "generate", root=str(root), error=str(e)))

        # ------------------------------------------------------------------
        # 3. MIMIC
        # ------------------------------------------------------------------
        mimic_report: dict[str, Any] = {}
        mimic_ok = False
        source_path: Path | None = None
        try:
            # Choose first generated .py file.
            py_candidates: list[Path] = []
            if invent_files:
                for name in invent_files.keys():
                    if name.endswith(".py"):
                        py_candidates.append(root / name)
            if not py_candidates:
                py_candidates = sorted(root.rglob("*.py"))
            source_path = py_candidates[0] if py_candidates else None

            if source_path is None or not source_path.exists():
                steps.append(_step("mimic", False, error="No Python source file found to mimic.", root=str(root)))
            else:
                mimic = self._make_mimic_bridge()
                source = source_path.read_text(encoding="utf-8")
                outdir = self.config.work_dir / "mimic" / str(report["concept"] or "artifact")
                outdir.mkdir(parents=True, exist_ok=True)
                langs = list(languages or ["python", "javascript"])

                # --- AETHER control plane: choose the next probe ---------------
                # The cortex holds competing hypotheses about which languages
                # will reproduce the artifact's behaviour and picks the language
                # that maximally discriminates them. The oracle is a real
                # executed mimic match, so elimination is behavioural.
                per_language: dict[str, dict] = {}

                def run_language(lang: str) -> bool:
                    if lang in per_language:
                        return bool(_mimic_signals(per_language[lang])[0])
                    try:
                        r = mimic.mimic(source, outdir / lang, languages=[lang], execute=True)
                    except TypeError:
                        r = mimic.mimic(source, outdir / lang, languages=[lang])
                    r = _jsonable(r) if isinstance(r, dict) else {"result": _jsonable(r)}
                    per_language[lang] = r
                    return bool(_mimic_signals(r)[0])

                experiment: dict[str, Any] = {}
                try:
                    aether = self._make_aether_bridge()
                    if aether.available().get("kernel") and len(langs) >= 2:
                        hypotheses = [
                            {"name": f"only:{langs[0]}", "predicts": [langs[0]], "prior": 1.0},
                            {"name": f"only:{langs[1]}", "predicts": [langs[1]], "prior": 1.0},
                            {"name": "all_languages", "predicts": langs, "prior": 0.7},
                            {"name": "no_language", "predicts": [], "prior": 0.3},
                        ]
                        experiment = aether.identify(hypotheses, langs, run_language, max_rounds=len(langs))
                    else:
                        for lang in langs:
                            run_language(lang)
                except Exception as e:  # cortex planning is not a hard dependency
                    experiment = {"error": f"{type(e).__name__}: {e}"}
                    for lang in langs:
                        run_language(lang)

                # Completeness: run any language AETHER did not need to probe so
                # the requested report covers every target. These are marked as
                # post-hoc, not cortex-selected.
                aether_probes = [row.get("input") for row in experiment.get("experiments", [])]
                post_hoc = []
                for lang in langs:
                    if lang not in aether_probes:
                        run_language(lang)
                        post_hoc.append(lang)

                mimic_report = {
                    "mimics": {
                        lang: (r.get("mimics", {}).get(lang, r) if isinstance(r, dict) else r)
                        for lang, r in per_language.items()
                    },
                    "aether_experiment": experiment,
                    "aether_probes": aether_probes,
                    "post_hoc_probes": post_hoc,
                }
                mimic_ok = _mimic_signals(mimic_report)[0]
                steps.append(
                    _step(
                        "mimic",
                        mimic_ok,
                        source=str(source_path),
                        output_dir=str(outdir),
                        languages=_jsonable(langs),
                        report=mimic_report,
                        cortex_experiment=_jsonable(experiment),
                    )
                )
        except Exception as e:
            steps.append(
                _step(
                    "mimic",
                    False,
                    source=str(source_path) if source_path else None,
                    error=str(e),
                )
            )

        # ------------------------------------------------------------------
        # 4. VERIFY
        # ------------------------------------------------------------------
        try:
            mimic_has_match, mimic_has_transpiled = _mimic_signals(mimic_report)
            # Honesty: only an executed behavioural match counts as verified.
            # Transpilation alone is recorded but is NOT semantic proof.
            verified = bool(invent_ok and mimic_has_match)
            # Cortex: record the verification (and any counterexample) in AETHER's
            # ledger/mirror so memory and metareliability actually update.
            cortex_verification: dict[str, Any] = {}
            try:
                aether = self._make_aether_bridge()
                if aether.available().get("kernel"):
                    claim = f"artifact:{report['concept'] or 'artifact'}"
                    recorded = aether.record_verification(
                        claim,
                        verified,
                        counterexample=None if verified else {"mimic_has_match": mimic_has_match},
                        kind="mimic",
                        provenance="behavioural",
                    )
                    cortex_verification = {"claim": claim, "recorded": recorded}
                else:
                    cortex_verification = {"available": False, "error": aether.error}
            except Exception as e:
                cortex_verification = {"available": False, "error": str(e)}
            steps.append(
                _step(
                    "verify",
                    verified,
                    invent_ok=invent_ok,
                    mimic_has_match=mimic_has_match,
                    mimic_has_transpiled=mimic_has_transpiled,
                    cortex=cortex_verification,
                    note="Verification is behavioural only for executed mimics; transpilation alone is not semantic proof.",
                )
            )
        except Exception as e:
            steps.append(_step("verify", False, error=str(e)))
            verified = False

        # ------------------------------------------------------------------
        # 5. ATTEST
        # ------------------------------------------------------------------
        spore_id = None
        try:
            if spore is None:
                raise RuntimeError("Spore bridge unavailable")
            available = spore_available if isinstance(spore_available, dict) else {}
            manager_available = bool(available.get("manager"))
            if not manager_available:
                steps.append(
                    _step(
                        "attest",
                        False,
                        skipped=True,
                        reason="Spore manager unavailable",
                        available=_jsonable(available),
                    )
                )
            else:
                concept_name = concept or (brief.get("name") if isinstance(brief, dict) else None) or "sum-artifact"
                spores_dir = self.config.work_dir / "spores"
                spores_dir.mkdir(parents=True, exist_ok=True)
                created = spore.create(concept_name, output_dir=spores_dir)
                created = _jsonable(created) if isinstance(created, dict) else {"result": _jsonable(created)}
                # Common id locations
                spore_id = None
                if isinstance(created, dict):
                    spore_id = created.get("spore_id") or created.get("id")
                    spore_obj = created.get("spore")
                    if spore_id is None and isinstance(spore_obj, dict):
                        spore_id = spore_obj.get("spore_id") or spore_obj.get("id")
                if not spore_id:
                    raise RuntimeError(f"Spore create did not return an id: {created}")
                geometry: dict[str, Any] = {}
                try:
                    manifest = created.get("manifest") if isinstance(created, dict) else None
                    if isinstance(manifest, dict):
                        from .geometry_bridge import GeometryBridge

                        geo = GeometryBridge()
                        if geo.available()["compiler"]:
                            geometry = geo.verify_manifest(
                                manifest,
                                self.config.work_dir / "geometry" / str(concept_name),
                                concept=str(concept_name),
                            )
                        else:
                            geometry = {"ok": False, "error": geo.error}
                except Exception as e:  # geometry scoring is evidence, not a gate
                    geometry = {"ok": False, "error": str(e)}

                # Cortex snapshot: train the control plane's memory on the
                # artifact and export a portable mind-spore. This is *additional*
                # provenance (a hashable cortex state), not a rewrite of the
                # signed SDF spore body.
                mind_spore: dict[str, Any] = {}
                try:
                    aether = self._make_aether_bridge()
                    if aether.available().get("kernel"):
                        text = ""
                        try:
                            if source_path is not None and source_path.exists():
                                text = source_path.read_text(encoding="utf-8", errors="ignore")
                        except Exception:
                            text = ""
                        if len(text.split()) < 30:
                            frame = (
                                "the cortex observes the artifact, forms a claim, designs a test, "
                                "checks the outcome against the claim, and retains any counterexample. "
                            )
                            text = (text + "\n" + frame * 4).strip()
                        aether.train_lm(text, cycles=2, visits=24)
                        slug = "".join(c if (c.isalnum() or c in "-_.") else "_" for c in str(concept_name))
                        mind_path = self.config.work_dir / "cortex" / f"{slug}.spore"
                        mind_spore = aether.export_spore(mind_path)
                        mind_spore["note"] = "cortex snapshot; signed spore body remains Spore's SDF artifact"
                    else:
                        mind_spore = {"ok": False, "error": aether.error}
                except Exception as e:  # mind-spore is an enhancement, not a gate
                    mind_spore = {"ok": False, "error": str(e)}

                record_value = reward if reward is not None else (1.0 if verified else 0.0)
                recorded = spore.record(spore_id, value=record_value)
                recorded = _jsonable(recorded) if isinstance(recorded, dict) else {"result": _jsonable(recorded)}
                attested = True
                steps.append(
                    _step(
                        "attest",
                        True,
                        concept=concept_name,
                        spore_id=spore_id,
                        reward=record_value,
                        created=created,
                        recorded=recorded,
                        geometry=_jsonable(geometry),
                        mind_spore=_jsonable(mind_spore),
                    )
                )
        except Exception as e:
            # If it was a deliberate skip we already recorded; otherwise record failure.
            if not steps or steps[-1].get("step") != "attest":
                steps.append(_step("attest", False, error=str(e), spore_id=spore_id))

        # ------------------------------------------------------------------
        # 6. PROPAGATE
        # ------------------------------------------------------------------
        try:
            if spore is None:
                raise RuntimeError("Spore bridge unavailable")
            available = spore_available if isinstance(spore_available, dict) else {}
            if not spore_id:
                steps.append(
                    _step(
                        "propagate",
                        False,
                        skipped=True,
                        reason="No spore_id to propagate (attestation unavailable or failed).",
                    )
                )
            elif not bool(available.get("manager")) and not bool(available.get("mesh")):
                # propagate may still work in some implementations; but be honest.
                propagated = spore.propagate(spore_id, target_dir=self.config.spool_dir)
                propagated = _jsonable(propagated) if isinstance(propagated, dict) else {"result": _jsonable(propagated)}
                ok = bool(propagated.get("ok", True)) if isinstance(propagated, dict) else True
                steps.append(_step("propagate", ok, spore_id=spore_id, target_dir=str(self.config.spool_dir), result=propagated))
            else:
                propagated = spore.propagate(spore_id, target_dir=self.config.spool_dir)
                propagated = _jsonable(propagated) if isinstance(propagated, dict) else {"result": _jsonable(propagated)}
                ok = bool(propagated.get("ok", True)) if isinstance(propagated, dict) else True
                steps.append(_step("propagate", ok, spore_id=spore_id, target_dir=str(self.config.spool_dir), result=propagated))
        except Exception as e:
            if not steps or steps[-1].get("step") != "propagate":
                steps.append(_step("propagate", False, error=str(e), spore_id=spore_id))

        # ------------------------------------------------------------------
        # 7. REDTEAM (authorization-gated effector layer for the sovereign platform)
        # ------------------------------------------------------------------
        class AuthorizationError(ValueError):
            pass

        redteam_result: dict[str, Any] = {}
        try:
            redteam = self._make_redteam_bridge()
            # Inventory is read-only and needs no authorization.
            redteam_result["inventory"] = redteam.inventory()
            redteam_result["available"] = redteam.available()

            # Plan + execute only when a valid authorization is supplied.
            if redteam_auth is not None:
                from .redteam_bridge import Authorization, ScopeError

                auth = redteam_auth if isinstance(redteam_auth, Authorization) else None
                if auth is None:
                    raise AuthorizationError("redteam_auth must be a redteam.Authorization object")
                if auth.is_expired():
                    raise AuthorizationError("redteam authorization has expired")

                lab_targets = ["127.0.0.1"]
                # Plan the next probes using AETHER active-experiment design.
                plan = redteam.plan(auth, targets=lab_targets, dry_run=True)
                redteam_result["plan"] = plan

                # Execute a bounded lattice step to demonstrate the platform
                # behaving as designed, scoped to the lab.
                exec_res = redteam.execute(
                    auth, "lattice_step", target="127.0.0.1", lattice_steps=20,
                )
                redteam_result["execute"] = exec_res

                # If the platform is degraded, attempt repair of missing modules.
                if redteam_result["inventory"].get("health_score", 1.0) < 1.0:
                    repair_res = redteam.repair(auth, targets=list(redteam.REPAIR_TARGETS)[:3])
                    redteam_result["repair"] = repair_res

            else:
                redteam_result["plan"] = {"skipped": True, "reason": "no redteam authorization provided"}
                redteam_result["execute"] = {"skipped": True, "reason": "no redteam authorization provided"}
                redteam_result["repair"] = {"skipped": True, "reason": "no redteam authorization provided"}

        except ScopeError as e:
            redteam_result = {
                "available": False,
                "error": f"scope violation: {e}",
                "plan": {"skipped": True, "reason": str(e)},
                "execute": {"skipped": True, "reason": str(e)},
                "repair": {"skipped": True, "reason": str(e)},
            }
        except AuthorizationError as e:
            redteam_result = {
                "available": False,
                "error": f"authorization: {e}",
                "plan": {"skipped": True, "reason": str(e)},
                "execute": {"skipped": True, "reason": str(e)},
                "repair": {"skipped": True, "reason": str(e)},
            }
        except Exception as e:  # redteam is an effector layer, never a hard dependency
            redteam_result = {
                "available": False,
                "error": f"{type(e).__name__}: {e}",
                "plan": {"skipped": True, "reason": str(e)},
                "execute": {"skipped": True, "reason": str(e)},
                "repair": {"skipped": True, "reason": str(e)},
            }

        steps.append(_step("redteam", bool(redteam_result.get("inventory", {}).get("root_exists")), **redteam_result))

        # Top-level status: core loop is successful when invention produced files.
        # Verification/attestation/propagation/redteam may degrade.
        step_map = {s.get("step"): s for s in steps if isinstance(s, dict)}
        report["invented"] = bool(step_map.get("invent", {}).get("ok"))
        report["verified"] = bool(step_map.get("verify", {}).get("ok"))
        report["attested"] = bool(step_map.get("attest", {}).get("ok"))
        report["propagated"] = bool(step_map.get("propagate", {}).get("ok"))
        report["redteam_ok"] = bool(step_map.get("redteam", {}).get("ok"))
        field_sense = step_map.get("sense", {}).get("field") or {}
        report["field_coherence"] = field_sense.get("coherence")
        cortex_sense = step_map.get("sense", {}).get("cortex") or {}
        report["cortex_available"] = cortex_sense.get("available")
        cycle = cortex_sense.get("cycle") or {}
        report["cortex_surprise"] = cycle.get("surprise") if isinstance(cycle, dict) else None
        geometry = step_map.get("attest", {}).get("geometry") or {}
        report["geometry_fitness"] = geometry.get("fitness")
        mimic_step = step_map.get("mimic", {})
        mimic_payload = mimic_step.get("report") if isinstance(mimic_step.get("report"), dict) else {}
        report["mimic_probes"] = mimic_payload.get("aether_probes")
        report["mimic_post_hoc"] = mimic_payload.get("post_hoc_probes")
        exp = mimic_payload.get("aether_experiment") if isinstance(mimic_payload.get("aether_experiment"), dict) else {}
        report["cortex_surviving"] = exp.get("surviving")
        report["degraded"] = any(not s.get("ok", False) for s in steps)
        report["ok"] = bool(report["invented"])

        # Persist the cortex so the next run sharing this work dir continues the
        # same epistemic history (ledger, mirror, counterexamples, memory).
        cortex_state: dict[str, Any] = {}
        try:
            aether = getattr(self, "_aether_bridge", None)
            if aether is not None and aether.available().get("kernel"):
                saved = aether.save(self.config.work_dir / "cortex_state")
                audit = aether.audit() if isinstance(aether.audit(), dict) else {}
                cortex_state = {
                    "saved": saved,
                    "ledger_valid": audit.get("ledger_valid"),
                    "ledger_events": audit.get("ledger_events"),
                    "counterexamples": audit.get("counterexamples"),
                    "epistemic_claims": audit.get("epistemic_claims"),
                }
        except Exception as e:
            cortex_state = {"ok": False, "error": str(e)}
        report["cortex_state"] = _jsonable(cortex_state)
        return report
