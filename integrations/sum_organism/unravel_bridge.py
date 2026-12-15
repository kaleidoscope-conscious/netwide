"""Bridge to the local Unravel AI pipeline/sandbox.

This module is a thin adapter: it imports Unravel lazily so importing this
module never crashes when optional dependencies (aiohttp/fastapi/docker) are
missing. All real work is delegated to /home/jg/unravel_ai.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Any, Optional

from .config import SumConfig, UNRAVEL_AI_DIR


def _ensure_unravel_on_path() -> None:
    path = str(UNRAVEL_AI_DIR)
    if path not in sys.path:
        sys.path.insert(0, path)


class UnravelBridge:
    """Lazy bridge around unravel_ai.pipeline / llm / sandbox."""

    def __init__(self, config: SumConfig | None = None) -> None:
        self.config = (config or SumConfig()).ensure()
        self._pipeline = None
        self._llm_mod = None
        self._sandbox_mod = None
        self._import_error: str | None = None
        self._sandbox_error: str | None = None
        self._llm_error: str | None = None
        self._load()

    def _load(self) -> None:
        _ensure_unravel_on_path()
        try:
            import pipeline as pipeline_mod  # type: ignore

            self._pipeline = pipeline_mod
        except Exception as e:  # pragma: no cover - exercised via available()
            self._pipeline = None
            self._import_error = f"{type(e).__name__}: {e}"

        try:
            import llm as llm_mod  # type: ignore

            self._llm_mod = llm_mod
        except Exception as e:
            self._llm_mod = None
            self._llm_error = f"{type(e).__name__}: {e}"

        try:
            import sandbox as sandbox_mod  # type: ignore

            self._sandbox_mod = sandbox_mod
        except Exception as e:
            self._sandbox_mod = None
            self._sandbox_error = f"{type(e).__name__}: {e}"

    def available(self) -> dict:
        """Report which Unravel components imported successfully."""
        llm_ok = self._llm_mod is not None
        # LLM constructor may still fail (missing env); reflect importability.
        return {
            "pipeline": self._pipeline is not None,
            "sandbox": self._sandbox_mod is not None,
            "llm": llm_ok,
            "error": self._import_error or self._llm_error or self._sandbox_error,
        }

    def _require_pipeline(self):
        if self._pipeline is None:
            raise RuntimeError(
                f"Unravel pipeline unavailable: {self._import_error or 'unknown import error'}"
            )
        return self._pipeline

    async def generate(self, brief: dict, root: str, llm: Any = None) -> dict:
        """Generate an app via the Unravel pipeline.

        Args:
            brief: Raw brief dict; validated via pipeline.validate_brief.
            root: Target/root directory passed to pipeline.new_job.
            llm: Optional LLM instance. When None, constructs pipeline/llm.LLM().

        Returns:
            Dict with job_id, root, brief, files, errors, ok.
        """
        pipeline = self._require_pipeline()
        validated = pipeline.validate_brief(brief)
        job = pipeline.new_job(Path(root), validated)
        if llm is None:
            if self._llm_mod is None:
                raise RuntimeError(f"Unravel LLM unavailable: {self._llm_error}")
            llm = self._llm_mod.LLM()
        await pipeline.run_build(job, llm, asyncio.Semaphore(1))
        files = list(job.results.keys())
        errors = {
            path: result.get("errors", [])
            for path, result in job.results.items()
            if result.get("errors")
        }
        ok = job.status == "done" and not any(
            r.get("status") == "failed" for r in job.results.values()
        )
        return {
            "job_id": job.id,
            "root": str(job.root),
            "brief": validated,
            "files": files,
            "errors": errors,
            "ok": ok,
            "status": job.status,
        }

    async def sandbox_boot(self, job_id: str, root: str) -> dict:
        """Start a Docker sandbox for a generated python app if available."""
        if self._sandbox_mod is None:
            return {"available": False, "error": self._sandbox_error or "sandbox module missing"}
        sandbox_cls = getattr(self._sandbox_mod, "Sandbox", None)
        if sandbox_cls is None:
            return {"available": False, "error": "Sandbox class not found"}
        try:
            sandbox = sandbox_cls()
        except Exception as e:
            return {"available": False, "error": f"{type(e).__name__}: {e}"}

        # Prefer an explicit availability probe when present.
        available_check = getattr(sandbox, "available", None)
        if callable(available_check):
            try:
                is_available = available_check()
                if asyncio.iscoroutine(is_available):
                    is_available = await is_available
                if not is_available:
                    return {"available": False, "error": "Docker sandbox not available"}
            except Exception as e:
                return {"available": False, "error": f"{type(e).__name__}: {e}"}

        start = getattr(sandbox, "start", None)
        if not callable(start):
            return {"available": False, "error": "Sandbox.start not available"}
        try:
            info = start(job_id, Path(root))
            if asyncio.iscoroutine(info):
                info = await info
            if isinstance(info, dict):
                return {"available": True, **info}
            return {"available": True, "info": info}
        except Exception as e:
            # SandboxUnavailable and other runtime errors are reported, not raised.
            return {"available": False, "error": f"{type(e).__name__}: {e}"}

    def write_files(self, root: str, files: dict[str, str]) -> list[str]:
        """Write files under root using pipeline._safe_write when available.

        Falls back to a local safe writer only if pipeline is missing.
        Returns the list of written relative paths.
        """
        root_path = Path(root)
        root_path.mkdir(parents=True, exist_ok=True)
        written: list[str] = []
        pipeline = self._pipeline
        safe_write = getattr(pipeline, "_safe_write", None) if pipeline is not None else None
        for rel, content in files.items():
            if callable(safe_write):
                safe_write(root_path, rel, content)
            else:
                self._local_safe_write(root_path, rel, content)
            written.append(rel)
        return written

    @staticmethod
    def _local_safe_write(root: Path, rel: str, content: str) -> None:
        dest = (root / rel).resolve()
        root_resolved = root.resolve()
        if root_resolved != dest and root_resolved not in dest.parents:
            raise ValueError(f"path escapes root: {rel}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")

    def validate_files(self, root: str, files: dict[str, str], stack: str = "python") -> dict:
        """Deterministically validate files with NO LLM.

        Writes files with pipeline._safe_write (or local fallback), then runs
        pipeline.validate_file for each file. Returns per-file results and an
        aggregate all_ok flag.
        """
        pipeline = self._require_pipeline()
        written = self.write_files(root, files)
        all_paths = set(written)
        validate_file = getattr(pipeline, "validate_file", None)
        if not callable(validate_file):
            raise RuntimeError("pipeline.validate_file not found")

        async def _run() -> dict[str, dict[str, Any]]:
            results: dict[str, dict[str, Any]] = {}
            for rel in written:
                content = files[rel]
                errors, notes = await validate_file(rel, content, all_paths)
                status = "failed" if errors else ("unchecked" if notes else "ok")
                results[rel] = {
                    "status": status,
                    "errors": list(errors),
                    "notes": list(notes),
                    "stack": stack,
                }
            return results

        results = _run_sync(_run())
        flat_errors: list[dict[str, Any]] = []
        for rel, result in results.items():
            for err in result.get("errors", []):
                flat_errors.append({"path": rel, "error": err})
        all_ok = all(r.get("status") != "failed" for r in results.values()) and len(results) > 0
        return {
            "files": results,
            "all_ok": all_ok,
            "errors": flat_errors,
            "root": str(Path(root)),
            "stack": stack,
        }


def _run_sync(coro):
    """Run an async coroutine from sync context."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)

    # If we're already in a running loop (unlikely for this sync API), run in a
    # dedicated thread to avoid 'asyncio.run() cannot be called from a running
    # event loop'.
    import concurrent.futures

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
        return ex.submit(asyncio.run, coro).result()
