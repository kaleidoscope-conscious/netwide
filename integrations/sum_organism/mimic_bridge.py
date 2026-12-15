"""Bridge between the SUM organism and silicone-wave ``code_weaver``.

``code_weaver`` lives as a top-level module inside the silicon-seed directory,
so the import is lazy: the bridge can be constructed (and report a clear
error) even when the upstream source tree is missing.

The bridge only forwards to the existing public API:

    code_weaver.mimic(source, output_dir, languages=..., execute=..., timeout=...)
    code_weaver.CodeWeaver().transpile(source, language)
    code_weaver.CodeWeaver().languages
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Sequence

try:  # package import: sum_organism.mimic_bridge
    from .config import SILICONE_SEED_DIR
except ImportError:  # top-level import: mimic_bridge (tests / ad-hoc use)
    from config import SILICONE_SEED_DIR  # type: ignore[no-redef]


def _ensure_on_path(path: Path | str) -> None:
    """Append *path* to ``sys.path`` once, without shadowing local modules."""

    text = str(path)
    if text not in sys.path:
        sys.path.append(text)


class MimicBridge:
    """Lazy, robust wrapper around ``code_weaver``."""

    def __init__(self, timeout: float = 120.0) -> None:
        self.timeout = float(timeout)
        self._module: Any | None = None
        self._error: str | None = None

    # -- availability -----------------------------------------------------
    @property
    def error(self) -> str | None:
        """Last import error, if ``code_weaver`` could not be loaded."""

        return self._error

    def _load(self) -> Any:
        """Import ``code_weaver`` on first use; raise a clear RuntimeError."""

        if self._module is not None:
            return self._module
        try:
            _ensure_on_path(SILICONE_SEED_DIR)
            import code_weaver  # type: ignore[import-not-found]

            self._module = code_weaver
            self._error = None
            return code_weaver
        except Exception as exc:  # pragma: no cover - depends on host layout
            self._error = f"{type(exc).__name__}: {exc}"
            raise RuntimeError(
                "MimicBridge unavailable: cannot import code_weaver from "
                f"{SILICONE_SEED_DIR} ({self._error})"
            ) from exc

    @property
    def languages(self) -> list[str]:
        """Languages the local weaver can emit (``code_weaver`` order)."""

        module = self._load()
        return list(module.CodeWeaver().languages)

    # -- operations -------------------------------------------------------
    def transpile(self, source: str, language: str) -> str:
        """Transpile *source* to *language* without executing it."""

        module = self._load()
        if not isinstance(language, str) or not language:
            raise ValueError("language must be a non-empty string")
        return module.CodeWeaver().transpile(source, language)

    def mimic(
        self,
        source: str,
        output_dir: str,
        languages: Sequence[str] | None = None,
        execute: bool = True,
    ) -> dict:
        """Rebuild *source* in each language and compare observed behaviour."""

        module = self._load()
        destination = Path(output_dir)
        destination.mkdir(parents=True, exist_ok=True)
        selected = list(languages) if languages is not None else None
        return module.mimic(
            source,
            str(destination),
            languages=selected,
            execute=execute,
            timeout=self.timeout,
        )

    def mimic_file(
        self,
        path: str,
        output_dir: str,
        languages: Sequence[str] | None = None,
        execute: bool = True,
    ) -> dict:
        """Read a Python file and run :meth:`mimic` on its contents."""

        source_path = Path(path)
        source = source_path.read_text(encoding="utf-8")
        report = dict(
            self.mimic(source, output_dir, languages=languages, execute=execute)
        )
        report["source_path"] = str(source_path)
        return report


__all__ = ["MimicBridge"]
