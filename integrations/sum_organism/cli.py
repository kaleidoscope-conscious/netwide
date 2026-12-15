"""CLI for running the SUM organism loop."""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path
from typing import Any

from .config import SumConfig
from .orchestrator import SumOrganism
from .redteam_bridge import Authorization


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sum-organism", description="Run the SUM organism loop.")
    p.add_argument("--brief", default="", help="Brief/summary for the invention step.")
    p.add_argument("--name", default="sum-artifact", help="Name for the artifact/brief.")
    p.add_argument("--offline", action="store_true", help="Use offline mode (no LLM generation).")
    p.add_argument(
        "--offline-file",
        default=None,
        help="Path to a .py file to use as offline_files={'main.py': content}. Implies --offline.",
    )
    p.add_argument(
        "--languages",
        default="python,javascript",
        help="Comma-separated mimic target languages (default: python,javascript).",
    )
    p.add_argument("--sandbox", action="store_true", help="Attempt sandbox boot after generation (online mode).")
    p.add_argument("--work-dir", default=None, help="Working directory for organism state/artifacts.")
    p.add_argument(
        "--redteam", action="store_true",
        help="Enable the red-team effector layer (authorizes lab-scope execution and repair).",
    )
    return p


def _load_offline_files(args: argparse.Namespace) -> dict[str, str] | None:
    if args.offline_file:
        path = Path(args.offline_file).expanduser().resolve()
        content = path.read_text(encoding="utf-8")
        # Preserve a sensible name; default to main.py for the loop's .py selection.
        name = path.name if path.name.endswith(".py") else "main.py"
        if name != "main.py":
            # Also include as main.py so mimic selection is deterministic.
            return {name: content, "main.py": content}
        return {"main.py": content}
    if args.offline:
        # Minimal built-in sample to make --offline runnable without extra files.
        return {
            "main.py": (
                "def add(a, b):\n"
                "    return a + b\n\n"
                "if __name__ == '__main__':\n"
                "    print(add(2, 3))\n"
            )
        }
    return None


def build_brief(args: argparse.Namespace) -> dict[str, Any]:
    summary = args.brief or ("Offline sample artifact" if (args.offline or args.offline_file) else "")
    features = [s.strip() for s in summary.replace(";", ",").split(",") if s.strip()] if summary else []
    return {
        "name": args.name,
        "summary": summary,
        "stack": "python",
        "features": features[:5],
    }


async def _run_async(args: argparse.Namespace) -> dict[str, Any]:
    config = SumConfig()
    if args.work_dir:
        work_dir = Path(args.work_dir).expanduser().resolve()
        config.work_dir = work_dir
        config.spool_dir = work_dir / "spool"
    config.ensure()

    brief = build_brief(args)
    offline_files = _load_offline_files(args)
    languages = [s.strip() for s in args.languages.split(",") if s.strip()]
    organism = SumOrganism(config=config)

    # Build a lab-scoped red-team authorization when requested.
    redteam_auth = None
    if args.redteam:
        import time

        redteam_auth = Authorization(
            owner="cli",
            scope=("192.168.12.0/24", "127.0.0.1/8"),
            expiry=time.time() + 86400,  # 24 hours
            allow_external=False,
            purpose="lab-scope sovereign platform integration",
        )

    return await organism.run(
        brief,
        concept=args.name,
        languages=languages,
        offline_files=offline_files,
        run_sandbox=bool(args.sandbox),
        redteam_auth=redteam_auth,
    )


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    report = asyncio.run(_run_async(args))
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
