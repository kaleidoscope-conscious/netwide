"""Shared filesystem layout and tunables for the SUM organism.

All paths point at the *canonical* source trees discovered during the audit.
Keep this module dependency-free so every bridge can import it cheaply.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

# --- Canonical source roots -------------------------------------------------
# /home/jg/spore (2) is the newest silicone-wave workspace (435M); it contains
# the `silicone_wave` package and the perception/carrier-mesh core.
SILICONE_WAVE_ROOT = Path("/home/jg/spore (2)")
SILICONE_SEED_DIR = SILICONE_WAVE_ROOT / "silicone_wave" / "silicon_seed"
PERCEPTION_CORE = SILICONE_WAVE_ROOT / "silicone_wave" / "perception" / "core"

# golden_spore provides FieldOracle + the integration seam (SporeManager wiring).
GOLDEN_SPORE_SRC = Path("/home/jg/silicon-seed/golden_spore/src")

# Current, runnable Unravel app (FastAPI + pipeline + Docker sandbox).
UNRAVEL_AI_DIR = Path("/home/jg/unravel_ai")

# AETHER Omega: the cognition / falsification kernel (the "cortex").
# NOTE: the *newest* tree lives under the misleading "1.2.0" parent and has
# cube.py + supernodes.py; the nested "AETHER_Omega_1.3.0/" copy is older.
AETHER_ROOT = Path("/home/jg/AETHER_Omega_1.2.0/aether_omega_1_1")

# --- Package-local state ----------------------------------------------------
PACKAGE_DIR = Path(__file__).resolve().parent
DEFAULT_WORKDIR = PACKAGE_DIR / "run"
DEFAULT_SPOOL = DEFAULT_WORKDIR / "spool"
DEFAULT_KEY = PACKAGE_DIR / ".keys" / "spore_signing.key"


@dataclass
class SumConfig:
    """Tunables for one organism instance."""

    work_dir: Path = DEFAULT_WORKDIR
    spool_dir: Path = DEFAULT_SPOOL
    signing_key_path: Path = DEFAULT_KEY
    mimic_timeout: float = 120.0
    max_files: int = 10

    def ensure(self) -> "SumConfig":
        """Create the state directories if they do not exist."""
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.spool_dir.mkdir(parents=True, exist_ok=True)
        self.signing_key_path.parent.mkdir(parents=True, exist_ok=True)
        return self
