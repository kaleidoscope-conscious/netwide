"""SUM: Spore + Unravel + Mimic, with AETHER Ω as the cortex.

A wiring layer that composes the *existing* Spore, Unravel, Mimic and AETHER Ω
implementations into one closed loop:

    sense -> invent -> mimic -> verify -> attest -> propagate

Nothing here re-implements or mutates the original projects; it imports them
and connects their public APIs.
"""

from __future__ import annotations

__version__ = "0.2.0"
__all__ = ["config"]
