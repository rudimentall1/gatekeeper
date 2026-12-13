"""Gatekeeper Agent: standalone (Anna-independent) front end for the Gatekeeper rule engine.

Stdlib only. The engine package is reused in place from executas/gatekeeper-inbox.
"""
import sys
from pathlib import Path

_ENGINE_DIR = str(Path(__file__).resolve().parents[1] / "executas" / "gatekeeper-inbox")
if _ENGINE_DIR not in sys.path:
    sys.path.insert(0, _ENGINE_DIR)

__version__ = "0.1.0"
