"""Gatekeeper: deterministic inbox protection engine for Anna."""

from .engine import analyze, analyze_text, message_from_text, priority_key, safe_excerpt  # noqa: F401
from . import ledger  # noqa: F401

__version__ = "0.1.1"
