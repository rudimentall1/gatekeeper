"""Gatekeeper Hotline: a phone number that checks a message or a payment while you talk.

Twilio ConversationRelay handles speech-to-text and text-to-speech and talks to this server over a WebSocket. The
verdict always comes from the deterministic rules (agent/ -> gatekeeper engine). An optional LLM only helps pull
the payee, amount and currency out of a noisy transcript; it can neither soften a verdict nor write the answer.
"""
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (_ROOT, os.path.join(_ROOT, "executas", "gatekeeper-inbox")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

__version__ = "0.1.0"
