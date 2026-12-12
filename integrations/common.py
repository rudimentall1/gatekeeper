"""Shared plumbing for the integrations: one place that turns engine output into short plain text."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "executas" / "gatekeeper-inbox"))

from gatekeeper import ledger as LG  # noqa: E402
from gatekeeper.engine import analyze_text  # noqa: E402

MAX_CHARS = 20_000
BADGE = {"danger": "DANGER", "check": "CHECK FIRST", "ok": "NO RED FLAGS"}
ADVICE = {
    "do_not_engage": "Don't pay, click, reply or open attachments. Open the company's official app or site yourself.",
    "verify_out_of_band": "Before paying, confirm the details by phone or on a website you already know.",
    "pay_when_due": "Looks routine.",
    "none": "Nothing to do.",
}


def check(text: str, sender: str = "") -> dict:
    """Run the rule engine on pasted text. Returns a small JSON-safe dict."""
    text = (text or "")[:MAX_CHARS]
    r = analyze_text(text, LG.new_ledger(), hint_from=(sender or "")[:200])
    return {
        "verdict": r["verdict"],
        "kind": r.get("kind"),
        "hard_rules": r.get("hard") or [],
        "findings": [{"code": f["code"], "severity": f["severity"], "evidence": f.get("evidence", {})}
                     for f in r.get("findings", []) if f.get("severity") != "info"],
        "advice": r.get("action"),
    }


def render(res: dict) -> str:
    lines = [f"{BADGE[res['verdict']]}", ADVICE.get(res.get("advice"), "")]
    if res["findings"]:
        lines.append("")
        lines.append("What the rules found:")
        for f in res["findings"][:6]:
            ev = f["evidence"]
            snippet = ev.get("snippet") or ev.get("host") or ev.get("domain") or ""
            lines.append(f"- {f['code'].replace('_', ' ')}" + (f": {str(snippet)[:80]}" if snippet else ""))
    lines.append("")
    lines.append("Text-only check: no sender headers were available.")
    return "\n".join(x for x in lines if x is not None)
