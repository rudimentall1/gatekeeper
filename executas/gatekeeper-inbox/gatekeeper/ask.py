"""Glue between the language model and the rule engine.

The model never decides a verdict. It does three jobs, and every one of them is
checked here before anything is trusted:

* ``parse_plan``     turns the user's plain-language question into a small,
                     whitelisted query that the code then runs itself;
* ``run_plan``       executes that query against data the rules produced;
* ``merge_review``   lets a "second reader" raise a verdict (never lower it).

Everything the model returns is untrusted text until it passes these functions.
"""
from __future__ import annotations

import json
import re
from datetime import date, datetime
from typing import Optional

from . import lexicon as L

INTENTS = ("alerts", "bills", "summary", "sender", "check_text", "help")
VERDICTS = ("ok", "check", "danger")
_RANK = {"ok": 0, "check": 1, "danger": 2}


def _json_object(text: str) -> Optional[dict]:
    """First JSON object in a model reply (models sometimes wrap it in prose or fences)."""
    if not isinstance(text, str):
        return None
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        obj = json.loads(text[start:end + 1])
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


def _num(v, lo, hi, default=None):
    try:
        n = float(v)
    except (TypeError, ValueError):
        return default
    return min(max(n, lo), hi)


# ------------------------------------------------------------------ the plan

def parse_plan(model_text: str) -> Optional[dict]:
    """Validate the model's structured query. Unknown fields are dropped, values clamped."""
    obj = _json_object(model_text)
    if not obj:
        return None
    intent = str(obj.get("intent") or "").strip().lower()
    if intent not in INTENTS:
        return None
    verdict = str(obj.get("verdict") or "").strip().lower()
    sender = re.sub(r"[^a-z0-9.\-@ ]", "", str(obj.get("sender") or "").lower())[:60].strip()
    return {
        "intent": intent,
        "days": int(_num(obj.get("days"), 1, 30, 14)),
        "sender": sender,
        "verdict": verdict if verdict in VERDICTS else "",
        "min_amount": _num(obj.get("min_amount"), 0, 1e9),
        "due_within_days": (int(_num(obj.get("due_within_days"), 0, 365)) if obj.get("due_within_days") is not None else None),
    }


def _days_ago(iso: str, today: date) -> Optional[int]:
    try:
        return (today - datetime.fromisoformat(iso.replace("Z", "+00:00")).date()).days
    except (ValueError, AttributeError):
        return None


def _clean(text, limit: int) -> str:
    """Free text from a mail goes to the model only after the injection filter."""
    text = " ".join(str(text or "").split())
    if L.first_match(L.AI_INJECTION, text):
        return "[removed: text aimed at an AI assistant]"
    return text[:limit]


_REASSURING = re.compile(r"\b(safe|legit(imate)?|genuine|verified|go ahead and pay|can pay|"
                         r"безопасн\w*|настоящ\w*|можно оплат\w*|смело)\b", re.I)


def guard_answer(answer: str, data: dict) -> str:
    """The answer sits under the rule verdicts. If it sounds reassuring about a flagged item, say so."""
    flagged = any(i.get("verdict") in ("check", "danger") for i in data.get("items", []))
    if flagged and _REASSURING.search(answer or ""):
        return ("Some items below are flagged by the rules. Treat the rule verdicts as final, "
                "not this text. " + answer)[:900]
    return answer


def _compact(r: dict) -> dict:
    f = r.get("facts") or {}
    return {
        "id": r.get("id"), "subject": _clean(r.get("subject"), 120), "from": (r.get("from") or {}).get("domain") or "",
        "verdict": r.get("verdict"), "kind": r.get("kind"), "hard_rules": r.get("hard") or [],
        "signals": [i["code"] for i in (r.get("findings") or []) if i.get("severity") != "info"][:6],
        "amount": f.get("amount"), "due": f.get("due"), "date": (r.get("date") or "")[:10],
    }


def run_plan(plan: dict, last_results: list[dict], tasks: list[dict], ledger_rows: list[dict], today: date) -> dict:
    """Execute a validated plan against rule-produced data. Pure, no model involved."""
    intent = plan["intent"]
    who = plan.get("sender") or ""

    def sender_ok(r):
        if not who:
            return True
        frm = r.get("from") or {}
        hay = f"{frm.get('domain', '')} {frm.get('name', '')} {frm.get('email', '')}".lower()
        return who in hay

    def recent(r):
        age = _days_ago(r.get("date") or "", today)
        return age is None or age <= plan["days"]

    pool = [r for r in last_results if sender_ok(r) and recent(r)]
    counts = {v: sum(1 for r in last_results if r.get("verdict") == v) for v in VERDICTS}
    out: dict = {"intent": intent, "counts": counts, "items": [], "tasks": [], "senders": []}

    if intent == "alerts":
        want = (plan["verdict"],) if plan["verdict"] in ("check", "danger") else ("danger", "check")
        out["items"] = [_compact(r) for r in pool if r.get("verdict") in want][:12]
    elif intent == "bills":
        items = [r for r in pool if r.get("kind") == "bill" and r.get("verdict") != "danger"]
        if plan.get("min_amount") is not None:
            items = [r for r in items if ((r.get("facts") or {}).get("amount") or {}).get("value", 0) >= plan["min_amount"]]
        out["items"] = [_compact(r) for r in items][:12]
        rows = [t for t in tasks if t.get("status") == "open" and (not who or who in (t.get("sender") or "").lower())]
        horizon = plan.get("due_within_days")
        if horizon is not None:
            def soon(t):
                try:
                    return (datetime.strptime(t["due"], "%Y-%m-%d").date() - today).days <= horizon
                except (KeyError, ValueError, TypeError):
                    return False
            rows = [t for t in rows if soon(t)]
        out["tasks"] = [{"title": _clean(t.get("title"), 100), "due": t.get("due"), "amount": t.get("amount"),
                         "currency": t.get("currency"), "sender": t.get("sender")} for t in rows][:12]
    elif intent == "sender":
        out["senders"] = [{"domain": s["domain"], "messages": s.get("count", 0), "trusted": s.get("trusted"),
                           "payment_methods": [m["mask"] for m in s.get("methods", [])][:3]}
                          for s in ledger_rows if not who or who in s["domain"].lower()][:8]
        out["items"] = [_compact(r) for r in pool][:6]
    elif intent == "summary":
        out["items"] = [_compact(r) for r in pool if r.get("verdict") != "ok"][:8]
        out["tasks"] = [{"title": _clean(t.get("title"), 100), "due": t.get("due"), "amount": t.get("amount"), "currency": t.get("currency")}
                        for t in tasks if t.get("status") == "open"][:8]
    return out


# ------------------------------------------------------------ second reader

def _clip(text: str, limit: int) -> str:
    """Shorten at a word boundary so the UI never shows a half word."""
    text = " ".join(text.split())
    if len(text) <= limit:
        return text
    cut = text[:limit].rsplit(" ", 1)[0].rstrip(",;:- ")
    return cut + "…"


def parse_review(model_text: str) -> Optional[dict]:
    obj = _json_object(model_text)
    if not obj:
        return None
    sus = int(_num(obj.get("suspicion"), 0, 3, 0))
    return {
        "suspicion": sus,
        "asks_for": [str(x)[:60] for x in (obj.get("asks_for") or []) if isinstance(x, str)][:4],
        "impersonates": str(obj.get("impersonates") or "")[:60],
        "reason": _clip(str(obj.get("reason") or ""), 320),
    }


def merge_review(result: dict, review: Optional[dict]) -> dict:
    """Attach the AI reading. It can only make the verdict stricter, never softer."""
    if not review:
        result["ai"] = {"used": False}
        return result
    result["ai"] = {"used": True, "suspicion": review["suspicion"], "asks_for": review["asks_for"],
                    "impersonates": review["impersonates"], "reason": review["reason"]}
    if review["suspicion"] >= 2 and result.get("verdict") == "ok":
        result["findings"] = list(result.get("findings") or []) + [{
            "code": "ai_suspicious", "severity": "warn", "weight": 20,
            "evidence": {"reason": review["reason"], "impersonates": review["impersonates"]},
        }]
        result["verdict"] = "check"
        if result.get("action") in ("none", "pay_when_due", None):
            result["action"] = "verify_out_of_band"
    elif review["suspicion"] >= 3 and result.get("verdict") == "check":
        result["findings"] = list(result.get("findings") or []) + [{
            "code": "ai_suspicious", "severity": "danger", "weight": 30,
            "evidence": {"reason": review["reason"], "impersonates": review["impersonates"]},
        }]
        result["verdict"] = "danger"
        result["action"] = "do_not_engage"
    assert _RANK[result["verdict"]] >= 0
    return result
