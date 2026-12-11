"""The personal ledger: who normally writes to you and where they ask you to pay.

This is the moat against payment-redirect fraud. It stores only:
  * sender domains / addresses and display names,
  * for each payment destination a SHA-256 prefix and a masked label (never
    the raw IBAN / wallet),
  * the last few invoice amounts per sender and currency.

A destination becomes *trusted* only when learned from an authenticated,
clean message or when the user confirms it. Messages that look suspicious
never teach the ledger anything, so a scammer cannot poison it.
"""

from __future__ import annotations

import statistics
from typing import Optional

MAX_SENDERS = 400
MAX_METHODS_PER_SENDER = 16
MAX_AMOUNTS = 12
MAX_NAMES = 5
MAX_ADDRS = 8


def new_ledger() -> dict:
    return {"v": 1, "senders": {}, "methods": {}, "amounts": {}}


def normalise(ledger: Optional[dict]) -> dict:
    if not isinstance(ledger, dict) or ledger.get("v") != 1:
        return new_ledger()
    for k in ("senders", "methods", "amounts"):
        if not isinstance(ledger.get(k), dict):
            ledger[k] = {}
    return ledger


def sender(ledger: dict, domain: str) -> Optional[dict]:
    return ledger["senders"].get(domain)


def is_known(ledger: dict, domain: str) -> bool:
    s = sender(ledger, domain)
    return bool(s and s.get("trusted"))


def known_domains(ledger: dict) -> list[str]:
    return [d for d, s in ledger["senders"].items() if s.get("trusted")]


def trusted_methods(ledger: dict, domain: str) -> dict:
    return {k: v for k, v in ledger["methods"].get(domain, {}).items() if v.get("trusted")}


def amount_baseline(ledger: dict, domain: str, currency: str) -> Optional[dict]:
    hist = ledger["amounts"].get(domain, {}).get(currency, [])
    if len(hist) < 3:
        return None
    return {"median": statistics.median(hist), "n": len(hist)}


def _trim(ledger: dict) -> None:
    senders = ledger["senders"]
    if len(senders) > MAX_SENDERS:
        for dom, _ in sorted(senders.items(), key=lambda kv: kv[1].get("last", ""))[: len(senders) - MAX_SENDERS]:
            senders.pop(dom, None)
            ledger["methods"].pop(dom, None)
            ledger["amounts"].pop(dom, None)


def learn(ledger: dict, *, domain: str, email: str, name: str, now: str, facts: dict, trust: bool) -> None:
    """Record a clean, authenticated message. No-op unless ``trust`` is True."""
    if not trust or not domain:
        return
    s = ledger["senders"].setdefault(domain, {"first": now, "last": now, "count": 0, "names": [], "addrs": [], "trusted": True})
    s["last"] = now
    s["count"] = int(s.get("count", 0)) + 1
    s["trusted"] = True
    if name and name not in s["names"]:
        s["names"] = ([name] + s["names"])[:MAX_NAMES]
    if email and email not in s["addrs"]:
        s["addrs"] = ([email] + s["addrs"])[:MAX_ADDRS]
    meths = ledger["methods"].setdefault(domain, {})
    for m in facts.get("methods", []):
        rec = meths.get(m["key"])
        if rec:
            rec["last"] = now
            rec["count"] = int(rec.get("count", 0)) + 1
        elif len(meths) < MAX_METHODS_PER_SENDER:
            meths[m["key"]] = {"kind": m["kind"], "mask": m["mask"], "first": now, "last": now, "count": 1, "trusted": True}
    amt = facts.get("amount")
    if amt:
        hist = ledger["amounts"].setdefault(domain, {}).setdefault(amt["currency"], [])
        hist.append(amt["value"])
        del hist[:-MAX_AMOUNTS]
    _trim(ledger)


def confirm_sender(ledger: dict, *, domain: str, name: str, email: str, now: str) -> None:
    s = ledger["senders"].setdefault(domain, {"first": now, "last": now, "count": 0, "names": [], "addrs": [], "trusted": True})
    s["trusted"] = True
    s["last"] = now
    if name and name not in s["names"]:
        s["names"] = ([name] + s["names"])[:MAX_NAMES]
    if email and email not in s["addrs"]:
        s["addrs"] = ([email] + s["addrs"])[:MAX_ADDRS]
    _trim(ledger)


def confirm_methods(ledger: dict, *, domain: str, methods: list[dict], now: str) -> int:
    """User-verified payment destinations (e.g. after a phone call)."""
    meths = ledger["methods"].setdefault(domain, {})
    added = 0
    for m in methods:
        if m["key"] in meths:
            meths[m["key"]]["trusted"] = True
            meths[m["key"]]["last"] = now
        elif len(meths) < MAX_METHODS_PER_SENDER:
            meths[m["key"]] = {"kind": m["kind"], "mask": m["mask"], "first": now, "last": now, "count": 1, "trusted": True}
            added += 1
    return added


def replace_methods(ledger: dict, *, domain: str, methods: list[dict], now: str) -> None:
    """User verified that the *new* details are the real ones: retire the old."""
    ledger["methods"][domain] = {}
    confirm_methods(ledger, domain=domain, methods=methods, now=now)


def forget(ledger: dict, domain: str) -> bool:
    existed = domain in ledger["senders"] or domain in ledger["methods"]
    for k in ("senders", "methods", "amounts"):
        ledger[k].pop(domain, None)
    return existed


def summary(ledger: dict) -> dict:
    rows = []
    for dom, s in ledger["senders"].items():
        meths = ledger["methods"].get(dom, {})
        rows.append({
            "domain": dom, "names": s.get("names", []), "count": s.get("count", 0),
            "first": s.get("first"), "last": s.get("last"), "trusted": bool(s.get("trusted")),
            "methods": [{"key": k, "kind": v["kind"], "mask": v["mask"], "trusted": bool(v.get("trusted")), "last": v.get("last")} for k, v in meths.items()],
        })
    rows.sort(key=lambda r: r.get("last") or "", reverse=True)
    return {"senders": rows, "total": len(rows)}
