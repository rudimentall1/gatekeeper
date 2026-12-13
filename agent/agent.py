"""The Gatekeeper Agent: rule engine first, an optional LLM second, the user's own storage underneath.

Trust model (same as the Anna version): the verdict comes from deterministic rules. The model may only RAISE a
verdict (merge_review) and may only phrase answers (guard_answer); it never sees raw mail text, only text that went
through agentguard.sanitize + spotlight, and its output is validated before use.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from . import __version__  # noqa: F401
from . import llm as LLMMOD
from . import mailbox_reader as MB
from . import prompts as PR
from . import store as ST
from gatekeeper import agentguard as AG
from gatekeeper import ask as AK
from gatekeeper import ledger as LG
from gatekeeper.engine import analyze, analyze_text, priority_key, safe_excerpt

_COMPACT_IBAN = re.compile(r"(?<![A-Za-z0-9])([A-Za-z]{2}\d{2}[A-Za-z0-9]{11,30})(?![A-Za-z0-9])")


def group_iban(text: str) -> str:
    """The engine recognises IBANs written in groups of four ("DE89 3704 ..."); regroup compact ones for it."""
    return _COMPACT_IBAN.sub(lambda m: " ".join(m.group(1)[i:i + 4] for i in range(0, len(m.group(1)), 4)), text or "")


NOT_CONFIGURED = {"used": False, "status": "not configured"}
MAX_STORED_RESULTS = 300


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _lang(lang: str) -> str:
    return "".join(c for c in str(lang or "English") if c.isalpha() or c in "- ")[:24].strip() or "English"


class Agent:
    def __init__(self, store: Optional[ST.Store] = None, llm: Optional[LLMMOD.LLM] = None):
        self.store = store or ST.Store()
        if llm is None:
            cfg = LLMMOD.load_config(self.store)
            llm = LLMMOD.LLM(cfg) if cfg.configured() else None
        self.llm = llm

    # ---------------------------------------------------------------- state
    def ledger(self) -> dict:
        return LG.normalise(self.store.load("ledger", None))

    def status(self) -> dict:
        led = self.ledger()
        return {"ai": self.llm.cfg.describe() if self.llm else {"configured": False},
                "home": str(self.store.home), "ledger_senders": len(led["senders"]),
                "ledger_audit": LG.verify_chain(led)}

    # ------------------------------------------------------------- AI helpers
    def _ask_model(self, system: str, user: str, max_tokens: int):
        """Returns (text, None) or (None, short_error). Never raises."""
        if not self.llm:
            return None, "not configured"
        try:
            return self.llm.complete(system, user, max_tokens), None
        except LLMMOD.LLMError as e:
            return None, str(e)
        except Exception as e:  # noqa: BLE001 - never let a provider bug leak details or a key
            return None, self.llm.redact(type(e).__name__)

    def second_reading(self, result: dict, text: str, lang: str = "English") -> dict:
        """AI second reader. Raises the verdict at most. Mail text is sanitised and spotlighted first."""
        if not self.llm:
            AK.merge_review(result, None)
            result["ai"] = dict(NOT_CONFIGURED)
            return result
        spot = AG.spotlight(safe_excerpt(text, 2500))
        brief = {"rule_verdict": result["verdict"],
                 "rule_signals": [f["code"] for f in result.get("findings", []) if f.get("severity") != "info"][:8]}
        prompt = (f"Language: {_lang(lang)}\nRules so far: {json.dumps(brief)}\n{spot['instruction']}\n"
                  f"<evidence>\n{spot['wrapped']}\n</evidence>")
        reply, err = self._ask_model(PR.REVIEW_SYSTEM, prompt, 300)
        review = AK.parse_review(reply) if reply else None
        AK.merge_review(result, review)
        if not review:
            result["ai"] = {"used": False, "status": ("error: " + err) if err else "unparseable answer"}
        return result

    # ------------------------------------------------------------------ check
    def check_text(self, raw: str, hint_from: str = "", ai: bool = True, lang: str = "English") -> dict:
        r = analyze_text(raw, self.ledger(), hint_from=hint_from)
        r["learn"] = False
        return self.second_reading(r, raw, lang) if ai else _no_ai(r, "disabled")

    def check_message(self, msg: dict, raw_for_ai: str = "", ai: bool = True, lang: str = "English") -> dict:
        r = analyze(msg, self.ledger())
        r["learn"] = False
        if not ai:
            return _no_ai(r, "disabled")
        return self.second_reading(r, raw_for_ai or f"{msg.get('subject', '')}\n{msg.get('text', '')}", lang)

    def check_action(self, action: dict, source_text: str = "") -> dict:
        action = dict(action)
        for k in ("destination", "iban", "account"):
            if isinstance(action.get(k), str):
                action[k] = group_iban(action[k])
        return AG.check_action(action, self.ledger(), source_text)

    def check_action_signed(self, action: dict, source_text: str = "") -> dict:
        """check_action plus an Ed25519 receipt bound to the exact action (key lives in the agent home, 0600)."""
        from . import receipt as RC
        res = self.check_action(action, source_text)
        key = RC.load_or_create_key(self.store.home / "signing.key")
        head = (self.ledger().get("audit") or [{}])[-1].get("h", "")
        res["receipt"] = RC.sign_decision(key, action, res, head)
        res["public_key"] = RC.public_key_b64(key)
        return res

    def sanitize(self, text: str) -> dict:
        return AG.sanitize(text)

    # ------------------------------------------------------------------- scan
    def scan(self, path, learn: bool = False, ai: bool = False, lang: str = "English", confirm=None) -> dict:
        """``confirm(domain, masks)`` must return True for every sender learned from a local file. A file can carry a
        forged Authentication-Results header, so without a human-approved callback nothing is learned."""
        ledger = self.ledger()
        results, errors, learned = [], [], 0
        for mid, item in MB.iter_messages(path):
            if isinstance(item, Exception):
                errors.append({"id": mid, "error": type(item).__name__ + ": " + str(item)[:120]})
                continue
            r = analyze(item, ledger)
            r["learn"] = False
            if ai and r["verdict"] != "danger":
                self.second_reading(r, f"{item['subject']}\n{item['text']}", lang)
            if learn and confirm and self._learnable(r, ai) and confirm(
                    r["from"]["domain"], [m["mask"] for m in r["facts"]["methods"]]):
                # clean, authenticated, the AI reader (if used) agreed and a human approved; learn into the
                # in-memory ledger so later messages in this same scan see it
                LG.learn(ledger, domain=r["from"]["domain"], email=r["from"]["email"], name=r["from"]["name"],
                         now=_now().isoformat(timespec="seconds"), facts=r["facts"], trust=True)
                learned += 1
            results.append(r)
        results.sort(key=priority_key)
        counts = {v: sum(1 for r in results if r["verdict"] == v) for v in ("danger", "check", "ok")}
        if learned:
            self.store.save("ledger", ledger)
        tasks = [{"id": r["id"], "title": r["subject"] or r["from"]["domain"], "due": r["task"]["due"],
                  "amount": r["task"]["amount"], "currency": r["task"]["currency"], "sender": r["from"]["domain"],
                  "status": "open", "verify_first": r["task"]["verify_first"]} for r in results if r.get("task")]
        self.store.save("last_scan", {"at": _now().isoformat(timespec="seconds"), "results": results[:MAX_STORED_RESULTS]})
        self.store.save("tasks", {"items": tasks})
        return {"counts": counts, "total": len(results), "learned": learned, "errors": errors, "results": results,
                "ai": "used" if (ai and self.llm) else ("not configured" if ai else "off")}

    @staticmethod
    def _learnable(r: dict, ai_requested: bool = False) -> bool:
        ai = r.get("ai") or {}
        if ai_requested and not ai.get("used"):
            return False  # the AI reader was asked for but failed: not "agreed"
        return bool(r["verdict"] == "ok" and r["authenticated"] and r["from"]["domain"]
                    and (r["facts"]["methods"] or r["kind"] == "bill") and not ai.get("suspicion", 0) >= 1)

    # -------------------------------------------------------------------- ask
    def ask(self, question: str, lang: str = "English") -> dict:
        q = (question or "").strip()[:8000]
        if not q:
            raise ValueError("question must be a non-empty string")
        last = self.store.load("last_scan", {"results": []}) or {}
        tasks = (self.store.load("tasks", {"items": []}) or {}).get("items", [])
        rows = LG.summary(self.ledger())["senders"]
        today = _now().date()
        if not self.llm:
            plan = _keyword_plan(q)
            data = AK.run_plan(plan, last.get("results", []), tasks, rows, today)
            return {"ai": dict(NOT_CONFIGURED), "plan": plan, "answer": _plain_answer(data, bool(last.get("at"))),
                    "items": data["items"], "tasks": data["tasks"], "senders": data["senders"], "counts": data["counts"]}
        reply, err = self._ask_model(PR.PLAN_SYSTEM, f"<question>\n{q[:1500]}\n</question>", 150)
        if reply is None:
            return {"ai": {"used": False, "status": "error: " + str(err)}, "answer": "AI unavailable; rules still work.",
                    "items": [], "tasks": [], "senders": [], "counts": {}}
        plan = AK.parse_plan(reply) or {"intent": "help", "days": 14, "sender": "", "verdict": "", "min_amount": None, "due_within_days": None}
        if plan["intent"] == "check_text":
            r = self.check_text(q, lang=lang)
            return {"ai": r["ai"], "plan": plan, "result": r, "answer": (r.get("ai") or {}).get("reason") or "", "steps": []}
        data = AK.run_plan(plan, last.get("results", []), tasks, rows, today)
        data["scanned"] = bool(last.get("at"))
        prompt = (f"Language: {_lang(lang)}\n<question>\n{q[:1500]}\n</question>\n"
                  f"<evidence>\n{json.dumps(data, ensure_ascii=False)[:6000]}\n</evidence>")
        text, err = self._ask_model(PR.ANSWER_SYSTEM, prompt, 400)
        answer, steps = "", []
        obj = AK._json_object(text or "")
        if obj:
            answer = AK.guard_answer(str(obj.get("answer") or "").strip()[:900], data)
            steps = [str(x).strip()[:200] for x in (obj.get("steps") or []) if str(x).strip()][:3]
        elif text:
            answer = AK.guard_answer(text[:900], data)
        status = {"used": True} if answer else {"used": False, "status": "error: " + str(err or "empty answer")}
        return {"ai": status, "plan": plan, "answer": answer or _plain_answer(data, data["scanned"]), "steps": steps,
                "items": data["items"], "tasks": data["tasks"], "senders": data["senders"], "counts": data["counts"]}

    # ------------------------------------------------------- ledger (CLI only)
    # These mutate trust. They are called only by the interactive CLI after a human confirmation, never by MCP/HTTP.
    def ledger_add_sender(self, domain: str, name: str = "", email_addr: str = "") -> dict:
        led = self.ledger()
        LG.confirm_sender(led, domain=domain, name=name, email=email_addr, now=_now().isoformat(timespec="seconds"))
        self.store.save("ledger", led)
        return {"domain": domain, "trusted": True}

    def ledger_confirm_methods(self, domain: str, methods: list[dict]) -> dict:
        led = self.ledger()
        added = LG.confirm_methods(led, domain=domain, methods=methods, now=_now().isoformat(timespec="seconds"))
        self.store.save("ledger", led)
        return {"domain": domain, "methods": len(methods), "added": added}

    def ledger_forget(self, domain: str) -> dict:
        led = self.ledger()
        existed = LG.forget(led, domain, _now().isoformat(timespec="seconds"))
        self.store.save("ledger", led)
        return {"domain": domain, "existed": existed}


def _no_ai(r: dict, why: str) -> dict:
    AK.merge_review(r, None)
    r["ai"] = {"used": False, "status": why}
    return r


def _keyword_plan(q: str) -> dict:
    low = q.lower()
    intent = "summary"
    if any(w in low for w in ("bill", "invoice", "owe", "due", "pay", "счет", "счёт", "оплат", "долг")):
        intent = "bills"
    elif any(w in low for w in ("danger", "suspic", "scam", "phish", "fraud", "alert", "опас", "подозр", "мошен", "фишинг")):
        intent = "alerts"
    return {"intent": intent, "days": 30, "sender": "", "verdict": "", "min_amount": None, "due_within_days": None}


def _plain_answer(data: dict, scanned: bool) -> str:
    if not scanned:
        return "No scan on record yet. Run `scan <path>` first. (AI is not configured, so this is a rule-only listing.)"
    c = data["counts"]
    return (f"Rule-only listing (AI not configured): {c.get('danger', 0)} dangerous, {c.get('check', 0)} to check, "
            f"{c.get('ok', 0)} without red flags in the last scan; {len(data['items'])} matching items, {len(data['tasks'])} open bills.")
