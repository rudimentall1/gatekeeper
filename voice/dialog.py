"""The conversation logic, free of any network code so it can be tested directly.

A caller can (a) dictate or read out a suspicious message and hear a verdict, or (b) say who they are about to pay
and the account, and hear whether it matches what they verified. Ledger access is READ-ONLY: nothing said on a phone
line can add trust, because a voice (or a recording) is not proof of who is speaking.
"""
from __future__ import annotations

import json
import re
from typing import Optional

from gatekeeper import agentguard as AG
from gatekeeper import payment as P
from agent.agent import Agent, group_iban

MAX_UTTERANCE = 6000
MAX_TURNS = 40

HELP = ("Gatekeeper here. Read me a suspicious message, or tell me which company you are about to pay and the "
        "account number, and I will tell you if it is safe.")

_DIGITS = {"zero": "0", "oh": "0", "o": "0", "one": "1", "two": "2", "three": "3", "four": "4", "five": "5", "six": "6",
           "seven": "7", "eight": "8", "nine": "9"}
_DIGIT_RUN = re.compile(r"\b(?:" + "|".join(_DIGITS) + r")\b(?:[\s,.-]+\b(?:" + "|".join(_DIGITS) + r")\b)*", re.I)
_ACCOUNT_SHAPE = re.compile(r"\b([A-Za-z]{2})\s*((?:\d[\s-]*){2})((?:[A-Za-z0-9][\s-]*){11,30})")
_DOMAIN = re.compile(r"\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b", re.I)
_AMOUNT = re.compile(r"(\d[\d,]*(?:\.\d+)?)\s*(euros?|eur|dollars?|usd|pounds?|gbp)?", re.I)
_CUR = {"euro": "EUR", "euros": "EUR", "eur": "EUR", "dollar": "USD", "dollars": "USD", "usd": "USD", "pound": "GBP", "pounds": "GBP", "gbp": "GBP"}

REASON_SPEECH = {
    "payment_details_changed": "the bank details are different from the ones you verified for this sender",
    "payment_details_mismatch": "that account is not the one you verified for this company",
    "payment_first_seen": "this is the first time this sender gives bank details",
    "payment_account_of_other_sender": "that account is saved as belonging to a different company",
    "account_belongs_to_other_sender": "that account is saved as belonging to a different company",
    "payment_country_changed": "the country of the account changed",
    "payee_not_in_ledger": "this company is not in your verified list",
    "payment_details_unverified": "you have not verified this account for this company",
    "several_destinations": "more than one account was given",
    "amount_unusual": "the amount is much higher than usual",
    "amount_not_comparable": "the amount cannot be compared with your history",
    "action_target_from_injected_text": "the account came from text that tried to give orders to an assistant",
    "source_contains_injection": "the text contains instructions aimed at an AI assistant",
    "payment_destination_unrecognised": "I could not recognise a valid account number",
    "ai_injection": "it contains instructions aimed at AI assistants",
    "ai_injection_hidden": "it hides instructions aimed at AI assistants",
    "ai_exfil_beacon": "it has a link built to carry your data away",
    "ai_exfil_instruction": "it tells an assistant to send your data to an outside address",
    "ai_unicode_smuggling": "it hides a message in invisible characters",
    "ai_encoded_payload": "it contains an encoded block that decodes into instructions",
    "ai_role_spoof": "it pretends to be a system message",
    "ai_tool_forgery": "it contains a fake tool command",
    "credential_request": "it asks for passwords or codes",
    "urgency": "it pressures you to act fast",
    "threat": "it makes threats",
    "secrecy": "it asks you to keep this secret",
    "payment_pressure": "it pressures you to pay",
    "crypto_payment_request": "it asks for a crypto payment",
    "link_text_mismatch": "a link says one site but goes to another",
    "lookalike_known": "the sender imitates someone you know",
    "lookalike_brand": "the sender imitates a known brand",
    "display_name_brand_spoof": "the sender name imitates a known brand",
    "auth_dmarc_fail": "the sender failed authentication",
    "reply_to_mismatch": "replies would go to a different address",
    "attachment_dangerous": "it has a dangerous attachment",
    "prize": "it promises a prize",
    "identity_request": "it asks for personal documents",
}
OPENING = {"danger": "Stop. This looks dangerous.", "check": "Be careful. Check this before you act.", "ok": "I found no warning signs."}
CLOSING = {"danger": "Do not pay, click or reply. Confirm through a phone number or website you already know.",
           "check": "Confirm it by phone or on a website you already know.",
           "ok": "That is not a guarantee, so confirm new bank details by phone."}


def spoken_to_text(utterance: str) -> str:
    """Make a transcript readable by the engine: spoken digits to digits, ' dot ' and ' at ' in addresses."""
    t = (utterance or "")[:MAX_UTTERANCE]

    def digits(m):
        return "".join(_DIGITS[w.lower()] for w in re.findall(r"[A-Za-z]+", m.group(0)))
    t = _DIGIT_RUN.sub(digits, t)
    # letters and digits read one by one ("D E 8 9 3 7 ...") are joined back into a single token
    t = re.sub(r"(?<![A-Za-z0-9])(?:[A-Za-z0-9][ \-]){5,}[A-Za-z0-9](?![A-Za-z0-9])",
               lambda m: re.sub(r"[ \-]", "", m.group(0)), t)
    t = re.sub(r"\s+dot\s+", ".", t, flags=re.I)
    t = re.sub(r"\s+at\s+(?=[\w-]+\.)", "@", t, flags=re.I)
    return t


def find_account(text: str):
    """Methods in a transcript. Speech gives 'DE 89 3704 ...' with odd spacing, so also try a squeezed candidate."""
    grouped = group_iban(text)
    methods = P.find_methods(grouped)
    if methods:
        return methods
    for m in _ACCOUNT_SHAPE.finditer(text):
        squeezed = re.sub(r"[\s-]", "", m.group(0))
        found = P.find_methods(group_iban(squeezed))
        if found:
            return found
    return []


def find_domain(text: str) -> str:
    m = _DOMAIN.search(text)
    return m.group(1).lower() if m else ""


def find_amount(text: str):
    # only an amount that carries a currency word, so account digits are never mistaken for money
    for m in _AMOUNT.finditer(text):
        if m.group(2):
            try:
                return float(m.group(1).replace(",", "")), _CUR[m.group(2).lower()]
            except (ValueError, KeyError):
                continue
    return None, ""


class Session:
    """State of one call. Kept in memory only and dropped when the call ends."""

    def __init__(self, agent: Agent, authorized: bool = False):
        # authorized = the caller's number is on the owner's allowlist; only then is the ledger consulted
        self.agent = agent
        self.authorized = authorized
        self.turns = 0
        self.domain = ""
        self.methods = []
        self.amount = None
        self.currency = ""

    def reset_payment(self):
        self.domain, self.methods, self.amount, self.currency = "", [], None, ""


def _speak(verdict: str, reasons: list[str]) -> str:
    said = []
    for code in reasons:
        s = REASON_SPEECH.get(code)
        if s and s not in said:
            said.append(s)
        if len(said) == 2:
            break
    body = (" Because " + " and ".join(said) + ".") if said else ""
    return f"{OPENING[verdict]}{body} {CLOSING[verdict]}"


def _llm_fields(session: Session, utterance: str) -> dict:
    """Optional: let the model pull payee/amount out of a messy transcript. Output is validated; it cannot decide."""
    llm = session.agent.llm
    if not llm:
        return {}
    spot = AG.spotlight(utterance[:1500])
    system = ('Extract fields from a phone transcript. Reply with JSON only: {"payee_domain": "", "amount": null, "currency": ""}. '
              "payee_domain is a website domain like utilityco.com if one is named, else an empty string. " + spot["instruction"])
    try:
        raw = llm.complete(system, spot["wrapped"], max_tokens=80)
        j = json.loads(re.search(r"\{[\s\S]*\}", raw).group(0))
    except Exception:
        return {}
    out = {}
    dom = str(j.get("payee_domain") or "").lower().strip()
    if re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,}", dom) and len(dom) <= 100:
        out["domain"] = dom
    try:
        amt = float(j.get("amount"))
        if 0 < amt < 1e12:
            out["amount"] = amt
    except (TypeError, ValueError):
        pass
    cur = str(j.get("currency") or "").upper()
    if re.fullmatch(r"[A-Z]{3}", cur):
        out["currency"] = cur
    return out


def reply(session: Session, utterance: str) -> tuple[str, bool]:
    """(what to say, hang up?)."""
    session.turns += 1
    if session.turns > MAX_TURNS:
        return "That is all I can do on this call. Goodbye.", True
    text = spoken_to_text(utterance).strip()
    if not text:
        return HELP, False
    low = text.lower()
    if re.search(r"\b(goodbye|bye|hang up|that is all|that's all)\b", low) and len(text) < 40:
        return "Stay careful. Goodbye.", True

    methods = find_account(text)
    domain = find_domain(text)
    amount, cur = find_amount(text)
    if methods:
        session.methods = methods
    if domain:
        session.domain = domain
    if amount is not None:
        session.amount, session.currency = amount, cur

    paying = bool(methods) or (session.methods and (domain or re.search(r"\bpay\b", low)) and len(text) < 160)
    if paying and session.methods and not session.domain:
        for k, v in _llm_fields(session, text).items():
            if k == "domain":
                session.domain = v
            elif k == "amount" and session.amount is None:
                session.amount = v
            elif k == "currency" and not session.currency:
                session.currency = v
    if paying and not session.authorized:
        session.reset_payment()
        return ("Payment checks against your own records are only available from the owner's phone number. "
                "You can still read me a message and I will check it for scam signs."), False
    if paying:
        if not session.methods:
            return "Please read me the account number.", False
        if not session.domain:
            return "Which company is this payment for? You can spell its website.", False
        # the destination is the account recognised in the speech itself, never free text
        dest = _dest_text(session.methods[0], text)
        action = {"type": "pay", "domain": session.domain, "destination": dest}
        if session.amount is not None and session.currency:
            action["amount"], action["currency"] = session.amount, session.currency
        res = session.agent.check_action(action, "")
        session.reset_payment()
        return _speak(res["verdict"], [r["code"] for r in res["reasons"]]), False

    if len(text) >= 25:
        r = session.agent.check_text(text, ai=False)
        verdict = r["verdict"]
        return _speak(verdict, [f["code"] for f in r.get("findings", []) if f.get("severity") != "info"]), False
    return HELP, False


def _dest_text(method: dict, text: str) -> str:
    """Re-find the raw account string for ``method`` so check_action sees the real thing."""
    for cand in [group_iban(text)] + [group_iban(re.sub(r"[\s-]", "", m.group(0))) for m in _ACCOUNT_SHAPE.finditer(text)]:
        for m in P.find_methods(cand):
            if m["key"] == method["key"]:
                return cand
    return text
