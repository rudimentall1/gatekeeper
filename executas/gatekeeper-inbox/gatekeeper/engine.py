"""Gatekeeper decision engine.

Deterministic, explainable, model-free. Every finding carries a stable
machine ``code`` (the UI translates it), a severity, a weight and concrete
evidence. A verdict is the sum of weights, or DANGER the moment a *hard*
rule fires. An LLM may later explain the result in plain language but it can
never lower a verdict.
"""

from __future__ import annotations

import re
from datetime import date, datetime, timezone
from typing import Optional

from . import agentguard as AG
from . import domains as D
from . import ledger as LG
from . import lexicon as L
from . import payment as P
from .textutil import clip, parse_html, urls_in_text

MAX_TEXT = 24_000

_FREE_MAIL = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "ymail.com",
    "icloud.com", "proton.me", "protonmail.com", "mail.ru", "yandex.ru", "ya.ru", "bk.ru", "list.ru",
    "inbox.ru", "rambler.ru", "aol.com", "gmx.com", "gmx.de", "web.de", "qq.com", "163.com",
}
# Legitimate bulk-mail click trackers: a mismatch against these is normal.
_TRACKERS = {
    "sendgrid.net", "mailchimp.com", "list-manage.com", "mandrillapp.com", "mailgun.org", "hubspot.com",
    "hs-sites.com", "hubspotlinks.com", "constantcontact.com", "klaviyo.com", "klaviyomail.com", "sparkpostmail.com",
    "amazonses.com", "customeriomail.com", "sendinblue.com", "brevo.com", "mkt-mail.com", "exacttarget.com",
    "marketo.com", "mktoweb.com", "salesforce.com", "pstmrk.it", "postmarkapp.com", "sailthru.com",
    "iterable.com", "mailjet.com", "campaign-archive.com", "ct.sendgrid.net", "links.com", "bnc.lt", "app.link",
    "page.link", "google.com", "googleusercontent.com", "linkedin.com", "facebook.com", "twitter.com", "x.com",
}
_ALL_OFFICIAL = sorted({d for ds in D.BRANDS.values() for d in ds})
_DOMAINISH = re.compile(r"\b((?:[a-z0-9\-]+\.)+[a-z]{2,})\b", re.IGNORECASE)

# severity weights ---------------------------------------------------------
W = {
    "auth_dmarc_fail": 35, "auth_spf_fail": 12, "auth_dkim_fail": 12, "auth_missing": 8,
    "reply_to_mismatch": 15, "reply_to_free_mail": 25,
    "display_name_email_spoof": 30, "display_name_brand_spoof": 35,
    "brand_in_domain_unofficial": 35, "lookalike_known": 45, "lookalike_brand": 35,
    "punycode_domain": 30, "mixed_script_domain": 40,
    "link_text_mismatch": 28, "link_shortener": 12, "link_ip_host": 25, "link_userinfo": 30,
    "link_risky_tld": 6, "link_http_login": 12, "link_hidden": 10, "link_lookalike": 30,
    "link_brand_unofficial": 25, "link_punycode": 30,
    "urgency": 10, "threat": 18, "credential_request": 32, "identity_request": 12, "secrecy": 15, "payment_pressure": 25, "prize": 18,
    "payment_details_changed": 60, "payment_method_new_for_known_sender": 20,
    "payment_first_seen": 8, "crypto_payment_request": 28, "amount_unusual": 20, "new_sender": 5,
    "attachment_dangerous": 35, "attachment_double_ext": 40, "attachment_macro": 18, "attachment_html": 20,
    "ai_injection": 30, "ai_injection_hidden": 55, "hidden_text_present": 8,
    "ai_role_spoof": 25, "ai_tool_forgery": 30, "ai_exfil_beacon": 50, "ai_exfil_instruction": 45,
    "ai_unicode_smuggling": 55, "ai_encoded_payload": 55, "ai_delimiter_escape": 30,
    "payment_account_of_other_sender": 30, "payment_country_changed": 15,
    "trusted_sender": -15,
}
SEVERITY = {"info": 0, "warn": 1, "danger": 2}
_LINK_CAP = 60


class _Findings:
    def __init__(self):
        self.items: list[dict] = []
        self._codes: set[str] = set()

    def add(self, code: str, severity: str, evidence: Optional[dict] = None, weight: Optional[int] = None):
        self.items.append({
            "code": code, "severity": severity,
            "weight": W.get(code, 0) if weight is None else weight,
            "evidence": evidence or {},
        })
        self._codes.add(code)

    def has(self, *codes: str) -> bool:
        return any(c in self._codes for c in codes)


# ------------------------------------------------------------------ helpers

def parse_auth(auth: str) -> dict:
    """Collapse one or many Authentication-Results headers to spf/dkim/dmarc."""
    out: dict[str, str] = {}
    for key in ("spf", "dkim", "dmarc"):
        vals = [v.lower() for v in re.findall(rf"\b{key}=(\w+)", auth or "", re.IGNORECASE)]
        if not vals:
            continue
        if "fail" in vals:
            out[key] = "fail"
        elif "pass" in vals:
            out[key] = "pass"
        else:
            out[key] = vals[0]
    return out


def _email_domain(value: str) -> str:
    _, email = D.split_address(value)
    return D.registrable(D.host_of(email)) if email else ""


def safe_excerpt(text: str, limit: int = 3000) -> str:
    """Text safe to hand to an LLM: lines aimed at an AI assistant are removed."""
    kept = []
    for line in (text or "").splitlines():
        if L.first_match(L.AI_INJECTION, line):
            kept.append("[line removed: instruction aimed at an AI assistant]")
        else:
            kept.append(line)
    return clip("\n".join(kept), limit)


# ------------------------------------------------------------------ analysis

def analyze(
    msg: dict,
    ledger: Optional[dict] = None,
    *,
    now: Optional[datetime] = None,
    user_emails: Optional[list[str]] = None,
    prefer_dmy: bool = True,
) -> dict:
    """Analyse one message dict and return a JSON-serialisable result."""
    ledger = LG.normalise(ledger)
    now = now or datetime.now(timezone.utc)
    f = _Findings()

    name, email = D.split_address(msg.get("from") or "")
    dom = D.registrable(D.host_of(email)) if email else ""
    subject = clip(msg.get("subject") or "", 300)
    text = (msg.get("text") or "")[:MAX_TEXT]
    hidden = (msg.get("hidden_text") or "")[:MAX_TEXT]
    body = f"{subject}\n{text}"
    links = list(msg.get("links") or [])
    for u in urls_in_text(text):
        if not any(l.get("href") == u for l in links):
            links.append({"href": u, "text": "", "hidden": False})
    attachments = [str(a) for a in (msg.get("attachments") or [])][:30]
    has_headers = bool(msg.get("has_headers"))
    auth = parse_auth(msg.get("auth") or "")
    authenticated = auth.get("dmarc") == "pass" or (auth.get("spf") == "pass" and auth.get("dkim") == "pass")
    known = bool(dom and LG.is_known(ledger, dom))
    mine = {e.lower() for e in (user_emails or [])}

    # --- 1. sender authentication ----------------------------------------
    if auth.get("dmarc") == "fail":
        f.add("auth_dmarc_fail", "danger", {"result": "dmarc=fail"})
    else:
        if auth.get("spf") == "fail":
            f.add("auth_spf_fail", "warn", {"result": "spf=fail"})
        if auth.get("dkim") == "fail":
            f.add("auth_dkim_fail", "warn", {"result": "dkim=fail"})
    if has_headers and not auth:
        f.add("auth_missing", "warn", {})

    # --- 2. sender identity ----------------------------------------------
    rt_dom = _email_domain(msg.get("reply_to") or "")
    if rt_dom and dom and rt_dom != dom:
        if rt_dom in _FREE_MAIL and dom not in _FREE_MAIL:
            f.add("reply_to_free_mail", "warn", {"from": dom, "reply_to": rt_dom})
        else:
            f.add("reply_to_mismatch", "warn", {"from": dom, "reply_to": rt_dom})

    if name:
        m = re.search(r"[\w.+\-]+@([\w\-]+(?:\.[\w\-]+)+)", name)
        if m and D.registrable(m.group(1).lower()) != dom:
            f.add("display_name_email_spoof", "danger", {"shown": m.group(0).lower(), "actual": email})
        brand = D.brand_in_text(name)
        if brand and dom and not D.brand_official(brand, dom) and not known:
            f.add("display_name_brand_spoof", "danger", {"brand": brand, "domain": dom})

    if dom:
        host = D.host_of(email)
        if D.is_punycode(host):
            f.add("punycode_domain", "warn", {"domain": host})
        if D.has_mixed_scripts(host):
            f.add("mixed_script_domain", "danger", {"domain": host})
        look = D.lookalike_of(dom, LG.known_domains(ledger))
        if look and not known:
            f.add("lookalike_known", "danger", {"domain": dom, "imitates": look[0], "how": look[1]})
        else:
            lb = D.lookalike_of(dom, _ALL_OFFICIAL)
            if lb and not known and dom not in _ALL_OFFICIAL:
                f.add("lookalike_brand", "danger", {"domain": dom, "imitates": lb[0], "how": lb[1]})
            else:
                tokens = re.split(r"[-_0-9]+", D.label_of(dom))
                for b in D.BRANDS:
                    if b in tokens and not D.brand_official(b, dom) and not known and len(b) >= 4:
                        f.add("brand_in_domain_unofficial", "danger", {"brand": b, "domain": dom})
                        break

    # --- 3. links ----------------------------------------------------------
    link_weight = 0
    seen_link_codes: set[str] = set()

    def link_flag(code: str, sev: str, ev: dict):
        nonlocal link_weight
        if code in seen_link_codes or link_weight >= _LINK_CAP:
            return
        seen_link_codes.add(code)
        link_weight += W[code]
        f.add(code, sev, ev)

    for ln in links[:60]:
        href = (ln.get("href") or "").strip()
        if not href or href.lower().startswith(("mailto:", "tel:", "#", "javascript:")):
            continue
        host = D.host_of(href)
        if not host:
            continue
        rd = D.registrable(host)
        auth_part = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://", "", href).split("/", 1)[0]
        if "@" in auth_part:
            link_flag("link_userinfo", "danger", {"url": clip(href, 80)})
        if D.is_ip_host(host):
            link_flag("link_ip_host", "danger", {"host": host})
        if rd in D.SHORTENERS:
            link_flag("link_shortener", "warn", {"host": rd})
        if D.is_punycode(host) or D.has_mixed_scripts(host):
            link_flag("link_punycode", "danger", {"host": host})
        if rd.rsplit(".", 1)[-1] in D.RISKY_TLDS:
            link_flag("link_risky_tld", "warn", {"host": rd})
        if ln.get("hidden"):
            link_flag("link_hidden", "warn", {"host": rd})
        shown = _DOMAINISH.search(ln.get("text") or "")
        if shown and rd not in _TRACKERS:
            shown_rd = D.registrable(shown.group(1).lower())
            if shown_rd and shown_rd != rd:
                link_flag("link_text_mismatch", "danger", {"shown": shown_rd, "actual": rd})
        if rd and rd not in _ALL_OFFICIAL and rd not in _TRACKERS:
            ll = D.lookalike_of(rd, _ALL_OFFICIAL + LG.known_domains(ledger))
            if ll:
                link_flag("link_lookalike", "danger", {"host": rd, "imitates": ll[0]})
            else:
                tokens = re.split(r"[-_0-9]+", D.label_of(rd))
                for b in D.BRANDS:
                    if b in tokens and not D.brand_official(b, rd) and len(b) >= 4:
                        link_flag("link_brand_unofficial", "danger", {"brand": b, "host": rd})
                        break

    # --- 4. language -------------------------------------------------------
    lex = (
        ("urgency", L.URGENCY, "warn"), ("threat", L.THREAT, "warn"),
        ("credential_request", L.CREDENTIALS, "danger"), ("secrecy", L.SECRECY, "warn"),
        ("payment_pressure", L.PAYMENT_PRESSURE, "warn"), ("prize", L.PRIZE, "warn"),
        ("identity_request", L.IDENTITY, "warn"),
    )
    for code, pats, sev in lex:
        hit = (L.first_directive if code == "credential_request" else L.first_match)(pats, body)
        if hit:
            f.add(code, sev, {"snippet": hit})
    if any(i["code"] == "credential_request" for i in f.items) and any(
        (ln.get("href") or "").lower().startswith("http://") for ln in links
    ):
        f.add("link_http_login", "warn", {})

    # --- 5. hidden text / AI injection -------------------------------------
    inj_visible = L.first_match(L.AI_INJECTION, text)
    inj_hidden = L.first_match(L.AI_INJECTION, hidden)
    if inj_hidden:
        f.add("ai_injection_hidden", "danger", {"snippet": inj_hidden})
    elif inj_visible:
        f.add("ai_injection", "warn", {"snippet": inj_visible})
    elif len(hidden) > 60:
        f.add("hidden_text_present", "warn", {"chars": len(hidden)})
    # Techniques beyond plain "ignore previous instructions": forged roles and tool calls, exfiltration beacons,
    # invisible unicode, encoded payloads, wrapper-closing tags. See agentguard.py.
    guard = AG.scan(text, hidden)
    for t in guard["techniques"]:
        if t["code"] != "instruction_override":
            f.add("ai_" + t["code"], t["severity"], {"snippet": t["evidence"], "where": t["channel"]})

    # --- 6. attachments ----------------------------------------------------
    for fn in attachments:
        low = fn.lower()
        ext = low.rsplit(".", 1)[-1] if "." in low else ""
        if re.search(r"\.[a-z0-9]{2,4}\.(exe|scr|js|vbs|bat|cmd|com|lnk|iso|html?|jar|msi)$", low):
            f.add("attachment_double_ext", "danger", {"file": clip(fn, 60)})
        elif ext in L.DANGEROUS_EXT:
            f.add("attachment_dangerous", "danger", {"file": clip(fn, 60)})
        elif ext in L.MACRO_EXT:
            f.add("attachment_macro", "warn", {"file": clip(fn, 60)})
        elif ext in L.LURE_EXT:
            f.add("attachment_html", "warn", {"file": clip(fn, 60)})

    # --- 7. money facts + ledger ------------------------------------------
    facts = P.extract_facts(body, ref=now.date(), prefer_dmy=prefer_dmy)
    methods = facts["methods"]
    bill_like = bool(L.first_match(L.BILL_WORDS, body)) or bool(facts["amount"] and facts["due"])
    if methods and dom:
        trusted = LG.trusted_methods(ledger, dom)
        if trusted:
            new = [m for m in methods if m["key"] not in trusted]
            if new and not any(m["key"] in trusted for m in methods):
                trusted_kinds = {v["kind"] for v in trusted.values()}
                if any(m["kind"] in trusted_kinds for m in new):
                    f.add("payment_details_changed", "danger", {
                        "old": [v["mask"] for v in trusted.values()][:3],
                        "new": [m["mask"] for m in new][:3],
                        "kind": new[0]["kind"],
                    })
                    old_cc = {v["mask"][:2] for v in trusted.values() if v.get("kind") == "iban"}
                    new_cc = {m["mask"][:2] for m in new if m["kind"] == "iban"}
                    if old_cc and new_cc and not new_cc & old_cc:
                        f.add("payment_country_changed", "warn", {"old": sorted(old_cc), "new": sorted(new_cc)})
                else:
                    f.add("payment_method_new_for_known_sender", "warn", {"new": [m["mask"] for m in new][:3]})
        elif known:
            f.add("payment_first_seen", "info", {"methods": [m["mask"] for m in methods][:3]})
        elif not known:
            f.add("payment_first_seen", "warn", {"methods": [m["mask"] for m in methods][:3]})
    for m in methods:
        owner = LG.owner_of(ledger, m["key"], exclude=dom or "")
        if owner:
            f.add("payment_account_of_other_sender", "danger", {"mask": m["mask"], "owner": owner})
            break
    crypto = [m for m in methods if m["kind"] in ("eth", "btc", "tron")]
    if crypto and not (dom and LG.trusted_methods(ledger, dom)):
        f.add("crypto_payment_request", "warn", {"methods": [m["mask"] for m in crypto][:3]})
    amt = facts["amount"]
    if amt and dom and known:
        base = LG.amount_baseline(ledger, dom, amt["currency"])
        if base and amt["value"] > max(3 * base["median"], base["median"] + 20):
            f.add("amount_unusual", "warn", {"amount": amt["value"], "usual": round(base["median"], 2), "currency": amt["currency"]})
    if bill_like and dom and not known and not f.has("payment_first_seen"):
        f.add("new_sender", "info", {"domain": dom})

    # --- 8. trust discount -------------------------------------------------
    worst = max((SEVERITY[i["severity"]] for i in f.items), default=0)
    if known and authenticated and worst < 1:
        f.add("trusted_sender", "info", {"domain": dom})

    # --- 8b. bulk-mail context ---------------------------------------------
    # Newsletters routinely carry invisible preheader text, tracking links, an
    # unaligned DMARC result and crypto/payment words in the articles. Those alone
    # must not read as fraud. Anything about *who the sender really is* (look-alike
    # or spoofed identity, mismatched or look-alike links, changed bank details,
    # dangerous attachments, hidden AI instructions) keeps its full weight.
    strong = f.has(
        "lookalike_known", "lookalike_brand", "display_name_brand_spoof", "display_name_email_spoof",
        "brand_in_domain_unofficial", "mixed_script_domain", "punycode_domain", "link_text_mismatch",
        "link_lookalike", "link_brand_unofficial", "link_userinfo", "link_ip_host", "link_punycode",
        "payment_details_changed", "attachment_double_ext", "attachment_dangerous", "ai_injection_hidden", "ai_injection",
        "ai_role_spoof", "ai_tool_forgery", "ai_exfil_beacon", "ai_exfil_instruction", "ai_unicode_smuggling",
        "ai_encoded_payload", "ai_delimiter_escape", "payment_account_of_other_sender",
    )
    # The unsubscribe header is sender-controlled, so it only relaxes things when the
    # mail also came through a server that passed SPF or DKIM.
    soft = bool(msg.get("bulk")) and not strong and (auth.get("spf") == "pass" or auth.get("dkim") == "pass")
    if soft:
        for item in f.items:
            c = item["code"]
            if c in ("hidden_text_present", "link_hidden", "identity_request"):
                item["severity"], item["weight"] = "info", 0
            elif c in ("urgency", "threat", "secrecy", "payment_pressure", "prize"):
                item["severity"], item["weight"] = "warn", min(item["weight"], 5)
            elif c == "auth_dmarc_fail":
                item["severity"], item["weight"] = "warn", 10
            elif c in ("reply_to_mismatch", "reply_to_free_mail"):
                item["severity"], item["weight"] = "info", 0

    # --- 9. hard rules and verdict ----------------------------------------
    hard: list[str] = []
    off_brand_link = f.has("link_text_mismatch", "link_lookalike", "link_brand_unofficial", "link_ip_host", "link_punycode")
    if f.has("payment_details_changed"):
        hard.append("payment_details_changed")
    if f.has("lookalike_known") and (methods or links or bill_like):
        hard.append("lookalike_of_known_sender")
    if f.has("auth_dmarc_fail") and (
            f.has("display_name_brand_spoof", "credential_request", "brand_in_domain_unofficial", "lookalike_brand")
            or (f.has("payment_pressure") and not soft) or methods):
        hard.append("failed_authentication_with_bait")
    if f.has("display_name_brand_spoof", "brand_in_domain_unofficial", "lookalike_brand") and (off_brand_link or f.has("credential_request")):
        hard.append("brand_impersonation")
    if f.has("crypto_payment_request") and f.has("urgency", "threat", "payment_pressure", "secrecy"):
        hard.append("crypto_under_pressure")
    if f.has("ai_injection_hidden", "ai_exfil_beacon", "ai_exfil_instruction", "ai_unicode_smuggling", "ai_encoded_payload"):
        hard.append("hidden_ai_instructions")
    if f.has("credential_request") and (off_brand_link or f.has("attachment_html")):
        hard.append("credential_phish")
    if f.has("attachment_double_ext") or (f.has("attachment_dangerous") and not known):
        hard.append("malicious_attachment")

    score = max(0, sum(i["weight"] for i in f.items))
    if hard or score >= 60:
        verdict = "danger"
    elif score >= 20:
        verdict = "check"
    else:
        verdict = "ok"

    confidence = "high" if auth else ("medium" if has_headers else "low")
    limits = [] if has_headers else ["no_headers"]

    # --- 10. classification ------------------------------------------------
    codes = {i["code"] for i in f.items}
    if "hidden_ai_instructions" in hard or codes & {"ai_injection", "ai_role_spoof", "ai_tool_forgery", "ai_delimiter_escape"}:
        kind = "inbox_attack"
    elif codes & {"payment_details_changed", "crypto_payment_request"} or ("payment_pressure" in codes and verdict != "ok"):
        kind = "payment_fraud"
    elif verdict == "danger" and codes & {"credential_request", "display_name_brand_spoof", "brand_in_domain_unofficial", "lookalike_brand", "link_text_mismatch"}:
        kind = "phishing"
    elif bill_like:
        kind = "bill"
    else:
        kind = "notice"

    if verdict == "danger":
        action = "do_not_engage"
    elif verdict == "check" and (methods or kind == "bill"):
        action = "verify_out_of_band"
    elif kind == "bill":
        action = "pay_when_due"
    else:
        action = "none"

    ordered = sorted(f.items, key=lambda i: (-SEVERITY[i["severity"]], -i["weight"]))
    task = None
    if kind == "bill" and verdict != "danger" and (facts["due"] or amt):
        task = {
            "due": facts["due"], "amount": amt["value"] if amt else None,
            "currency": amt["currency"] if amt else None, "ref": (facts["refs"] or [None])[0],
            "verify_first": verdict == "check", "due_ambiguous": facts["due_ambiguous"],
        }

    return {
        "id": msg.get("id") or "",
        "thread_id": msg.get("thread_id") or "",
        "source": msg.get("source") or "paste",
        "subject": subject,
        "from": {"name": clip(name, 80), "email": email, "domain": dom},
        "date": msg.get("date") or "",
        "snippet": clip(msg.get("snippet") or text[:200], 200),
        "verdict": verdict,
        "score": score,
        "confidence": confidence,
        "limits": limits,
        "kind": kind,
        "action": action,
        "hard": hard,
        "findings": ordered,
        "facts": {
            "amount": {"value": amt["value"], "currency": amt["currency"]} if amt else None,
            "due": facts["due"], "due_ambiguous": facts["due_ambiguous"],
            "methods": [{"kind": m["kind"], "key": m["key"], "mask": m["mask"]} for m in methods],
            "refs": facts["refs"],
        },
        "task": task,
        "known_sender": known,
        "authenticated": authenticated,
        "learn": bool(
            verdict == "ok" and authenticated and msg.get("source") == "gmail"
            and dom and email.lower() not in mine and (bill_like or methods)
        ),
    }


# -------------------------------------------------------------- paste mode

_HDR = re.compile(r"^(from|reply-to|subject|authentication-results|date|to)\s*:\s*(.*)$", re.IGNORECASE)


def message_from_text(raw: str, *, hint_from: str = "") -> dict:
    """Build a message dict from pasted text (plain, HTML, or raw with headers)."""
    raw = (raw or "")[: MAX_TEXT * 2]
    headers: dict[str, str] = {}
    body_start = 0
    lines = raw.splitlines()
    for idx, line in enumerate(lines[:40]):
        m = _HDR.match(line.strip())
        if m:
            headers.setdefault(m.group(1).lower(), m.group(2).strip())
            body_start = idx + 1
        elif headers and not line.strip():
            body_start = idx + 1
            break
        elif headers and not line.startswith((" ", "\t")):
            break
    body = "\n".join(lines[body_start:]) if headers else raw
    links: list[dict] = []
    hidden = ""
    if re.search(r"<(html|body|a\s|div|p>|table)", body, re.IGNORECASE):
        parsed = parse_html(body)
        body, hidden, links = parsed["text"], parsed["hidden_text"], parsed["links"]
    return {
        "source": "paste",
        "from": headers.get("from") or hint_from,
        "reply_to": headers.get("reply-to", ""),
        "subject": headers.get("subject", ""),
        "auth": headers.get("authentication-results", ""),
        "has_headers": bool(headers.get("authentication-results")),
        "text": body,
        "hidden_text": hidden,
        "links": links,
        "attachments": [],
        "date": headers.get("date", ""),
    }


def analyze_text(raw: str, ledger: Optional[dict] = None, *, hint_from: str = "", now: Optional[datetime] = None) -> dict:
    return analyze(message_from_text(raw, hint_from=hint_from), ledger, now=now)


# ------------------------------------------------------------------ ranking

_RANK = {"danger": 0, "check": 1, "ok": 2}


def priority_key(result: dict):
    due = (result.get("facts") or {}).get("due") or "9999-12-31"
    amt = ((result.get("facts") or {}).get("amount") or {}).get("value") or 0
    return (_RANK.get(result["verdict"], 3), due, -amt)
