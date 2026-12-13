"""Command line: python -m agent <command>. Exit codes for check/scan/action: 0 ok, 1 check, 2 danger; 3 error; 4 refused."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .agent import Agent, group_iban
from gatekeeper import domains as D
from gatekeeper import ledger as LG
from gatekeeper import payment as P

EXIT = {"ok": 0, "check": 1, "danger": 2}
BADGE = {"danger": "DANGER", "check": "CHECK FIRST", "ok": "NO RED FLAGS"}
MAX_READ = 2_000_000


def _out(obj) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def _ai_line(ai) -> str:
    if isinstance(ai, dict):
        if ai.get("used"):
            return f"ai: used (suspicion {ai.get('suspicion')}): {ai.get('reason', '')}"
        return f"ai: {ai.get('status', 'not configured')}"
    return f"ai: {ai}"


def _render(r: dict) -> str:
    lines = [f"[{BADGE[r['verdict']]}] {r.get('subject') or r.get('id') or ''}".rstrip()]
    frm = (r.get("from") or {}).get("email")
    if frm:
        lines[0] += f"  <{frm}>"
    for f in r.get("findings", [])[:6]:
        if f.get("severity") == "info":
            continue
        ev = f.get("evidence") or {}
        sn = ev.get("snippet") or ev.get("host") or ev.get("domain") or ev.get("reason") or ""
        lines.append(f"  - {f['code']}" + (f": {str(sn)[:80]}" if sn else ""))
    lines.append("  " + _ai_line(r.get("ai")))
    return "\n".join(lines)


def _read_input(arg: str) -> tuple[str, str]:
    """Returns (text, kind). A .eml file is parsed as mail; anything else is treated as pasted text."""
    if arg == "-":
        return sys.stdin.read(MAX_READ), "text"
    p = Path(arg)
    return p.read_bytes()[:MAX_READ * 10].decode("utf-8", "replace"), ("eml" if p.suffix.lower() == ".eml" else "text")


def _stdin_is_tty() -> bool:
    """True only for a real terminal. On Windows the NUL device also reports isatty(), so ask the console API."""
    try:
        if not sys.stdin.isatty():
            return False
    except (AttributeError, ValueError):
        return False
    if sys.platform == "win32":
        try:
            import ctypes
            import msvcrt
            mode = ctypes.c_ulong()
            return bool(ctypes.windll.kernel32.GetConsoleMode(msvcrt.get_osfhandle(sys.stdin.fileno()), ctypes.byref(mode)))
        except Exception:  # noqa: BLE001
            return False
    return True


def _confirm(prompt: str, yes: bool) -> bool:
    """A human must approve every ledger change: a y/N prompt on a TTY, or --yes typed at the CLI.
    Non-interactive input without --yes is refused."""
    if yes:
        return True
    if not _stdin_is_tty():
        print("refused: ledger changes need an interactive confirmation (stdin is not a TTY). "
              "A human can re-run with --yes.", file=sys.stderr)
        return False
    try:
        return input(f"{prompt} [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


def _domain(value: str) -> str:
    v = value.strip().lower()
    return D.registrable(D.host_of(v if "@" in v or "://" in v else "x@" + v))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m agent", description="Gatekeeper Agent: scam and payment-fraud checks, rule-based, optional AI.")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--lang", default="English", help="language of AI explanations")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="check one message (file path, .eml, or - for stdin)")
    c.add_argument("file")
    c.add_argument("--no-ai", action="store_true")
    c.add_argument("--json", action="store_true")
    s = sub.add_parser("scan", help="scan .eml / .mbox files or a directory")
    s.add_argument("path")
    s.add_argument("--learn", action="store_true", help="learn senders and payment details from clean authenticated mail")
    s.add_argument("--ai", action="store_true", help="also run the AI second reader on each message")
    s.add_argument("--json", action="store_true")
    a = sub.add_parser("ask", help="ask a question about the last scan")
    a.add_argument("question")
    a.add_argument("--json", action="store_true")
    ac = sub.add_parser("action", help="may an agent do this? (pay/send/forward/post/share)")
    ac.add_argument("--json", dest="action_json", required=True)
    ac.add_argument("--source", help="file with the untrusted text the action came from")
    ac.add_argument("--sign", action="store_true", help="attach an Ed25519-signed receipt bound to this exact action")
    vr = sub.add_parser("verify-receipt", help="verify a signed receipt offline with the issuer's public key")
    vr.add_argument("receipt", help="path to receipt JSON"); vr.add_argument("--public-key", required=True)
    vr.add_argument("--action", help="JSON of the action the receipt must be bound to (required unless --signature-only)")
    vr.add_argument("--signature-only", action="store_true", help="only check the signature and expiry, not allow or the action")
    l = sub.add_parser("ledger", help="the personal ledger of verified senders and payment details")
    ls = l.add_subparsers(dest="lcmd", required=True)
    ls.add_parser("list")
    ls.add_parser("verify")
    x = ls.add_parser("add-sender")
    x.add_argument("domain"); x.add_argument("--name", default=""); x.add_argument("--email", default=""); x.add_argument("--yes", action="store_true")
    x = ls.add_parser("confirm-methods", help="mark payment details you verified out of band (IBAN, wallet, ...) as trusted")
    x.add_argument("domain"); x.add_argument("details", help="text containing the IBAN / account / wallet"); x.add_argument("--yes", action="store_true")
    x = ls.add_parser("forget")
    x.add_argument("domain"); x.add_argument("--yes", action="store_true")
    h = sub.add_parser("serve-http", help="local HTTP API on 127.0.0.1")
    h.add_argument("--port", type=int, default=8787)
    sub.add_parser("serve-mcp", help="MCP server on stdio (no ledger writes)")
    sub.add_parser("status", help="show configuration (no secrets) and ledger state")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    agent = Agent()
    try:
        return _run(agent, args)
    except (OSError, ValueError) as e:
        print(f"error: {type(e).__name__}: {str(e)[:200]}", file=sys.stderr)
        return 3


def _run(agent: Agent, args) -> int:
    cmd = args.cmd
    if cmd == "status":
        _out(agent.status()); return 0
    if cmd == "check":
        text, kind = _read_input(args.file)
        if kind == "eml":
            import email, email.policy
            from .mailbox_reader import to_message
            msg = to_message(email.message_from_string(text, policy=email.policy.default), Path(args.file).name)
            r = agent.check_message(msg, ai=not args.no_ai, lang=args.lang)
        else:
            r = agent.check_text(text, ai=not args.no_ai, lang=args.lang)
        _out(r) if args.json else print(_render(r))
        return EXIT[r["verdict"]]
    if cmd == "scan":
        confirm = (lambda dom, masks: _confirm(
            f"Trust {dom}" + (f" and payment details {', '.join(masks)}" if masks else "") +
            " learned from a local file? (headers in a file can be forged)", args.yes)) if args.learn else None
        res = agent.scan(args.path, learn=args.learn, ai=args.ai, lang=args.lang, confirm=confirm)
        if args.json:
            _out(res)
        else:
            c = res["counts"]
            print(f"{res['total']} messages: {c['danger']} danger, {c['check']} check, {c['ok']} no red flags. "
                  f"learned {res['learned']}. {_ai_line(res['ai'])}")
            for r in res["results"]:
                if r["verdict"] != "ok":
                    print(_render(r))
            for e in res["errors"]:
                print(f"  unreadable: {e['id']}: {e['error']}")
        return EXIT["danger"] if res["counts"]["danger"] else (EXIT["check"] if res["counts"]["check"] else 0)
    if cmd == "ask":
        r = agent.ask(args.question, lang=args.lang)
        if args.json:
            _out(r)
        else:
            print(r["answer"]); [print(" -", s) for s in r.get("steps", [])]; print(_ai_line(r["ai"]))
        return 0
    if cmd == "action":
        action = json.loads(args.action_json)
        if not isinstance(action, dict):
            raise ValueError("--json must be an object")
        src = Path(args.source).read_text(encoding="utf-8", errors="replace")[:MAX_READ] if args.source else ""
        r = agent.check_action_signed(action, src) if args.sign else agent.check_action(action, src)
        _out(r)
        return EXIT[r["verdict"]]
    if cmd == "verify-receipt":
        from . import receipt as RC
        rec = json.loads(Path(args.receipt).read_text(encoding="utf-8"))
        rec = rec.get("receipt", rec)
        if not args.action and not args.signature_only:
            print("refused: pass --action (the exact action to be executed) or --signature-only", file=sys.stderr)
            return 3
        ok, why = RC.verify_receipt(rec, args.public_key, json.loads(args.action) if args.action else None,
                                    require_allow=not args.signature_only,
                                    nonce_log=None if args.signature_only else RC.NonceLog(agent.store.home / "used_receipts.json"))
        print(("VALID: " if ok else "INVALID: ") + why)
        return 0 if ok else 2
    if cmd == "ledger":
        return _ledger(agent, args)
    if cmd == "serve-http":
        from .servers import make_server
        srv = make_server(agent, args.port)
        print(f"Gatekeeper Agent API on http://127.0.0.1:{args.port}  (ledger is read-only here)", file=sys.stderr)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        return 0
    if cmd == "serve-mcp":
        from .servers import serve_mcp
        serve_mcp(agent)
        return 0
    return 3


def _ledger(agent: Agent, args) -> int:
    lc = args.lcmd
    if lc == "list":
        _out(LG.summary(agent.ledger())); return 0
    if lc == "verify":
        v = LG.verify_chain(agent.ledger()); _out(v); return 0 if v["ok"] else 2
    dom = _domain(args.domain)
    if not dom:
        raise ValueError("could not read a domain from the argument")
    if lc == "add-sender":
        if not _confirm(f"Mark {dom} as a trusted sender?", args.yes):
            return 4
        _out(agent.ledger_add_sender(dom, args.name, args.email)); return 0
    if lc == "confirm-methods":
        methods = P.find_methods(group_iban(args.details))
        if not methods:
            raise ValueError("no IBAN / account / wallet recognised in the details")
        if not _confirm(f"Mark {', '.join(m['mask'] for m in methods)} as verified payment details of {dom}?", args.yes):
            return 4
        _out(agent.ledger_confirm_methods(dom, methods)); return 0
    if lc == "forget":
        if not _confirm(f"Forget {dom} and all its payment details?", args.yes):
            return 4
        _out(agent.ledger_forget(dom)); return 0
    return 3
