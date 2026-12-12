"""Gatekeeper Telegram bot. Forward or paste a suspicious message, get a verdict.

    TELEGRAM_BOT_TOKEN=... python integrations/telegram/bot.py

Standard library only (long polling over the Bot API). Nothing is stored, nothing leaves
your machine except the Telegram messages themselves. The verdict comes from the rule engine.
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import MAX_CHARS, check, render  # noqa: E402

HELP = ("Send me (or forward) any email, SMS or letter that feels off. "
        "I check it for phishing, payment fraud and hidden instructions aimed at AI assistants, "
        "and tell you if it is safe to act on. Paste headers too if you have them.")


def reply_for(text: str) -> str:
    text = (text or "").strip()
    if text.startswith("/start") or text.startswith("/help") or not text:
        return HELP
    if len(text) > MAX_CHARS:
        return f"That is too long. Paste the relevant part (under {MAX_CHARS} characters)."
    return render(check(text))


def api(token: str, method: str, **params):
    data = urllib.parse.urlencode(params).encode()
    with urllib.request.urlopen(f"https://api.telegram.org/bot{token}/{method}", data, timeout=70) as r:
        return json.load(r)["result"]


def main() -> None:
    token = os.environ.get("TELEGRAM_BOT_TOKEN")
    if not token:
        sys.exit("Set TELEGRAM_BOT_TOKEN (create one with @BotFather).")
    offset = 0
    while True:
        try:
            for upd in api(token, "getUpdates", offset=offset, timeout=50):
                offset = upd["update_id"] + 1
                msg = upd.get("message") or {}
                text = msg.get("text") or msg.get("caption") or ""
                if msg.get("chat"):
                    api(token, "sendMessage", chat_id=msg["chat"]["id"], text=reply_for(text))
        except OSError:
            time.sleep(5)


if __name__ == "__main__":
    main()
