# Gatekeeper

Gatekeeper tells you whether a message is a scam before you act on it. Paste an email, an SMS or a letter, or let it read your Gmail (read-only), and you get one of three answers: no red flags, check first, or don't engage.

I built it after watching how fake invoices actually work. The scary ones don't look like phishing. They look like your landlord's bill with one digit of the IBAN changed. So besides the usual checks, Gatekeeper keeps a small personal ledger of who you have paid and how, and raises a hard alarm when the payment details of a known sender change.

## How it decides

Two layers, and the split matters.

1. **Rules decide.** A deterministic engine (plain Python, no dependencies) looks at sender authentication, lookalike domains, link tricks, attachments, pressure and secrecy wording, and payment details. Same input, same answer, no network, no cost.
2. **A language model reads second and can only raise the alarm.** On Anna it uses the host model (Anna AI) to read the text like a person would and to answer questions in plain language. It can move "no red flags" up to "check first", never the other way. Everything from the mail is wrapped as untrusted data before the model sees it, and any text aimed at an AI assistant is stripped first.

Things you can do with Anna AI: ask in your own words ("any bills due this week?", "is this message from my bank real?"), get a short briefing after a scan, and get a plain-language explanation of any verdict. The model turns your question into a small structured query that the code runs itself, so it cannot be talked into showing or doing anything else.

It also catches the newer trick: hidden instructions in an email meant for an AI assistant that reads your inbox.

## Where it runs

| | |
|---|---|
| Anna App | the full thing, with Gmail and Anna AI (`bundle/`, `executas/gatekeeper-inbox/`) |
| MCP server | `integrations/mcp/server.py`: `check_message`, `scan_untrusted_text` |
| Telegram bot | `integrations/telegram/bot.py` |
| Local HTTP API | `integrations/http/server.py` |
| Browser extension | `integrations/extension/` (right-click selected text) |

See `integrations/README.md` for how to start each one. UI languages: English, Russian, Spanish, Portuguese, Ukrainian, Turkish, Chinese.

## Privacy

Mail is read on your own Anna agent with the `gmail.readonly` scope only. The Google login never reaches the app. Details in `PRIVACY.md`.

## Development

```
python -I -m unittest discover -s tests     # engine, AI layer, plugin protocol, integrations
anna-app validate --strict
anna-app dev                                 # local harness
```

Layout: `executas/gatekeeper-inbox/gatekeeper/` is the engine (`engine.py`, `lexicon.py`, `ledger.py`, `ask.py` for the model boundary), `bundle/` is the UI, `tools/package_binary.py` builds a per-OS binary and `.github/workflows/binaries.yml` runs it for the four platforms.

## Known limits

- Text-only checks have no sender headers, so they are weaker than a Gmail scan. The UI says so.
- Detection lists are written by hand for English and Russian first. Other languages get the UI, not yet the full phrase lists.
- It is not an antivirus. It does not open attachments.
