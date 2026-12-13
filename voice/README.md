# Gatekeeper Hotline (Twilio Voice)

Call a number, read out a suspicious message or say who you are about to pay and the account. Gatekeeper answers
by voice: stop / check / no warning signs, with the top two reasons.

How it works: Twilio ConversationRelay does speech-to-text and text-to-speech and talks to `voice/server.py` over a
WebSocket. `voice/dialog.py` turns the transcript into a `check_text` or `check_action` call on the same rule engine
the extension uses. The verdict sentence comes from the rules, never from a model. If an LLM is configured
(`~/.gatekeeper/config.json`, same as the agent) it is only used to pull the company name and amount out of a messy
transcript; its output is validated and it cannot soften a verdict. Without an LLM everything still works.

Voice is read-only for your ledger. Nothing said on a phone can mark a sender or account as trusted: a voice, or a
recording of one, is not proof of identity. Add trusted senders with the extension or `python -m agent ledger`.

## Run

```
set TWILIO_AUTH_TOKEN=...      (from your Twilio console; never commit it)
set PUBLIC_URL=https://your.domain
python -m voice --host 0.0.0.0 --port 8787
```

Every request is checked against `X-Twilio-Signature`; without a token the server refuses to start
(`--insecure-dev` is for local tests only). Max 8 simultaneous calls, 40 turns per call, 64 KB per WebSocket frame.

Twilio side: buy a voice number, set "A call comes in" to `POST https://your.domain/voice`. Twilio needs a public
HTTPS/WSS address, so put a reverse proxy with a TLS certificate (Caddy, nginx) in front of port 8787, with
WebSocket upgrade enabled.

Owner numbers: `--owner +15551234567` or `VOICE_OWNER_NUMBERS=+1555...,+1666...` (strict E.164). Only those callers get
checks against your records; everyone else gets a text scan with an empty ledger. Caller ID can be spoofed, so a PIN as a
second factor is a sensible next step (not built).

## Not verified

- A real call. Tests use a fake WebSocket client and a self-computed signature, not Twilio traffic.
- The exact ConversationRelay message fields (`setup`, `prompt`/`voicePrompt`, `text`/`token`, `end`) are written
  from the public docs as remembered. Check them against the current docs before a demo.
- The signature scheme follows Twilio's documented algorithm but was not compared with a real signed request.
- Speech transcripts of long account numbers are error-prone; the engine only recognises IBANs, and a misheard digit
  yields "not recognised" or a mismatch, which fails safe (check), not "ok".
- English only for now.
