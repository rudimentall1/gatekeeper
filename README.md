# Gatekeeper (Anna App)

Inbox protection for Gmail, running as an Anna App. Read-only access through Anna's Google authorization.

- Rule-based (no AI credits): phishing, brand and domain lookalikes, failed sender authentication, dangerous attachments, hidden instructions aimed at AI assistants.
- Personal ledger of senders and their payment details. A *changed* IBAN/crypto/bank account from a sender you've paid before is a hard `danger`.
- Bills become tasks with due dates. Optional AI explanation (advisory only, cannot change a verdict).
- Paste mode: check any text without connecting Google.

## Layout
- `executas/gatekeeper-inbox/` Python Executa (stdlib only). `gatekeeper/` is the rule engine, `executa_sdk/` is Anna's SDK.
- `bundle/` the UI (static SPA), EN/RU.
- `tools/package_binary.py` builds a PyInstaller binary per OS; `.github/workflows/binaries.yml` builds all four targets.

## Develop
```
python -I -m unittest discover -s tests          # 35 tests
anna-app validate --strict
anna-app dev                                      # local harness
```
Google scope needed: `gmail.readonly` only.
