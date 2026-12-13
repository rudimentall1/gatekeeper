# Gatekeeper Agent

A standalone, Anna-independent version of Gatekeeper: it checks emails, SMS and letters for phishing, payment fraud,
changed bank details and hidden instructions aimed at AI agents, and it can gate an AI agent's `pay` / `send` actions.
Same deterministic rule engine as the Anna app (`executas/gatekeeper-inbox/gatekeeper`, reused in place), its own
optional LLM, its own local storage. Python 3.10+, standard library only, no pip install.

The verdict comes from rules. The LLM is optional and can only **raise** a verdict (second reader) or phrase an answer;
it never lowers one. Mail text reaches the model only after `agentguard.sanitize` + `spotlight`.

## Install

```
git clone <this repo> && cd gatekeeper
python -m agent status
```

## Configure an LLM (optional)

Without one everything runs rule-only and output says `ai: not configured`.
Environment variables (or the same keys in `~/.gatekeeper/config.json`: `provider`, `base_url`, `model`, `api_key`):

```
# Ollama (local, no key; mail text never leaves your machine)
GATEKEEPER_LLM_PROVIDER=openai GATEKEEPER_LLM_BASE_URL=http://localhost:11434/v1 GATEKEEPER_LLM_MODEL=llama3.1

# OpenAI (also OpenRouter / Groq / LM Studio: change the base URL)
GATEKEEPER_LLM_PROVIDER=openai GATEKEEPER_LLM_MODEL=gpt-4o-mini GATEKEEPER_LLM_API_KEY=...

# Anthropic
GATEKEEPER_LLM_PROVIDER=anthropic GATEKEEPER_LLM_MODEL=<model id> GATEKEEPER_LLM_API_KEY=...
```

Prefer the env var over the config file for keys. A hosted provider receives the (sanitised) mail text: use Ollama if that matters.

## Use

```
python -m agent check message.txt          # or message.eml, or - for stdin; exit code 0 ok / 1 check / 2 danger
python -m agent scan ~/Mail/export.mbox    # .eml, .mbox or a directory; --learn, --ai, --json
python -m agent ask "which bills are due soon?"     # answers about the last scan
python -m agent action --json '{"type":"pay","payee":"Northwind","domain":"northwind.com","destination":"DE89 3704 0044 0532 0130 00"}' --source mail.txt
python -m agent ledger list | verify
python -m agent ledger add-sender northwind.com
python -m agent ledger confirm-methods northwind.com "IBAN DE89 3704 0044 0532 0130 00"
python -m agent ledger forget northwind.com
python -m agent serve-http [--port 8787]   # 127.0.0.1 only: POST /check /action /sanitize, GET /health /status
python -m agent serve-mcp                  # stdio MCP: check_message, scan_untrusted_text, sanitize, check_action
```

Data lives in `~/.gatekeeper/` (override with `GATEKEEPER_HOME`): `ledger.json`, `tasks.json`, `last_scan.json`,
`nonces.json`, mode 0600 where the OS allows, written atomically. The ledger stores hashes and masks of payment
details, never the raw IBAN.

Ledger-modifying commands (`add-sender`, `confirm-methods`, `forget`, and `scan --learn`) are CLI-only. They ask
`y/N` on a terminal and refuse when stdin is not a terminal unless a human passes `--yes`. MCP and HTTP cannot write the ledger.
`scan --learn` learns only from mails with a clean verdict and passing SPF+DKIM or DMARC in the topmost
`Authentication-Results` header, and still asks a human to approve every new sender (headers in a local file can be forged).

## Signed decisions (optional, needs `pip install cryptography`)

```
python -m agent action --sign --json '{"type":"pay","domain":"utilityco.com","destination":"DE89 3704 0044 0532 0130 00"}' > out.json
python -m agent verify-receipt out.json --public-key <public_key from out.json> --action '<same action JSON>'
```

The receipt is an Ed25519 signature over the verdict, the reason codes and a fingerprint of the exact action, valid for
5 minutes. Same envelope as Verigate attestations, so a policy gate can require "a fresh, allow=true Gatekeeper receipt
for exactly this action" before an agent is allowed to pay. Anyone with the public key can verify it offline. The key
lives in `~/.gatekeeper/signing.key` (0600).

## Honest limits

- Rules are heuristics. `ok` means "no red flags found", never "safe". A new, well-written scam from an unknown sender can pass.
- The ledger protects only what you taught it. Payment-redirect detection needs a trusted bank detail on file first.
- For local files the `Authentication-Results` header is trusted as found (topmost one). A file from an untrusted source can forge it,
  so only `--learn` on mail exports you got from your own mail server.
- The engine recognises IBANs written in groups of four in mail text; compact IBANs are regrouped only for `action` and `confirm-methods`.
- The AI reader and `ask` depend on model quality; they are advisory. LLM calls were tested against a fake local server only
  (see `tests/test_agent.py`), not against real providers.
- No Gmail/IMAP connector here: scan reads exported `.eml` / `.mbox` files.

Tests: `python -I -W ignore -m unittest discover -s tests`
