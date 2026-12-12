# Integrations

The rule engine in `executas/gatekeeper-inbox/gatekeeper/` is plain Python with no dependencies, so it runs anywhere.
Each integration below is a thin wrapper. The verdict always comes from the same rules; the surrounding model (if any) only explains.

| Where | What | Run |
|---|---|---|
| Anna | The app itself, with Anna AI (ask box, second reading, briefing) | install from the Anna store |
| MCP (Claude Desktop, Cursor, any agent) | `check_message`, `scan_untrusted_text` | `python integrations/mcp/server.py` |
| Telegram | forward a message, get a verdict | `TELEGRAM_BOT_TOKEN=... python integrations/telegram/bot.py` |
| Local HTTP API | `POST /check` on 127.0.0.1 | `python integrations/http/server.py` |
| Browser (Chrome/Edge) | right-click selected text | load `integrations/extension/` unpacked, with the API running |

Claude Desktop config for MCP:

```json
{ "mcpServers": { "gatekeeper": { "command": "python", "args": ["/path/to/gatekeeper/integrations/mcp/server.py"] } } }
```

Not built yet: a Gmail add-on. Google add-ons run on Google's servers and cannot call a localhost API, so it needs a hosted endpoint.
