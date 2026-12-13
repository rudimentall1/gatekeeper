# Тексты для заявок на хакатоны

Вставляйте как есть, подправляйте под поля формы. Всё ниже соответствует репозиторию на 2026-12-12; чего нет в коде, тут не заявлено.

## Название
Gatekeeper

## Одной строкой (до 140 знаков)
An AI guard for your inbox: ask if an email is a scam, catch changed bank details and prompt injection before you act.

## Короткое описание (3 предложения)
Gatekeeper is a dependency-free Python rule engine that detects scams, phishing, changed bank details and prompt injection in any text, with an LLM "second reader" that can only raise a verdict, never lower it. The same engine ships as an Anna App, an MCP server, a Telegram bot, a local HTTP API and a browser extension. It is MIT licensed and built so that a tricked model cannot clear a scam.

## Полное описание
The scams that cost people real money rarely look like phishing. They look like your landlord's invoice with one digit of the IBAN changed. Gatekeeper keeps a small personal ledger of who you have paid and how. When a sender you already know suddenly gives different bank or crypto details, it raises a hard alarm and shows old and new details side by side.

Rules decide the verdict: sender authentication, lookalike domains, link tricks, attachments, pressure wording, payment details. A language model reads second. It turns plain-language questions ("any bills due this week?") into a small structured query that the code runs itself, reads suspicious text as a second reader, and explains the result. It can move a verdict up (OK to Check, Check to Danger), never down. Mail content is treated as untrusted: text aimed at AI assistants is stripped before the model sees it.

It also protects AI agents: `scan_untrusted_text` (MCP) tells an agent whether a page, email or document contains instructions aimed at it, including hidden text.

## Что показать в демо (2 минуты)
1. Paste a fake bank alert: verdict Danger with the rules that fired.
2. Paste a "boss needs gift cards" message the rules pass as OK: the AI second reader raises it to Check/Danger and explains why.
3. Ask in plain words: "Is anything dangerous in my mail?" after a scan.
4. MCP: call `scan_untrusted_text` on a page with a hidden "ignore previous instructions" line.

## Что сделано в период хакатона
(Подставьте даты периода конкретного хакатона.) MCP server, Telegram bot, local HTTP API, browser extension 0.3.0 (Chrome and Firefox), independent local agent with signed decisions, Open Agentic Web site, seven UI languages, about 200 automated tests. The core rule engine existed before; everything listed here was built or substantially rewritten from December 2026.

## Ссылки
- Repository: https://github.com/rudimentall1/gatekeeper
- Integrations: https://github.com/rudimentall1/gatekeeper/tree/main/integrations
- Privacy: https://github.com/rudimentall1/gatekeeper/blob/main/PRIVACY.md

## Честные ограничения (если форма просит)
Pasted-text checks have no sender headers. Detection phrase lists are hand-written for English and Russian first. Telegram bot and browser extension are built but not battle-tested. No Gmail add-on yet.

## Под конкретные площадки
- **Open Agentic Web (Cognizant/Mozilla):** упор на MCP `scan_untrusted_text` и расширение: защита браузерных агентов от скрытых инструкций. Нужен open source (есть, MIT) и описание, что обновлено после 2026-11-11.
- **Bittensor (HackQuest), трек Dev Tools:** старый код допустим, если раскрыт в README и форме. Укажите, что ядро существовало раньше, интеграции новые.
- **Twilio Voice AI:** отменено решением владельца (платный номер). Код `voice/` остаётся в репозитории, не заявлять как проверенную функцию.
- **NLnet:** форма спрашивает про генерацию кода ИИ. Отвечайте честно: репозиторий разрабатывался с помощью Claude Code, это видно по `Co-Authored-By` в коммитах.
