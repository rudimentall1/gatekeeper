# Store listing text (for later submission; not required for hackathons)

Fees, to the best of my knowledge, verify before paying: Chrome Web Store has a one-time developer registration fee (about 5 USD). Microsoft Edge Add-ons and Firefox AMO are free.

**Name:** Gatekeeper: payment fraud and AI-agent guard

**Short description (132 chars max):** Catches changed bank details and hidden instructions for AI assistants before you act. Works offline, private by design.

**Long description:**
Gatekeeper checks a message before you pay, click or let an AI assistant read it.
- Remembers where each sender normally asks you to pay. If the same sender suddenly gives a different account, or an account that belongs to another company, you get a red alert.
- Finds text written to hijack AI assistants: hidden instructions, forged system messages, fake tool calls, data-stealing image links, invisible characters.
- Explains every finding in plain language, in 7 languages.
- Works offline. Your ledger stays in this browser. An optional AI second reader is off by default and can only make a verdict stricter.
Open source (MIT).

**Single purpose:** Detect fraud and prompt-injection in text the user is about to act on.

**Permission justifications**
- `contextMenus`: the right-click "Check with Gatekeeper" on selected text.
- `activeTab` and `scripting`: only when you press "Scan this page", to read the current tab (visible and hidden text) on this device.
- `storage`: keeps the ledger, settings and last result on the device.
- Host access `https://mail.google.com/*` (content script): reads the open message on screen to show a verdict badge. Nothing is transmitted.
- No remote code. No analytics. No data sold or shared.

**Privacy practices:** collects no personal data; nothing is sent off the device unless the user enables the AI reader and enters an endpoint, in which case the cleaned message text is sent to that endpoint only.
