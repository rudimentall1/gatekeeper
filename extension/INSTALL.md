# Install Gatekeeper in your browser

Gatekeeper is a browser extension that checks a message for payment-redirect fraud and for hidden instructions aimed at AI assistants. It works offline. Nothing you check leaves your computer (unless you turn on the optional AI reader yourself).

You do not need a store account. Install it from the zip in two minutes.

## Chrome, Edge, Brave, Opera

1. Download `gatekeeper-chrome-<version>.zip (Firefox: gatekeeper-firefox-<version>.zip)` from the project's GitHub Releases page.
2. **Unzip it** into a folder you will not delete, for example `Documents\Gatekeeper`. The browser reads the folder, not the zip.
3. Open `chrome://extensions` (Edge: `edge://extensions`, Brave: `brave://extensions`).
4. Turn on **Developer mode** (top right in Chrome and Brave, bottom left in Edge).
5. Click **Load unpacked** and pick the folder that contains `manifest.json`.
6. Click the puzzle icon in the toolbar and pin **Gatekeeper**.

Chrome may show a "Disable developer mode extensions" prompt when you restart. That is normal for extensions installed this way; click Cancel or keep it enabled.

## Firefox

Firefox only keeps unsigned extensions until you close it.

1. Unzip the file as above.
2. Open `about:debugging#/runtime/this-firefox`.
3. Click **Load Temporary Add-on** and pick `manifest.json` inside the folder.
4. Repeat after each restart. A permanent install needs the extension to be signed (see STORE-LISTING.md).

## How to use

- **Right-click selected text → "Check with Gatekeeper".** The toolbar icon shows `OK`, `?` or `!`; click it to see why.
- **Paste a message** into the popup and press Check.
- **Scan this page:** in the popup, press "Scan this page" on any website. Gatekeeper reads what you see and also what you cannot (white-on-white text, zero-size text, HTML comments, image alt text) and tells you if the page hides instructions for AI browsing agents. It only reads the tab you are on, only when you press the button.
- **Gmail:** links whose text says one site but go to another get a red outline and ask before opening. Open a message; a small badge at the bottom right shows the verdict. Click it to hide it.
- **Ledger tab:** the people and payment details you have verified. After you confirm a bank detail by phone, press "I verified this by phone" once. From then on, a different account from that sender shows a red alert. "Verify chain" tells you whether the ledger was changed outside Gatekeeper. Export saves it to a file; Import restores it (refused if the file was edited).
- **Settings (⚙):** language, and the optional AI second reader. It is off by default. If you turn it on, the cleaned text is sent to the address you enter; use a local model (Ollama) if you want it to stay on your machine. The AI can only raise a verdict, never lower it.

## Remove it

`chrome://extensions` → Gatekeeper → **Remove**. Your ledger is deleted with it (it lives only in this browser's extension storage).

## Troubleshooting

- *No badge in Gmail:* Gmail changed its page layout. Use right-click or paste instead, and open an issue.
- *"Manifest file is missing or unreadable":* you picked the zip or the wrong folder. Pick the folder that directly contains `manifest.json`.
- *The popup says nothing for a short text:* very short or ordinary text has no red flags; that is the correct answer.

## Limits

Rules cannot catch everything. Gatekeeper does not replace a phone call to confirm new bank details; it makes sure you remember to make one.
