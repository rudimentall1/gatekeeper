# Gatekeeper privacy policy

Gatekeeper is an Anna App that checks your email for scams, changed payment details and bills.

**What it reads.** With your permission it reads your Gmail messages read-only (`gmail.readonly`) through Anna's Google authorization. It cannot send, delete or change mail. The Google token is handed to the app's Executa by Anna for each call; it is never stored, logged or shown to the app window or to an AI model.

**What it stores.** In your own private Anna app storage only: a list of senders you trust, their payment details as a masked label and a one-way hash (never the full account number), your bill tasks, and which messages you dismissed. You can remove any sender in the People tab.

**What leaves your device or Anna.** Nothing is sent to us or to any third party. Anna AI (the model built into Anna, billed to your Anna AI credits) is used for four things: answering your questions (it sees rule results such as verdicts, signal names, senders' domains, subjects and amounts, never the Google token), a second reading of a suspicious message (a trimmed excerpt of its text, with anything aimed at AI assistants removed), a short briefing after a scan, and the "Explain in plain words" button. The model can only raise a warning, never lower one. Scans and the rule checks themselves run inside the app and cost nothing.

**Contact.** Questions or deletion requests: https://github.com/rudimentall1/gatekeeper/issues
