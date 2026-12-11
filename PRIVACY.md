# Gatekeeper privacy policy

Gatekeeper is an Anna App that checks your email for scams, changed payment details and bills.

**What it reads.** With your permission it reads your Gmail messages read-only (`gmail.readonly`) through Anna's Google authorization. It cannot send, delete or change mail. The Google token is handed to the app's Executa by Anna for each call; it is never stored, logged or shown to the app window or to an AI model.

**What it stores.** In your own private Anna app storage only: a list of senders you trust, their payment details as a masked label and a one-way hash (never the full account number), your bill tasks, and which messages you dismissed. You can remove any sender in the People tab.

**What leaves your device or Anna.** Nothing is sent to us or to any third party. The checks are rules that run inside the app. If you press "Explain in plain words", a short summary of the result (verdict, rule names, masked details, no full email text) is sent to Anna's AI model, which uses your Anna AI credits.

**Contact.** Questions or deletion requests: https://github.com/rudimentall1/gatekeeper/issues
