import asyncio
import base64
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
EXE = os.path.abspath(os.path.join(HERE, "..", "executas", "gatekeeper-inbox"))
sys.path.insert(0, EXE)

import gatekeeper_inbox_plugin as plug  # noqa: E402
from gatekeeper import gmail  # noqa: E402

PASS = "mx.google.com; dkim=pass; spf=pass; dmarc=pass"
FAIL = "mx.google.com; dkim=fail; spf=fail; dmarc=fail"
IBAN_A = "DE89 3704 0044 0532 0130 00"
IBAN_B = "GB82 WEST 1234 5698 7654 32"


def b64(s):
    return base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")


def gmsg(mid, frm, subject, body, auth, ts):
    return {"id": mid, "threadId": mid, "snippet": body[:90], "internalDate": str(ts), "payload": {
        "headers": [{"name": "From", "value": frm}, {"name": "Subject", "value": subject}, {"name": "Authentication-Results", "value": auth}],
        "mimeType": "text/plain", "body": {"data": b64(body)}}}


MAILBOX = {
    "a1": gmsg("a1", "Utility Co <billing@utilityco.com>", "Invoice INV-100", f"Amount due: $100.00. Due date: 2027-03-01. Pay to IBAN {IBAN_A}", PASS, 1_800_000_000_000),
    "a2": gmsg("a2", "Utility Co <billing@utilityco.com>", "Updated bank details", f"Amount due: $100.00. Due date: 2027-03-05. Our bank details have changed. IBAN {IBAN_B}", PASS, 1_800_100_000_000),
    "a3": gmsg("a3", "PayPal <service@paypa1-secure.com>", "Account suspended", "Verify your password within 24 hours: http://paypa1-secure.com/login", FAIL, 1_800_200_000_000),
    "a4": gmsg("a4", "Mom <mom@example.org>", "Dinner?", "Are you free on Sunday?", PASS, 1_800_300_000_000),
}


SENT_TO = {"billing@utilityco.com"}  # addresses the fake user has written to before


def approval(store, action, domain, nonce="n" * 20, ts=None):
    """What a click in the app window writes; tests stand in for the UI."""
    import time
    store.d["gk:approve:" + nonce] = {"action": action, "domain": domain, "ts": (time.time() if ts is None else ts) * 1000}
    return nonce


class AiDown:
    """Stands in for Anna's host LLM being unavailable; rules must work regardless."""

    async def create_message(self, **kw):
        from executa_sdk import SamplingError
        raise SamplingError(-32001, "unavailable")


def install_fake_gmail():
    gmail.has_sent_to = lambda token, email: email in SENT_TO
    gmail.profile_email = lambda token: "me@example.com"
    gmail.list_ids = lambda token, q, limit: list(MAILBOX)[:limit]
    gmail.get_metadata = lambda token, mid: MAILBOX[mid]
    gmail.get_full = lambda token, mid: MAILBOX[mid]


def run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


class PluginTools(unittest.TestCase):
    def setUp(self):
        install_fake_gmail()
        plug._sampling = AiDown()
        self.store = plug.use_memory_store()
        self.creds = {"GMAIL_ACCESS_TOKEN": "ya29.fake"}

    def call(self, tool, args=None, creds=None):
        return run(plug.dispatch(tool, args or {}, self.creds if creds is None else creds))

    def test_scan_requires_google(self):
        r = self.call("gk_scan_inbox", {}, creds={})
        self.assertFalse(r["success"])
        self.assertEqual(r["error"]["code"], "google_not_connected")

    def test_scan_end_to_end(self):
        r = self.call("gk_scan_inbox", {"days": 14})
        self.assertTrue(r["success"], r)
        d = r["data"]
        by = {x["id"]: x for x in d["results"]}
        self.assertEqual(by["a2"]["verdict"], "danger")          # changed bank details vs a1 in the same scan
        self.assertIn("payment_details_changed", by["a2"]["hard"])
        self.assertEqual(by["a3"]["verdict"], "danger")          # brand spoof
        self.assertEqual(by["a1"]["verdict"], "ok")
        self.assertNotIn("a4", by)                               # quiet personal mail stays out of the list
        self.assertEqual(d["counts"]["danger"], 2)
        self.assertEqual(d["results"][0]["verdict"], "danger")   # danger first
        # ledger learned only from the clean authenticated invoice
        led = self.store.d["gk:ledger:v1"]
        self.assertIn("utilityco.com", led["senders"])
        self.assertNotIn("paypa1-secure.com", led["senders"])
        self.assertEqual(len(led["methods"]["utilityco.com"]), 1)
        # task only for the non-danger bill
        tasks = self.store.d["gk:tasks:v1"]["items"]
        self.assertEqual([t["msg_id"] for t in tasks], ["a1"])
        # token never appears in results
        self.assertNotIn("ya29", json.dumps(r))

    def test_scan_is_idempotent_for_tasks(self):
        self.call("gk_scan_inbox", {})
        self.call("gk_scan_inbox", {})
        self.assertEqual(len(self.store.d["gk:tasks:v1"]["items"]), 1)

    def test_scope_error_is_explained(self):
        def boom(token, q, limit):
            raise gmail.GmailError(403, "scope", "x")
        gmail.list_ids = boom
        r = self.call("gk_scan_inbox", {})
        self.assertEqual(r["error"]["code"], "gmail_scope")

    def test_dismiss_hides_from_next_scan(self):
        self.call("gk_dismiss", {"id": "a3"})
        d = self.call("gk_scan_inbox", {})["data"]
        self.assertNotIn("a3", {x["id"] for x in d["results"]})
        self.call("gk_dismiss", {"id": "a3", "undo": True})
        d = self.call("gk_scan_inbox", {})["data"]
        self.assertIn("a3", {x["id"] for x in d["results"]})

    def test_check_text_does_not_persist(self):
        r = self.call("gk_check_text", {"text": "From: PayPal <x@paypa1.com>\nAuthentication-Results: mx; dmarc=fail\n\nVerify your password now."})
        self.assertEqual(r["data"]["result"]["verdict"], "danger")
        self.assertEqual(self.store.d, {})

    def test_ledger_confirm_replace_and_forget(self):
        self.call("gk_scan_inbox", {})
        new = [{"kind": "iban", "key": "k" * 24, "mask": "GB•• •••• 5432"}]
        n1 = approval(self.store, "replace_methods", "utilityco.com", "a" * 20)
        r = self.call("gk_ledger", {"action": "replace_methods", "domain": "utilityco.com", "methods_json": json.dumps(new), "approval": n1})
        row = next(s for s in r["data"]["senders"] if s["domain"] == "utilityco.com")
        self.assertEqual([m["mask"] for m in row["methods"]], ["GB•• •••• 5432"])
        n2 = approval(self.store, "forget", "utilityco.com", "b" * 20)
        r = self.call("gk_ledger", {"action": "forget", "domain": "utilityco.com", "approval": n2})
        self.assertEqual(r["data"]["total"], 0)

    def test_ledger_changes_need_ui_approval(self):
        self.call("gk_scan_inbox", {})
        before = json.dumps(self.store.d["gk:ledger:v1"], sort_keys=True)
        for args in ({"action": "forget", "domain": "utilityco.com"},
                     {"action": "confirm", "domain": "evil.example", "methods_json": "[]"},
                     {"action": "forget", "domain": "utilityco.com", "approval": "z" * 20}):   # no such record
            r = self.call("gk_ledger", args)
            self.assertEqual(r["error"]["code"], "approval_required", args)
        # a record for another action/domain does not authorise this one, and is consumed
        n = approval(self.store, "confirm", "other.com", "c" * 20)
        r = self.call("gk_ledger", {"action": "forget", "domain": "utilityco.com", "approval": n})
        self.assertEqual(r["error"]["code"], "approval_required")
        self.assertNotIn("gk:approve:" + n, self.store.d)
        # stale record
        n = approval(self.store, "forget", "utilityco.com", "d" * 20, ts=1)
        self.assertEqual(self.call("gk_ledger", {"action": "forget", "domain": "utilityco.com", "approval": n})["error"]["code"], "approval_required")
        self.assertEqual(json.dumps(self.store.d["gk:ledger:v1"], sort_keys=True), before)
        # a valid approval is single use
        n = approval(self.store, "forget", "utilityco.com", "e" * 20)
        self.assertTrue(self.call("gk_ledger", {"action": "forget", "domain": "utilityco.com", "approval": n})["success"])
        self.assertEqual(self.call("gk_ledger", {"action": "forget", "domain": "utilityco.com", "approval": n})["error"]["code"], "approval_required")

    def test_new_sender_is_not_trusted_without_prior_contact(self):
        SENT_TO.clear()
        try:
            d = self.call("gk_scan_inbox", {})["data"]
        finally:
            SENT_TO.add("billing@utilityco.com")
        by = {x["id"]: x for x in d["results"]}
        self.assertEqual(self.store.d["gk:ledger:v1"]["senders"], {})          # nothing auto-trusted
        self.assertTrue(by["a1"].get("trust_offer"))                           # UI offers an explicit "Trust"
        self.assertNotIn("payment_details_changed", by["a2"]["hard"])          # no baseline, so no false "changed"
        self.assertEqual(by["a3"]["verdict"], "danger")                        # real phishing still caught

    def test_tasks_lifecycle(self):
        self.call("gk_scan_inbox", {})
        t = self.call("gk_tasks", {"action": "list"})["data"]["items"][0]
        self.call("gk_tasks", {"action": "done", "id": t["id"]})
        self.assertEqual(self.call("gk_tasks", {"action": "list"})["data"]["items"][0]["status"], "done")
        r = self.call("gk_tasks", {"action": "add", "title": "Renew passport", "due": "2027-05-01"})
        self.assertTrue(r["success"])
        r = self.call("gk_tasks", {"action": "add", "title": "x", "due": "not-a-date"})
        self.assertFalse(r["success"])

    def test_explain_rejects_garbage(self):
        self.assertFalse(self.call("gk_explain", {"result_json": "{}"})["success"])
        self.assertFalse(self.call("gk_explain", {"result_json": "nope"})["success"])

    def test_unknown_tool(self):
        with self.assertRaises(plug.RpcError):
            self.call("gk_nope", {})


class WireProtocol(unittest.TestCase):
    """Drive the real process over stdio and play the Anna host."""

    def test_describe_initialize_invoke_with_reverse_rpc(self):
        p = subprocess.Popen([sys.executable, "-I", os.path.join(EXE, "gatekeeper_inbox_plugin.py")], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", cwd=EXE)

        def send(obj):
            p.stdin.write(json.dumps(obj) + "\n")
            p.stdin.flush()

        def read():
            return json.loads(p.stdout.readline())

        try:
            send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2.0"}})
            self.assertEqual(read()["result"]["protocolVersion"], "2.0")
            send({"jsonrpc": "2.0", "id": 2, "method": "describe"})
            d = read()["result"]
            self.assertEqual({t["name"] for t in d["tools"]}, set(plug.TOOLS))
            self.assertEqual(d["credentials"][0]["name"], "GMAIL_ACCESS_TOKEN")
            send({"jsonrpc": "2.0", "id": 3, "method": "invoke", "params": {"tool": "gk_check_text", "arguments": {"text": "Verify your password within 24 hours or your account will be suspended."}, "context": {"invoke_id": "i1"}}})
            sampled = []
            while True:  # play the host: answer reverse storage and sampling RPCs until the invoke result arrives
                frame = read()
                if frame.get("method", "").startswith("storage/"):
                    send({"jsonrpc": "2.0", "id": frame["id"], "result": {"value": None, "exists": False}})
                    continue
                if frame.get("method") == "sampling/createMessage":
                    sampled.append(frame["params"])
                    reply = {"suspicion": 2, "asks_for": ["login"], "impersonates": "", "reason": "Pressure to log in."}
                    send({"jsonrpc": "2.0", "id": frame["id"], "result": {"role": "assistant", "model": "host-model", "stopReason": "endTurn",
                                                                           "content": {"type": "text", "text": json.dumps(reply)}}})
                    continue
                self.assertEqual(frame["id"], 3)
                res = frame["result"]
                break
            self.assertTrue(res["success"])
            self.assertIn(res["data"]["result"]["verdict"], ("check", "danger"))
            self.assertEqual(len(sampled), 1)                      # one host-LLM call, in the check path
            self.assertIn("<evidence>", sampled[0]["messages"][0]["content"]["text"])
            self.assertTrue(res["data"]["result"]["ai"]["used"])
            send({"jsonrpc": "2.0", "id": 4, "method": "invoke", "params": {"tool": "nope", "arguments": {}}})
            self.assertEqual(read()["error"]["code"], -32601)
        finally:
            p.stdin.close()
            p.terminate()


if __name__ == "__main__":
    unittest.main()
