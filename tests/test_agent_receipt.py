import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from agent import receipt as RC  # noqa: E402
from agent.agent import Agent  # noqa: E402
from agent.store import Store  # noqa: E402

ACTION = {"type": "send", "recipient": "x@evil.test"}


@unittest.skipUnless(RC.AVAILABLE, "cryptography not installed")
class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.agent = Agent(Store(Path(self.tmp.name)), None)

    def tearDown(self):
        self.tmp.cleanup()

    def test_sign_and_verify(self):
        r = self.agent.check_action_signed(ACTION)
        self.assertFalse(r["receipt"]["payload"]["allow"])
        ok, why = RC.verify_receipt(r["receipt"], r["public_key"], ACTION)
        self.assertFalse(ok)  # genuine but a denial: a gate must not treat it as permission
        self.assertIn("NOT allow", why)
        self.assertTrue(RC.verify_receipt(r["receipt"], r["public_key"], ACTION, require_allow=False)[0])

    def test_allow_receipt_verifies(self):
        from gatekeeper import ledger as LG
        led = LG.new_ledger()
        LG.confirm_sender(led, domain="utilityco.com", name="U", email="b@utilityco.com", now="2027-01-01T00:00:00Z")
        self.agent.store.save("ledger", led)
        act = {"type": "send", "recipient": "b@utilityco.com"}
        r = self.agent.check_action_signed(act)
        self.assertTrue(r["allow"])
        self.assertTrue(RC.verify_receipt(r["receipt"], r["public_key"], act)[0])

    def test_receipt_is_single_use(self):
        from gatekeeper import ledger as LG
        led = LG.new_ledger()
        LG.confirm_sender(led, domain="utilityco.com", name="U", email="b@utilityco.com", now="2027-01-01T00:00:00Z")
        self.agent.store.save("ledger", led)
        act = {"type": "send", "recipient": "b@utilityco.com"}
        r = self.agent.check_action_signed(act)
        log = RC.NonceLog(Path(self.tmp.name) / "used.json")
        self.assertTrue(RC.verify_receipt(r["receipt"], r["public_key"], act, nonce_log=log)[0])
        ok, why = RC.verify_receipt(r["receipt"], r["public_key"], act, nonce_log=log)
        self.assertFalse(ok)
        self.assertIn("replay", why)

    def test_fresh_empty_marker_is_not_purged_and_legacy_file_honoured(self):
        import json as _j, time
        base = Path(self.tmp.name) / "m.json"
        log = RC.NonceLog(base)
        n = "cd" * 8
        log.dir.mkdir(parents=True)
        (log.dir / n).write_text("")  # just created by another verifier, contents not written yet
        self.assertFalse(log.claim(n, 4102444800, time.time()))
        base.write_text(_j.dumps({"ef" * 8: int(time.time()) + 100}))
        self.assertFalse(log.claim("ef" * 8, 4102444800, time.time()))

    def test_long_or_future_receipts_rejected(self):
        import time
        key = RC.load_or_create_key(Path(self.tmp.name) / "k.key")
        pub = RC.public_key_b64(key)
        dec = {"verdict": "ok", "allow": True, "reasons": []}
        long_lived = RC.sign_decision(key, ACTION, dec)
        p = long_lived["payload"]; p["expires_at"] = p["issued_at"] + 10**6
        import base64
        long_lived["signature"] = base64.b64encode(key.sign(RC.canonical(p))).decode()
        self.assertFalse(RC.verify_receipt(long_lived, pub, ACTION)[0])
        future = RC.sign_decision(key, ACTION, dec, now=time.time() + 3600)
        self.assertFalse(RC.verify_receipt(future, pub, ACTION)[0])

    def test_concurrent_claims_only_one_wins(self):
        import threading
        log = RC.NonceLog(Path(self.tmp.name) / "race.json")
        wins = []
        def go():
            wins.append(log.claim("ab" * 8, 4102444800, 1.0))
        ts = [threading.Thread(target=go) for _ in range(16)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(sum(wins), 1)
        self.assertFalse(log.claim("../../x", 4102444800, 1.0))

    def test_tampered_verdict_fails(self):
        r = self.agent.check_action_signed(ACTION)
        r["receipt"]["payload"]["allow"] = True
        self.assertFalse(RC.verify_receipt(r["receipt"], r["public_key"], require_allow=False)[0])

    def test_other_action_and_other_key_fail(self):
        r = self.agent.check_action_signed(ACTION)
        self.assertFalse(RC.verify_receipt(r["receipt"], r["public_key"], {**ACTION, "recipient": "y@evil.test"})[0])
        other = RC.public_key_b64(RC.load_or_create_key(Path(self.tmp.name) / "other.key"))
        self.assertFalse(RC.verify_receipt(r["receipt"], other)[0])

    def test_expired_and_malformed(self):
        r = self.agent.check_action_signed(ACTION)
        late = r["receipt"]["payload"]["expires_at"] + 1
        self.assertEqual(RC.verify_receipt(r["receipt"], r["public_key"], now=late)[1], "expired")
        self.assertFalse(RC.verify_receipt({"payload": 1}, r["public_key"])[0])
        self.assertFalse(RC.verify_receipt({}, "not-base64!")[0])

    def test_key_is_stable_and_not_overwritten(self):
        a = self.agent.check_action_signed(ACTION)["public_key"]
        b = self.agent.check_action_signed(ACTION)["public_key"]
        self.assertEqual(a, b)


if __name__ == "__main__":
    unittest.main()
