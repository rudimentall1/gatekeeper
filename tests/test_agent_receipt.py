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
        ok, why = RC.verify_receipt(r["receipt"], r["public_key"], ACTION)
        self.assertTrue(ok, why)
        self.assertFalse(r["receipt"]["payload"]["allow"])
        self.assertIn("(decision was NOT allow)", why)

    def test_tampered_verdict_fails(self):
        r = self.agent.check_action_signed(ACTION)
        r["receipt"]["payload"]["allow"] = True
        self.assertFalse(RC.verify_receipt(r["receipt"], r["public_key"])[0])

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
