import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "executas", "gatekeeper-inbox"))

from agent.agent import Agent  # noqa: E402
from agent.store import Store  # noqa: E402
from gatekeeper import ledger as L  # noqa: E402

IBAN = "DE89 3704 0044 0532 0130 00"
ATTACKER = "GB29 NWBK 6016 1331 9268 19"


class Seal(unittest.TestCase):
    def setUp(self):
        self.home = Path(tempfile.mkdtemp())
        self.store = Store(self.home)
        self.agent = Agent(self.store)
        self.agent.ledger_add_sender("utilityco.com", "UtilityCo", "billing@utilityco.com")
        self.agent.ledger_confirm_methods("utilityco.com", [{"kind": "iban", "key": "k1", "mask": "DE•• 3000"}])

    def raw(self):
        return json.loads((self.home / "ledger.json").read_text(encoding="utf-8"))

    def write_raw(self, data):
        (self.home / "ledger.json").write_text(json.dumps(data), encoding="utf-8")

    def test_round_trip_keeps_trust(self):
        led = self.store.load("ledger", None)
        self.assertTrue(led["senders"]["utilityco.com"]["trusted"])
        self.assertNotIn("seal", led)

    def test_swapped_account_is_not_trusted(self):
        data = self.raw()
        meth = data["methods"]["utilityco.com"]
        meth["attacker"] = dict(meth.pop("k1"), mask="GB•• 5432")
        self.write_raw(data)
        self.assertIsNone(self.store.load("ledger", None))
        self.assertEqual(L.trusted_methods(self.agent.ledger(), "utilityco.com"), {})

    def test_removed_seal_is_refused(self):
        data = self.raw()
        data.pop("seal")
        self.write_raw(data)
        self.assertIsNone(self.store.load("ledger", None))

    def test_unsealed_legacy_file_is_refused(self):
        self.write_raw({"v": 1, "senders": {}, "methods": {}, "amounts": {}, "audit": [], "audit_base": ""})
        self.assertIsNone(self.store.load("ledger", None))

    def test_copied_file_without_key_is_refused(self):
        # a ledger copied to another home has a seal that does not match that home's key
        other = Store(Path(tempfile.mkdtemp()))
        other.save("nonces", {})  # gives 'other' its own key
        (other.home / "ledger.json").write_text(json.dumps(self.raw()), encoding="utf-8")
        self.assertIsNone(other.load("ledger", None))

    def test_key_created_once_and_private(self):
        k1 = self.store._key()
        self.assertEqual(k1, self.store._key())
        if os.name == "posix":
            self.assertEqual(os.stat(self.home / "ledger.key").st_mode & 0o777, 0o600)

    def test_other_names_unaffected(self):
        self.store.save("nonces", {"a": {"purpose": "x", "exp": 1e12}})
        self.assertIn("a", self.store.load("nonces", {}))


if __name__ == "__main__":
    unittest.main()
