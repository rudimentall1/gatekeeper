import json
import sys
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "integrations"
sys.path[:0] = [str(ROOT), str(ROOT / "telegram"), str(ROOT / "http")]

import bot  # noqa: E402
import server as http_server  # noqa: E402

PHISH = ("From: PayPal Support <support@paypa1-secure.top>\nSubject: Urgent\n\n"
         "Your account is suspended. Verify your password within 24 hours: http://paypa1-secure.top/login")


class TelegramReplies(unittest.TestCase):
    def test_help(self):
        self.assertIn("phishing", bot.reply_for("/start"))
        self.assertIn("phishing", bot.reply_for(""))

    def test_phish_gets_warning(self):
        out = bot.reply_for(PHISH)
        self.assertTrue(out.startswith(("DANGER", "CHECK FIRST")))

    def test_too_long(self):
        self.assertIn("too long", bot.reply_for("a" * 25_000))


class HttpApi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http_server.make_server(0)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def post(self, body, origin=None):
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}/check", json.dumps(body).encode(),
                                     {"Content-Type": "application/json", **({"Origin": origin} if origin else {})})
        return urllib.request.urlopen(req, timeout=10)

    def test_check_returns_verdict(self):
        with self.post({"text": PHISH}) as r:
            self.assertIn(json.load(r)["verdict"], ("check", "danger"))

    def test_cors_only_for_known_origins(self):
        with self.post({"text": PHISH}, "https://evil.example") as r:
            self.assertIsNone(r.headers.get("Access-Control-Allow-Origin"))
        with self.post({"text": PHISH}, "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") as r:
            self.assertEqual(r.headers.get("Access-Control-Allow-Origin"), "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

    def test_bad_input(self):
        with self.assertRaises(urllib.error.HTTPError) as c:
            self.post({"text": ""})
        self.assertEqual(c.exception.code, 400)


if __name__ == "__main__":
    unittest.main()
