"""Small atomic JSON store under ~/.gatekeeper (override with GATEKEEPER_HOME).

Files: ledger.json, tasks.json, last_scan.json, nonces.json, config.json (written by the user, only read here).
Writes go to a temp file in the same directory and are moved into place with os.replace, so a crash never leaves
half a file. Mode 0600 is applied where the OS supports it (a no-op on most Windows setups).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

NONCE_TTL = 600


def default_home() -> Path:
    env = os.environ.get("GATEKEEPER_HOME")
    return Path(env).expanduser() if env else Path.home() / ".gatekeeper"


class Store:
    def __init__(self, home: Optional[Path] = None):
        self.home = Path(home) if home else default_home()

    def _path(self, name: str) -> Path:
        return self.home / f"{name}.json"

    # The ledger (trusted senders and payment accounts) is sealed with an HMAC key kept in its own file, not in
    # the ledger. A ledger file edited or replaced by something without that key fails the check and is read as
    # EMPTY: nothing is trusted, so every payee falls back to "check". Old unsealed ledgers are read as empty too.
    def _key(self) -> bytes:
        path = self.home / "ledger.key"
        try:
            return bytes.fromhex(path.read_text(encoding="ascii").strip())
        except (OSError, ValueError):
            pass
        self.home.mkdir(parents=True, exist_ok=True)
        key = secrets.token_bytes(32)
        try:
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            return bytes.fromhex(path.read_text(encoding="ascii").strip())
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(key.hex())
        return key

    def _seal(self, data: dict) -> str:
        body = {k: data.get(k) for k in ("senders", "methods", "audit", "audit_base")}
        raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return hmac.new(self._key(), raw, hashlib.sha256).hexdigest()

    def load(self, name: str, default: Any) -> Any:
        try:
            data = json.loads(self._path(name).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return default
        if name == "ledger":
            if not isinstance(data, dict) or not isinstance(data.get("seal"), str):
                return default
            if not hmac.compare_digest(data["seal"], self._seal(data)):
                return default
            data = {k: v for k, v in data.items() if k != "seal"}
        return data

    def save(self, name: str, data: Any) -> None:
        if name == "ledger" and isinstance(data, dict):
            data = dict(data)
            data["seal"] = self._seal(data)
        self.home.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.home, 0o700)
        except OSError:
            pass
        fd, tmp = tempfile.mkstemp(dir=str(self.home), prefix=f".{name}.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False, indent=1)
                fh.flush()
                os.fsync(fh.fileno())
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            os.replace(tmp, self._path(name))
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def read_config(self) -> dict:
        cfg = self.load("config", {})
        return cfg if isinstance(cfg, dict) else {}

    # approval nonces: one-time, expiring tokens an interactive approval step can hand out and later consume
    def issue_nonce(self, purpose: str, now: Optional[float] = None) -> str:
        now = time.time() if now is None else now
        live = {k: v for k, v in self.load("nonces", {}).items() if isinstance(v, dict) and v.get("exp", 0) > now}
        nonce = secrets.token_hex(8)
        live[nonce] = {"purpose": str(purpose)[:60], "exp": now + NONCE_TTL}
        self.save("nonces", live)
        return nonce

    def consume_nonce(self, nonce: str, purpose: str, now: Optional[float] = None) -> bool:
        now = time.time() if now is None else now
        data = self.load("nonces", {})
        rec = data.pop(nonce, None) if isinstance(data, dict) else None
        self.save("nonces", data if isinstance(data, dict) else {})
        return bool(isinstance(rec, dict) and rec.get("purpose") == purpose and rec.get("exp", 0) > now)
