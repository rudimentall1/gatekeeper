"""Small atomic JSON store under ~/.gatekeeper (override with GATEKEEPER_HOME).

Files: ledger.json, tasks.json, last_scan.json, nonces.json, config.json (written by the user, only read here).
Writes go to a temp file in the same directory and are moved into place with os.replace, so a crash never leaves
half a file. Mode 0600 is applied where the OS supports it (a no-op on most Windows setups).
"""
from __future__ import annotations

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

    def load(self, name: str, default: Any) -> Any:
        try:
            return json.loads(self._path(name).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return default

    def save(self, name: str, data: Any) -> None:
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
