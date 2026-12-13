"""Signed verdict receipts: a Gatekeeper decision anyone can verify offline with only the public key.

Same envelope as Verigate attestations: {"payload": {...}, "signature": base64(Ed25519 over canonical JSON)},
canonical JSON = sorted keys, no spaces. A downstream policy gate (Verigate or your own) can require a fresh
receipt with allow=true for the exact action before it lets the agent act.

Needs the optional `cryptography` package (pip install cryptography). Without it the rest of the agent works.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import time
from pathlib import Path
from typing import Optional

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    AVAILABLE = True
except ImportError:  # pragma: no cover - exercised only where the package is missing
    AVAILABLE = False

TTL_SECONDS = 300


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def action_digest(action: dict) -> str:
    """Fingerprint of the exact action that was judged. Changing any field changes the digest."""
    return hashlib.sha256(canonical(action)).hexdigest()


def _need():
    if not AVAILABLE:
        raise RuntimeError("signed receipts need the 'cryptography' package: pip install cryptography")


def load_or_create_key(path: Path):
    _need()
    path = Path(path)
    if path.exists():
        return Ed25519PrivateKey.from_private_bytes(base64.b64decode(path.read_text().strip()))
    key = Ed25519PrivateKey.generate()
    raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # never overwrite an existing key
    with os.fdopen(fd, "w") as f:
        f.write(base64.b64encode(raw).decode("ascii"))
    return key


def public_key_b64(key) -> str:
    return base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode("ascii")


def sign_decision(key, action: dict, decision: dict, audit_head: str = "", now: Optional[float] = None) -> dict:
    _need()
    t = int(now if now is not None else time.time())
    payload = {
        "v": 1, "type": "gatekeeper.decision",
        "issued_at": t, "expires_at": t + TTL_SECONDS, "nonce": secrets.token_hex(8),
        "action_digest": action_digest(action),
        "verdict": decision["verdict"], "allow": bool(decision["allow"]),
        "reasons": sorted({r["code"] for r in decision.get("reasons", [])}),
        "ledger_audit_head": audit_head,
        "issuer": public_key_b64(key),
    }
    return {"payload": payload, "signature": base64.b64encode(key.sign(canonical(payload))).decode("ascii")}


class NonceLog:
    """Verifier-side record of receipts already honoured. A receipt is single-use: replaying it is refused until it
    expires (after that the expiry check refuses it anyway)."""

    def __init__(self, path: Path):
        self.path = Path(path)

    def _load(self) -> dict:
        try:
            d = json.loads(self.path.read_text(encoding="utf-8"))
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            return {}

    def seen(self, nonce: str, now: float) -> bool:
        return self._load().get(nonce, 0) >= now

    def add(self, nonce: str, expires_at: int, now: float) -> None:
        d = {k: v for k, v in self._load().items() if v >= now}
        d[nonce] = expires_at
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(d), encoding="utf-8")
        os.replace(tmp, self.path)


def verify_receipt(receipt: dict, public_key_b64_str: str, action: Optional[dict] = None, now: Optional[float] = None,
                   require_allow: bool = True, nonce_log: Optional[NonceLog] = None) -> tuple[bool, str]:
    """(valid, reason). Never raises on a forged or malformed receipt. Fails closed: a genuine receipt whose decision
    was not "allow" is NOT valid unless the caller passes require_allow=False (signature-only check).
    Pass ``action`` to bind the receipt to that exact action; gates must always pass it.
    Pass ``nonce_log`` to make the receipt single-use (replay is refused); a gate that executes on it must."""
    _need()
    try:
        payload, sig = receipt["payload"], base64.b64decode(receipt["signature"], validate=True)
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64_str, validate=True))
        pub.verify(sig, canonical(payload))
    except InvalidSignature:
        return False, "signature does not match: tampered or forged"
    except Exception as e:  # malformed input is an expected case
        return False, "malformed receipt or key: " + type(e).__name__
    if payload.get("type") != "gatekeeper.decision" or payload.get("v") != 1:
        return False, "not a Gatekeeper v1 decision"
    if payload.get("issuer") != public_key_b64_str:
        return False, "issuer does not match the key"
    t = now if now is not None else time.time()
    if not (isinstance(payload.get("expires_at"), int) and t <= payload["expires_at"]):
        return False, "expired"
    if action is not None and payload.get("action_digest") != action_digest(action):
        return False, "receipt is for a different action"
    if require_allow and payload.get("allow") is not True:
        return False, "genuine receipt, but the decision was NOT allow"
    if nonce_log is not None:
        nonce = str(payload.get("nonce") or "")
        if not nonce:
            return False, "receipt has no nonce"
        if nonce_log.seen(nonce, t):
            return False, "replay: this receipt was already used"
        nonce_log.add(nonce, payload["expires_at"], t)
    return True, "valid"
