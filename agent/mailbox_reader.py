"""Read local mail (.eml, .mbox, or a directory of them) into the engine's message dicts. Stdlib only."""
from __future__ import annotations

import email
import email.policy
import email.utils
import mailbox
from pathlib import Path
from typing import Iterator, Union

from . import __version__  # noqa: F401  (keeps sys.path set up for the engine import below)
from gatekeeper.textutil import parse_html

MAX_FILE = 50_000_000
MAX_MESSAGES = 2000
POLICY = email.policy.default


def _s(v) -> str:
    try:
        return str(v) if v is not None else ""
    except Exception:  # noqa: BLE001 - malformed header objects
        return ""


def _hdr(em, name: str) -> str:
    try:
        return _s(em.get(name, ""))
    except Exception:  # noqa: BLE001
        return ""


def _part_text(part) -> str:
    try:
        return part.get_content()
    except Exception:  # noqa: BLE001 - unknown charset etc.
        payload = part.get_payload(decode=True) or b""
        return payload.decode("utf-8", "replace")


def to_message(em, msg_id: str) -> dict:
    """Convert an email.message.EmailMessage to the engine's message dict."""
    plain: list[str] = []
    html: list[str] = []
    attachments: list[str] = []
    for part in em.walk():
        if part.is_multipart():
            continue
        fn = ""
        try:
            fn = part.get_filename() or ""
        except Exception:  # noqa: BLE001
            pass
        ctype = part.get_content_type()
        if fn:
            attachments.append(_s(fn))
        elif ctype == "text/plain":
            plain.append(_part_text(part))
        elif ctype == "text/html":
            html.append(_part_text(part))
    text, hidden, links = "", "", []
    if html:
        parsed = parse_html("\n".join(html))
        text, hidden, links = parsed["text"], parsed["hidden_text"], parsed["links"]
    if plain and len(text) < 40:
        text = "\n".join(plain)
    # Only the topmost Authentication-Results (stamped by the last receiving server) counts; a sender can forge lower ones.
    ar = em.get_all("Authentication-Results") or []
    auth = _s(ar[0]) if ar else ""
    date = _hdr(em, "Date")
    try:
        date = email.utils.parsedate_to_datetime(date).isoformat() if date else ""
    except (TypeError, ValueError):
        date = ""
    return {
        "id": msg_id, "thread_id": "", "source": "file",
        "from": _hdr(em, "From"), "reply_to": _hdr(em, "Reply-To"), "subject": _hdr(em, "Subject"),
        "auth": auth, "bulk": bool(_hdr(em, "List-Unsubscribe")), "has_headers": True,
        "snippet": " ".join(text.split())[:200], "text": text, "hidden_text": hidden, "links": links,
        "attachments": attachments, "date": date,
    }


def _is_mbox(path: Path) -> bool:
    if path.suffix.lower() == ".mbox":
        return True
    if path.suffix.lower() == ".eml":
        return False
    try:
        return path.open("rb").read(5) == b"From "
    except OSError:
        return False


def _files(path: Path) -> list[Path]:
    if path.is_dir():
        return sorted(p for p in path.rglob("*") if p.is_file() and p.suffix.lower() in (".eml", ".mbox"))
    return [path]


def iter_messages(path: Union[str, Path]) -> Iterator[tuple[str, Union[dict, Exception]]]:
    """Yield (id, message-dict) or (id, exception) per message. Never raises for a single bad message."""
    path = Path(path)
    if not path.exists():
        yield str(path), FileNotFoundError("path does not exist")
        return
    count = 0
    for f in _files(path):
        try:
            if f.stat().st_size > MAX_FILE:
                yield f.name, ValueError("file too large")
                continue
            if _is_mbox(f):
                box = mailbox.mbox(str(f), factory=lambda fp: email.message_from_binary_file(fp, policy=POLICY), create=False)
                for key in list(box.keys()):
                    count += 1
                    if count > MAX_MESSAGES:
                        yield f.name, ValueError(f"message limit {MAX_MESSAGES} reached")
                        return
                    mid = f"{f.name}#{key}"
                    try:
                        yield mid, to_message(box[key], mid)
                    except Exception as e:  # noqa: BLE001
                        yield mid, e
                box.close()
            else:
                count += 1
                if count > MAX_MESSAGES:
                    yield f.name, ValueError(f"message limit {MAX_MESSAGES} reached")
                    return
                with f.open("rb") as fh:
                    yield f.name, to_message(email.message_from_binary_file(fh, policy=POLICY), f.name)
        except Exception as e:  # noqa: BLE001
            yield f.name, e
