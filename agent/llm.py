"""Pluggable LLM client over urllib. No SDKs.

Providers
  openai     any OpenAI-compatible /chat/completions API (OpenAI, Ollama, LM Studio, OpenRouter, Groq, ...)
  anthropic  Anthropic Messages API

Config (env wins over ~/.gatekeeper/config.json):
  GATEKEEPER_LLM_PROVIDER, GATEKEEPER_LLM_BASE_URL, GATEKEEPER_LLM_MODEL, GATEKEEPER_LLM_API_KEY

The LLM is optional. Without a model nothing here is called and Gatekeeper runs on rules only.
Error messages are built from fixed strings (class of failure, HTTP status), never from request or response
bodies, and every message is passed through redact() so a key cannot leak through an exception.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlparse

from . import store as S

DEFAULT_BASES = {"openai": "https://api.openai.com/v1", "anthropic": "https://api.anthropic.com"}
ANTHROPIC_VERSION = "2023-06-01"
TIMEOUT = 45.0


class LLMError(Exception):
    """Failure talking to the model. The message never contains a key."""


@dataclass
class LLMConfig:
    provider: str = ""
    base_url: str = ""
    model: str = ""
    api_key: str = field(default="", repr=False)  # repr=False: never printed by accident

    def configured(self) -> bool:
        if self.provider not in DEFAULT_BASES or not self.model:
            return False
        # Hosted default endpoints need a key; a custom base URL (Ollama, LM Studio) may not.
        return bool(self.api_key or self.base_url)

    def describe(self) -> dict:
        """Safe to print: no key."""
        if not self.configured():
            return {"configured": False}
        return {"configured": True, "provider": self.provider, "model": self.model,
                "base_url": self.base_url or DEFAULT_BASES[self.provider], "has_key": bool(self.api_key)}


def load_config(home: Optional[S.Store] = None, env: Optional[dict] = None) -> LLMConfig:
    env = os.environ if env is None else env
    file_cfg: dict = {}
    try:
        file_cfg = (home or S.Store()).read_config()
    except Exception:  # noqa: BLE001 - a broken config file means "not configured", not a crash
        file_cfg = {}

    def pick(env_name: str, key: str) -> str:
        return str(env.get(env_name) or file_cfg.get(key) or "").strip()

    provider = pick("GATEKEEPER_LLM_PROVIDER", "provider").lower()
    if provider in ("openai-compatible", "openai_compatible", "ollama", "lmstudio", "openrouter", "groq"):
        provider = "openai"
    return LLMConfig(provider=provider, base_url=pick("GATEKEEPER_LLM_BASE_URL", "base_url").rstrip("/"),
                     model=pick("GATEKEEPER_LLM_MODEL", "model"), api_key=pick("GATEKEEPER_LLM_API_KEY", "api_key"))


class LLM:
    def __init__(self, cfg: LLMConfig, timeout: float = TIMEOUT):
        self.cfg = cfg
        self.timeout = timeout

    def redact(self, text: str) -> str:
        key = self.cfg.api_key
        if key and key in text:
            text = text.replace(key, "[redacted]")
        return text

    def _post(self, url: str, headers: dict, body: dict) -> dict:
        if urlparse(url).scheme not in ("http", "https"):
            raise LLMError("base_url must start with http:// or https://")
        data = json.dumps(body).encode("utf-8")
        last = "request failed"
        for attempt in (1, 2):  # one retry
            req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", **headers}, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    return json.loads(resp.read(2_000_000).decode("utf-8", "replace"))
            except urllib.error.HTTPError as e:
                last = f"HTTP {e.code} from model endpoint"
                if e.code not in (408, 429, 500, 502, 503, 504):
                    break
            except (urllib.error.URLError, TimeoutError, OSError):
                last = "model endpoint unreachable or timed out"
            except ValueError:
                last = "model endpoint returned invalid JSON"
                break
        raise LLMError(self.redact(last))

    def complete(self, system: str, user: str, max_tokens: int = 350, temperature: float = 0.1) -> str:
        if not self.cfg.configured():
            raise LLMError("LLM not configured")
        c = self.cfg
        base = c.base_url or DEFAULT_BASES[c.provider]
        if c.provider == "anthropic":
            hdr = {"anthropic-version": ANTHROPIC_VERSION}
            if c.api_key:
                hdr["x-api-key"] = c.api_key
            url = base if base.endswith("/messages") else base + ("/messages" if base.endswith("/v1") else "/v1/messages")
            out = self._post(url, hdr, {"model": c.model, "max_tokens": max_tokens, "temperature": temperature,
                                        "system": system, "messages": [{"role": "user", "content": user}]})
            parts = out.get("content") if isinstance(out, dict) else None
            text = "".join(p.get("text", "") for p in parts if isinstance(p, dict) and p.get("type") == "text") if isinstance(parts, list) else ""
        else:
            hdr = {"Authorization": f"Bearer {c.api_key}"} if c.api_key else {}
            url = base if base.endswith("/chat/completions") else base + "/chat/completions"
            out = self._post(url, hdr, {"model": c.model, "max_tokens": max_tokens, "temperature": temperature,
                                        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]})
            try:
                text = out["choices"][0]["message"]["content"] or ""
            except (KeyError, IndexError, TypeError):
                text = ""
        text = text.strip() if isinstance(text, str) else ""
        if not text:
            raise LLMError("model returned an empty answer")
        return text
