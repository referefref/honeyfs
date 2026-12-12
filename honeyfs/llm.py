"""Language model back ends: offline, OpenAI-compatible and Anthropic.

Only the configured endpoint is ever contacted. Replies are cached by a hash
of the request, in a cache directory that must be outside the output.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

Transport = Callable[[str, dict, bytes, float], "tuple[int, bytes]"]


class LLMError(RuntimeError):
    pass


class BudgetExhausted(LLMError):
    pass


@dataclass
class Completion:
    text: str
    truncated: bool = False
    cached: bool = False


def urllib_transport(url: str, headers: dict, body: bytes, timeout: float) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - operator-configured URL
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read() if hasattr(e, "read") else b""


def default_cache_dir() -> Path:
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "honeyfs" / "cache"
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "honeyfs"


class Cache:
    def __init__(self, path: Optional[Path]) -> None:
        self.path = Path(path) if path else None
        self._lock = threading.Lock()

    def key(self, parts: list) -> str:
        return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()

    def get(self, key: str) -> Optional[dict]:
        if not self.path:
            return None
        f = self.path / key[:2] / f"{key}.json"
        try:
            return json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def put(self, key: str, value: dict) -> None:
        if not self.path:
            return
        d = self.path / key[:2]
        with self._lock:
            d.mkdir(parents=True, exist_ok=True)
            tmp = d / f"{key}.tmp{threading.get_ident()}"
            tmp.write_text(json.dumps(value), encoding="utf-8")
            os.replace(tmp, d / f"{key}.json")


class Backend:
    name = "offline"
    model = ""
    base_url = ""

    def __init__(self, cache: Optional[Cache] = None, max_calls: int = 0, timeout: float = 120.0,
                 retries: int = 2, transport: Optional[Transport] = None,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        self.cache = cache or Cache(None)
        self.max_calls = max_calls
        self.timeout = timeout
        self.retries = retries
        self.transport = transport or urllib_transport
        self.sleep = sleep
        self.calls = 0
        self.cache_hits = 0
        self._lock = threading.Lock()

    @property
    def enabled(self) -> bool:
        return False

    def _reserve(self) -> None:
        with self._lock:
            if self.max_calls and self.calls >= self.max_calls:
                raise BudgetExhausted("model call budget used up")
            self.calls += 1

    def complete(self, system: str, prompt: str, max_tokens: int, temperature: float,
                 seed: int) -> Completion:
        parts = [self.name, self.base_url, self.model, system, prompt, max_tokens, temperature, seed]
        key = self.cache.key(parts)
        hit = self.cache.get(key)
        if hit is not None:
            with self._lock:
                self.cache_hits += 1
            return Completion(hit.get("text", ""), bool(hit.get("truncated")), cached=True)
        self._reserve()
        last: Exception = LLMError("no attempt made")
        for attempt in range(self.retries + 1):
            try:
                comp = self._call(system, prompt, max_tokens, temperature, seed)
                self.cache.put(key, {"text": comp.text, "truncated": comp.truncated})
                return comp
            except LLMError as e:
                last = e
                if "status 4" in str(e) and "status 429" not in str(e):
                    break  # client errors other than rate limits will not improve
                self.sleep(min(30.0, 1.5 * (2 ** attempt)))
            except (OSError, ValueError) as e:
                last = LLMError(str(e))
                self.sleep(min(30.0, 1.5 * (2 ** attempt)))
        raise last

    def _post(self, url: str, headers: dict, payload: dict) -> dict:
        body = json.dumps(payload).encode()
        status, raw = self.transport(url, headers, body, self.timeout)
        if status != 200:
            snippet = raw[:200].decode("utf-8", "replace") if raw else ""
            raise LLMError(f"status {status}: {snippet}")
        try:
            return json.loads(raw.decode("utf-8"))
        except ValueError as e:
            raise LLMError(f"bad JSON from model endpoint: {e}") from e

    def _call(self, system: str, prompt: str, max_tokens: int, temperature: float, seed: int) -> Completion:
        raise LLMError("offline back end makes no calls")


class OfflineBackend(Backend):
    name = "offline"


class OpenAICompatBackend(Backend):
    """OpenAI chat completions API, also served by Ollama, vLLM and others."""

    name = "openai"

    def __init__(self, model: str, base_url: str = "https://api.openai.com/v1", api_key: Optional[str] = None,
                 send_seed: bool = True, **kw) -> None:
        super().__init__(**kw)
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key if api_key is not None else os.environ.get("OPENAI_API_KEY", "")
        self.send_seed = send_seed

    @property
    def enabled(self) -> bool:
        return True

    def _call(self, system: str, prompt: str, max_tokens: int, temperature: float, seed: int) -> Completion:
        payload = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}],
            "max_tokens": max_tokens,
            "temperature": temperature,
        }
        if self.send_seed:
            payload["seed"] = seed
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        data = self._post(f"{self.base_url}/chat/completions", headers, payload)
        try:
            choice = data["choices"][0]
            text = choice["message"]["content"] or ""
        except (KeyError, IndexError, TypeError) as e:
            raise LLMError(f"unexpected reply shape: {e}") from e
        return Completion(text, choice.get("finish_reason") == "length")


class AnthropicBackend(Backend):
    """Native Anthropic Messages API (POST /v1/messages)."""

    name = "anthropic"
    API_VERSION = "2023-06-01"

    def __init__(self, model: str = "claude-opus-5-5", base_url: str = "https://api.anthropic.com",
                 api_key: Optional[str] = None, effort: str = "low", **kw) -> None:
        super().__init__(**kw)
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key if api_key is not None else os.environ.get("ANTHROPIC_API_KEY", "")
        self.effort = effort
        if not self.api_key:
            raise LLMError("set ANTHROPIC_API_KEY for the anthropic back end")

    @property
    def enabled(self) -> bool:
        return True

    def _call(self, system: str, prompt: str, max_tokens: int, temperature: float, seed: int) -> Completion:
        payload = {
            "model": self.model,
            "max_tokens": max_tokens,
            "system": system,
            "messages": [{"role": "user", "content": prompt}],
        }
        if self.effort:
            payload["output_config"] = {"effort": self.effort}
        headers = {
            "Content-Type": "application/json",
            "x-api-key": self.api_key,
            "anthropic-version": self.API_VERSION,
        }
        data = self._post(f"{self.base_url}/v1/messages", headers, payload)
        stop = data.get("stop_reason")
        if stop == "refusal":
            raise LLMError("status 400: the model declined the request")
        blocks = data.get("content") or []
        text = "".join(b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text")
        return Completion(text, stop == "max_tokens")


def make_backend(kind: str, model: Optional[str] = None, base_url: Optional[str] = None,
                 cache_dir: Optional[Path] = None, max_calls: int = 40, timeout: float = 120.0,
                 retries: int = 2, transport: Optional[Transport] = None) -> Backend:
    cache = Cache(cache_dir) if cache_dir else Cache(None)
    common = dict(cache=cache, max_calls=max_calls, timeout=timeout, retries=retries, transport=transport)
    if kind == "offline":
        return OfflineBackend(**common)
    if kind == "ollama":
        url = base_url or os.environ.get("OLLAMA_BASE_URL") or "http://localhost:11434/v1"
        return OpenAICompatBackend(model or "qwen2.5:3b", url, api_key=os.environ.get("OPENAI_API_KEY", "ollama"), **common)
    if kind in ("openai", "vllm"):
        url = base_url or os.environ.get("OPENAI_BASE_URL") or "https://api.openai.com/v1"
        return OpenAICompatBackend(model or "gpt-4o-mini", url, **common)
    if kind == "anthropic":
        url = base_url or os.environ.get("ANTHROPIC_BASE_URL") or "https://api.anthropic.com"
        return AnthropicBackend(model or "claude-opus-5-5", url, **common)
    raise ValueError(f"unknown --llm {kind!r} (offline, ollama, openai, vllm, anthropic)")
