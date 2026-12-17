"""One small client for every supported LLM. Keys come only from environment variables or a private .env file.

    groq       GROQ_API_KEY        hosted, works when deployed
    gemini     GEMINI_API_KEY      hosted, works when deployed
    anthropic  ANTHROPIC_API_KEY   hosted, works when deployed
    ollama     (no key)            only on your own computer

Model names change often. Override with LLM_MODEL if a default has been retired.
"""
from __future__ import annotations

import json
import os
import re
import time

import httpx
from dotenv import load_dotenv

# On your own computer, keys can live in a private .env file in the main project folder (git ignores it).
load_dotenv(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env"))

PROVIDERS = {
    "groq": ("https://api.groq.com/openai/v1/chat/completions", "GROQ_API_KEY", "openai/gpt-oss-20b"),
    "gemini": ("https://generativelanguage.googleapis.com/v1beta/openai/chat/completions", "GEMINI_API_KEY", "gemini-3.8-flash"),
    "anthropic": ("https://api.anthropic.com/v1/messages", "ANTHROPIC_API_KEY", "claude-haiku-5-5"),
    "ollama": ("http://localhost:11434/v1/chat/completions", None, "llama3.1"),
}


class LLMError(RuntimeError):
    pass


def available() -> list:
    out = [p for p, (_, key, _) in PROVIDERS.items() if key and os.getenv(key)]
    if os.getenv("ENABLE_OLLAMA") == "1":
        out.append("ollama")
    return out


def parse_json(text: str) -> dict:
    """Models sometimes wrap JSON in ``` fences or add a sentence; take the outermost object."""
    m = re.search(r"\{.*\}", text or "", re.S)
    if not m:
        raise LLMError("the model did not return JSON")
    try:
        obj = json.loads(m.group(0))
    except json.JSONDecodeError as exc:
        raise LLMError(f"the model returned invalid JSON ({exc.msg})") from None
    if not isinstance(obj, dict):
        raise LLMError("the model did not return a JSON object")
    return obj


def _retry_after(r) -> float:
    try:
        return max(float(r.headers.get("retry-after", "")), 0.5)
    except ValueError:
        return 5.0


def _error_code(r) -> str:
    """Only the provider's short error code. The full message is never shown: it may quote the key."""
    try:
        code = r.json()["error"].get("code") or r.json()["error"].get("type") or ""
    except (ValueError, KeyError, TypeError, AttributeError):
        return ""
    return f", {code}" if isinstance(code, str) and re.fullmatch(r"[a-z_]{3,40}", code) else ""


def ask_json(provider: str, system: str, user: str, timeout: float = 30, max_wait: float = 0) -> dict:
    """max_wait: how many seconds in total we may wait when the free plan says 'too many requests'."""
    if provider not in PROVIDERS:
        raise LLMError(f"unknown provider '{provider}'")
    url, key_name, default_model = PROVIDERS[provider]
    key = os.getenv(key_name, "") if key_name else ""
    if key_name and not key:
        raise LLMError(f"{key_name} is not set")
    model = os.getenv("LLM_MODEL") or default_model
    if provider == "anthropic":
        headers = {"x-api-key": key, "anthropic-version": "2023-06-01"}
        body = {"model": model, "max_tokens": 2500, "system": system, "messages": [{"role": "user", "content": user}]}
    else:
        headers = {"Authorization": f"Bearer {key}"} if key else {}
        body = {"model": model, "response_format": {"type": "json_object"},
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
    if provider == "groq" and "gpt-oss" in model:
        body["reasoning_effort"] = "low"        # short thinking: fewer tokens, so the free limit lasts longer
    stop, bad_json_retry = time.monotonic() + max_wait, True
    while True:
        try:
            r = httpx.post(url, headers=headers, json=body, timeout=timeout)
        except httpx.HTTPError as exc:
            raise LLMError(f"could not reach {provider} ({type(exc).__name__})") from None
        if r.status_code == 429:
            wait = _retry_after(r)
            if time.monotonic() + wait > stop:
                raise LLMError(f"{provider} free limit reached, try again in {wait:.0f} s (HTTP 429{_error_code(r)})")
            time.sleep(wait)
            continue
        if r.status_code == 400 and bad_json_retry and _error_code(r) in (", json_validate_failed", ", tool_use_failed"):
            bad_json_retry = False              # broken JSON, or the model tried to run a tool itself; one more try
            body["messages"] = [*body["messages"], {"role": "user", "content": "Do not call any function. Reply with the JSON object as plain text."}]
            continue
        if r.status_code != 200:
            raise LLMError(f"{provider} answered with HTTP {r.status_code}{_error_code(r)}")
        break
    try:
        data = r.json()
        text = ("".join(b.get("text", "") for b in data["content"]) if provider == "anthropic"
                else data["choices"][0]["message"]["content"])
    except (KeyError, IndexError, TypeError, ValueError):
        raise LLMError(f"{provider} sent an answer in an unexpected format") from None
    return parse_json(text)
