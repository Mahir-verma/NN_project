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

import httpx
from dotenv import load_dotenv

# On your own computer, keys can live in a private .env file next to this one (git ignores it).
load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))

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


def ask_json(provider: str, system: str, user: str, timeout: float = 30) -> dict:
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
    try:
        r = httpx.post(url, headers=headers, json=body, timeout=timeout)
    except httpx.HTTPError as exc:
        raise LLMError(f"could not reach {provider} ({type(exc).__name__})") from None
    if r.status_code != 200:
        raise LLMError(f"{provider} answered with HTTP {r.status_code}")   # never echo the body: it may quote the key
    try:
        data = r.json()
        text = ("".join(b.get("text", "") for b in data["content"]) if provider == "anthropic"
                else data["choices"][0]["message"]["content"])
    except (KeyError, IndexError, TypeError, ValueError):
        raise LLMError(f"{provider} sent an answer in an unexpected format") from None
    return parse_json(text)
