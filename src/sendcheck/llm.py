"""Optional bring-your-own-key AI explanation. Off unless you ask.

The audit itself is 100% free, local, and deterministic: no API key, no
account, no telemetry, nothing bundled. This module exists for one job
the rules engine is bad at — turning a findings list into a plain-English
summary you can send a client, with the DNS changes written out in order.

It only ever runs when you pass ``--explain``, and only with credentials
you supply yourself:

- ``SENDCHECK_LLM_API_KEY`` (falls back to ``OPENAI_API_KEY``) — your key,
  read from the environment, never from a flag, never stored or logged.
- ``SENDCHECK_LLM_BASE_URL`` — any OpenAI-compatible endpoint
  (default ``https://api.openai.com/v1``).
- ``SENDCHECK_LLM_MODEL`` — model name (default ``gpt-4o-mini``).
- ``--llm ollama`` — a local Ollama server instead
  (``http://localhost:11434/v1``, no key needed, nothing leaves the machine).

No key and no Ollama? The audit runs in full, prints one line saying the
AI summary was skipped, and exits exactly as it would have otherwise.
The transport is injectable so the tests exercise this layer with a fake —
no network, no real keys.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass

DEFAULT_BASE_URL = "https://api.openai.com/v1"
DEFAULT_MODEL = "gpt-4o-mini"
OLLAMA_BASE_URL = "http://localhost:11434/v1"
OLLAMA_DEFAULT_MODEL = "llama3.1"

SYSTEM_PROMPT = (
    "You turn email-authentication audit findings (SPF, DKIM, DMARC, MX) into a "
    "short, plain-English summary a marketer can send a client, followed by the "
    "DNS changes to make, in the order they should be made. Use ONLY the findings, "
    "records, and fixes in the JSON you are given: never invent a record, selector, "
    "provider, score, or problem that is not in it, and never promise inbox "
    "placement or deliverability results. Keep the summary under 150 words, then a "
    "numbered fix list. Where a finding says something could not be verified, say so."
)


class LLMError(Exception):
    """The optional AI call failed. The audit result is unaffected."""


@dataclass
class LLMConfig:
    api_key: str | None = None
    base_url: str = DEFAULT_BASE_URL
    model: str = DEFAULT_MODEL
    provider: str = "openai-compatible"

    @classmethod
    def from_env(cls, provider: str | None = None, environ: dict | None = None) -> "LLMConfig":
        env = os.environ if environ is None else environ
        if provider == "ollama":
            return cls(
                # Ollama ignores the key, but its OpenAI-compatible endpoint
                # wants the header present in some versions.
                api_key=env.get("SENDCHECK_LLM_API_KEY") or "ollama",
                base_url=(env.get("SENDCHECK_LLM_BASE_URL") or OLLAMA_BASE_URL).rstrip("/"),
                model=env.get("SENDCHECK_LLM_MODEL") or OLLAMA_DEFAULT_MODEL,
                provider="ollama",
            )
        return cls(
            api_key=env.get("SENDCHECK_LLM_API_KEY") or env.get("OPENAI_API_KEY"),
            base_url=(env.get("SENDCHECK_LLM_BASE_URL") or DEFAULT_BASE_URL).rstrip("/"),
            model=env.get("SENDCHECK_LLM_MODEL") or DEFAULT_MODEL,
            provider="openai-compatible",
        )

    @property
    def available(self) -> bool:
        return bool(self.api_key)

    @property
    def skip_reason(self) -> str:
        return ("AI summary skipped: no API key found (set SENDCHECK_LLM_API_KEY, "
                "or use --llm ollama for a local model). The audit above is complete "
                "without it.")


def urllib_transport(url: str, headers: dict, payload: dict, timeout: float = 60.0) -> dict:
    """POST JSON, return JSON. Stdlib only; swapped for a fake in tests."""
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")[:300]
        raise LLMError(f"LLM endpoint returned HTTP {exc.code}: {body}") from None
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise LLMError(f"could not reach the LLM endpoint at {url} ({exc})") from None


def explain(reports: list[dict], config: LLMConfig, transport=urllib_transport) -> str:
    """Ask the configured model for a client-ready summary of the audit(s).

    ``reports`` are the same dicts ``--json`` emits, so the model sees
    exactly what you see — findings, evidence, fixes, scores — and nothing
    else. Raises :class:`LLMError` on any failure; callers keep the audit.
    """
    if not config.available:
        raise LLMError(config.skip_reason)
    payload = {
        "model": config.model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": json.dumps(reports, indent=2)},
        ],
        "temperature": 0.2,
    }
    headers = {"Authorization": f"Bearer {config.api_key}"}
    response = transport(f"{config.base_url}/chat/completions", headers, payload)
    try:
        text = response["choices"][0]["message"]["content"].strip()
    except (KeyError, IndexError, TypeError, AttributeError):
        raise LLMError("LLM endpoint returned an unexpected response shape "
                       "(expected OpenAI-compatible chat completions)") from None
    if not text:
        raise LLMError("LLM endpoint returned an empty summary")
    return text
