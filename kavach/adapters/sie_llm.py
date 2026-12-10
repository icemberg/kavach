"""Chat with tool calls on an open-weight LLM served by Superlinked SIE (`POST /v1/chat/completions`).

Measured 2026-12-03: SIE serves Qwen3.8-27B, DeepSeek-V4.1-Flash, Gemma-4-31B and Qwen3.5-4B with
OpenAI-style tool calls (a first test asked for `kubectl_describe` on the right pod: 384 tokens,
23 credits). Uses the same HTTP transport as the rest of the SIE adapter (plain urllib, Python 3.8).
"""
from __future__ import annotations

import logging
import os
import time
from dataclasses import dataclass, field
from typing import Any, Sequence

from kavach.adapters.sie import BASE_URL, api_key_from_env, http_transport

# Chosen by tools/investigator_eval.py on 8 recorded cluster faults (runs/investigator_eval_20261203-141135.json):
# Qwen3.8-27B 8/8 at 1,979 credits, DeepSeek-V4.1-Flash 8/8 at 3,982 (faster), Qwen3.5-4B 6/8, Gemma-4-31B not
# served for chat (HTTP 404). Rule fixed before the run: correct diagnoses first, then cost. The second model is
# the fallback when the first does not answer (a model can disappear from a serving catalogue).
log = logging.getLogger(__name__)

DEFAULT_MODEL = "Qwen/Qwen3.8-27B-FP8,deepseek-ai/DeepSeek-V4.1-Flash-1017"


@dataclass
class ChatUsage:
    requests: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cached_tokens: int = 0  # prompt tokens served from SIE's prefix cache (billed lower)
    credits: float = 0.0
    errors: list[str] = field(default_factory=list)


class SieChat:
    """`chat(messages, tools)` -> the assistant message (dict with `content` and maybe `tool_calls`)."""

    def __init__(self, transport, model: str = DEFAULT_MODEL, max_tokens: int = 1200, temperature: float = 0.0,
                 wait_budget_s: float = 120.0):
        self.models = [m.strip() for m in model.split(",") if m.strip()]  # first = primary, then fallbacks
        self.transport, self.model = transport, self.models[0]
        self.max_tokens, self.temperature, self.wait_budget_s = max_tokens, temperature, wait_budget_s
        self.usage = ChatUsage()

    @classmethod
    def from_env(cls, model: str | None = None, **kw) -> SieChat:
        base = os.environ.get("SIE_BASE_URL", BASE_URL)
        return cls(http_transport(base, api_key_from_env()), model or os.environ.get("KAVACH_LLM", DEFAULT_MODEL), **kw)

    def chat(self, messages: Sequence[dict[str, Any]], tools: Sequence[dict[str, Any]] = ()) -> dict[str, Any]:
        last: Exception | None = None
        for model in [self.model] + [m for m in self.models if m != self.model]:
            body: dict[str, Any] = {"model": model, "messages": list(messages), "max_tokens": self.max_tokens,
                                    "temperature": self.temperature}
            if tools:
                body["tools"], body["tool_choice"] = list(tools), "auto"
            res = None
            for attempt in range(3):
                self.usage.requests += 1
                try:
                    res = self.transport("/v1/chat/completions", body, self.wait_budget_s)
                    break
                except Exception as e:
                    self.usage.errors.append(f"{model}: {str(e)[:160]}")
                    last = e
                    # a dropped connection is retried on the same model (found on the benchmark, 2026-12-09:
                    # "connection forcibly closed by the remote host" ended one investigation); a refusal is not
                    if not _transient(e) or attempt == 2:
                        break
                    time.sleep(1.5 * (attempt + 1))
            if res is None:
                continue
            if model != self.model:  # stay on the model that answers for the rest of the investigation
                self.model = model
            break
        else:
            raise last if last is not None else RuntimeError("no model configured")
        u = res.get("usage") or {}
        self.usage.prompt_tokens += int(u.get("prompt_tokens", 0))
        self.usage.completion_tokens += int(u.get("completion_tokens", 0))
        cached = int((u.get("prompt_tokens_details") or {}).get("cached_tokens", 0) or 0)
        self.usage.cached_tokens += cached
        log.debug("SIE chat %s: prompt %s (cached %s), completion %s, credits %s", self.model, u.get("prompt_tokens"), cached,
                  u.get("completion_tokens"), u.get("credits_charged_decimal"))
        self.usage.credits += float(u.get("credits_charged_decimal", u.get("credits_charged", 0)) or 0)
        return (res.get("choices") or [{}])[0].get("message") or {}


def _transient(e: Exception) -> bool:
    """A network fault or a busy server, worth one more try; a 4xx answer (bad request, context too long) is not."""
    t = f"{type(e).__name__} {e}".lower()
    if "context_length" in t or " 400" in t or " 401" in t or " 403" in t or " 404" in t:
        return False
    return any(w in t for w in ("urlerror", "connection", "timed out", "timeout", "reset", "10054", "502", "503", "504",
                                "429", "temporarily", "remote end closed"))
