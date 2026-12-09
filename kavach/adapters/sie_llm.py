"""Chat with tool calls on an open-weight LLM served by Superlinked SIE (`POST /v1/chat/completions`).

Measured 2026-12-03: SIE serves Qwen3.8-27B, DeepSeek-V4.1-Flash, Gemma-4-31B and Qwen3.5-4B with
OpenAI-style tool calls (a first test asked for `kubectl_describe` on the right pod: 384 tokens,
23 credits). Uses the same HTTP transport as the rest of the SIE adapter (plain urllib, Python 3.8).
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from kavach.adapters.sie import BASE_URL, api_key_from_env, http_transport

# Chosen by tools/investigator_eval.py on 8 recorded cluster faults (runs/investigator_eval_20261203-141135.json):
# Qwen3.8-27B 8/8 at 1,979 credits, DeepSeek-V4.1-Flash 8/8 at 3,982 (faster), Qwen3.5-4B 6/8, Gemma-4-31B not
# served for chat (HTTP 404). Rule fixed before the run: correct diagnoses first, then cost. The second model is
# the fallback when the first does not answer (a model can disappear from a serving catalogue).
DEFAULT_MODEL = "Qwen/Qwen3.8-27B-FP8,deepseek-ai/DeepSeek-V4.1-Flash-1017"


@dataclass
class ChatUsage:
    requests: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    credits: float = 0.0
    errors: List[str] = field(default_factory=list)


class SieChat:
    """`chat(messages, tools)` -> the assistant message (dict with `content` and maybe `tool_calls`)."""

    def __init__(self, transport, model: str = DEFAULT_MODEL, max_tokens: int = 1200, temperature: float = 0.0,
                 wait_budget_s: float = 120.0):
        self.models = [m.strip() for m in model.split(",") if m.strip()]  # first = primary, then fallbacks
        self.transport, self.model = transport, self.models[0]
        self.max_tokens, self.temperature, self.wait_budget_s = max_tokens, temperature, wait_budget_s
        self.usage = ChatUsage()

    @classmethod
    def from_env(cls, model: Optional[str] = None, **kw) -> "SieChat":
        base = os.environ.get("SIE_BASE_URL", BASE_URL)
        return cls(http_transport(base, api_key_from_env()), model or os.environ.get("KAVACH_LLM", DEFAULT_MODEL), **kw)

    def chat(self, messages: Sequence[Dict[str, Any]], tools: Sequence[Dict[str, Any]] = ()) -> Dict[str, Any]:
        last: Optional[Exception] = None
        for model in [self.model] + [m for m in self.models if m != self.model]:
            body: Dict[str, Any] = {"model": model, "messages": list(messages), "max_tokens": self.max_tokens,
                                    "temperature": self.temperature}
            if tools:
                body["tools"], body["tool_choice"] = list(tools), "auto"
            self.usage.requests += 1
            try:
                res = self.transport("/v1/chat/completions", body, self.wait_budget_s)
            except Exception as e:  # noqa: BLE001 - try the next model; the caller decides if none answers
                self.usage.errors.append(f"{model}: {str(e)[:160]}")
                last = e
                continue
            if model != self.model:  # stay on the model that answers for the rest of the investigation
                self.model = model
            break
        else:
            raise last if last is not None else RuntimeError("no model configured")
        u = res.get("usage") or {}
        self.usage.prompt_tokens += int(u.get("prompt_tokens", 0))
        self.usage.completion_tokens += int(u.get("completion_tokens", 0))
        self.usage.credits += float(u.get("credits_charged_decimal", u.get("credits_charged", 0)) or 0)
        return (res.get("choices") or [{}])[0].get("message") or {}
