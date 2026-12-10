"""SIE Serverless adapter (Superlinked Inference Engine) over plain HTTP/JSON.

Plain HTTP instead of `sie-sdk` because the SDK needs Python >= 3.12 while the
legacy models run on 3.8. Wire format: POST /v1/extract/{model} and
POST /v1/score/{model} (see tools/sie_smoke.py, verified 2026-11-30).

Credit discipline (each request costs credits):
  * called per incident, never per flow (detection stays on local models);
  * small models only (0.6B reranker, 300M guard);
  * answers cached, so identical text never costs twice;
  * hard per-hour call budget; when exhausted -> local fallback, not more spend;
  * short provisioning wait; a cold model -> local fallback for this call
    instead of blocking the control loop for minutes;
  * every request counted in `stats` for the audit trail.
"""
from __future__ import annotations

import http.client
import json
import os
import sys
import time
import urllib.error
import urllib.request
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Sequence

from kavach.ports import GuardResult, SiePort

BASE_URL = "https://api.superlinked.com"


@dataclass(frozen=True)
class SieModels:
    classify: str = "knowledgator/gliclass-instruct-large-v1.0"
    extract: str = "urchade/gliner_multi-v2.1"
    rerank: str = "Qwen/Qwen3-Reranker-0.6B"
    guard: str = "fastino/gliguard-LLMGuardrails-300M"
    encode: str = "BAAI/bge-m3"
    decide: str = "fastino/GLiNER2.5-Decide"


# gliguard is a HARM screen with fixed labels safe/unsafe (sie repo: models/fastino__gliguard-...yaml,
# examples/guardrails). It is NOT a prompt-injection screen (the repo measured 19.8 % recall), so Kavach
# keeps its local pattern check as the injection defence and uses gliguard as a second, harm layer.
GUARD_LABELS = ("safe", "unsafe")
RERANK_INSTRUCTION = ("Return the runbook whose actions fix this kind of Kubernetes incident, "
                      "not one that describes a different incident.")


class SieUnavailable(RuntimeError):
    pass


def api_key_from_env() -> str:
    """SIE_API_KEY from the process, or the Windows user environment (setx)."""
    key = os.environ.get("SIE_API_KEY", "")
    if not key and sys.platform == "win32":
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as k:
                key = winreg.QueryValueEx(k, "SIE_API_KEY")[0]
        except OSError:
            key = ""
    if not key:
        raise SieUnavailable("SIE_API_KEY is not set")
    return key


Transport = Callable[[str, Dict[str, Any], float], Dict[str, Any]]


def http_transport(base_url: str, api_key: str) -> Transport:
    from kavach.adapters.httpjson import check_url

    check_url(base_url, secret=True)  # the API key is never sent over plain http to another host

    def post(path: str, body: dict[str, Any], wait_budget_s: float) -> dict[str, Any]:
        deadline = time.time() + wait_budget_s
        data = json.dumps(body).encode()
        while True:
            req = urllib.request.Request(base_url + path, data=data, method="POST", headers={  # noqa: S310  (checked above)
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            })
            try:
                # LLM answers (sie_llm.py) can take longer than the small models: follow the caller's budget
                with urllib.request.urlopen(req, timeout=max(60.0, wait_budget_s)) as r:  # noqa: S310  (checked above)
                    return json.loads(r.read())
            except urllib.error.HTTPError as e:
                code = e.headers.get("X-SIE-Error-Code", "")
                retry = e.headers.get("Retry-After")
                if e.code in (429, 503) and retry and time.time() + float(retry) <= deadline:
                    time.sleep(float(retry))
                    continue
                try:  # the reason, e.g. a request longer than the model's context window (found 2026-12-09)
                    detail = e.read().decode("utf-8", "replace")[:200]
                except Exception:
                    detail = ""
                raise SieUnavailable(f"HTTP {e.code} {code} {detail}".strip()) from None
            except (urllib.error.URLError, OSError, http.client.HTTPException, ValueError) as e:
                # OSError covers socket.timeout (not a TimeoutError on Python 3.8), connection resets
                # and refused connections; ValueError a body that is not JSON. All mean: fall back.
                raise SieUnavailable(f"network: {type(e).__name__}: {e}") from None
    return post


@dataclass
class SieStats:
    requests: int = 0
    cache_hits: int = 0
    fallbacks: int = 0
    budget_refusals: int = 0
    errors: list[str] = field(default_factory=list)


class SieServerless(SiePort):
    def __init__(self, transport: Transport, fallback: SiePort, models: SieModels = SieModels(),
                 max_requests_per_hour: int = 120, wait_budget_s: float = 20.0,
                 clock: Callable[[], float] = time.time):
        self.transport, self.fallback, self.models = transport, fallback, models
        self.max_requests_per_hour, self.wait_budget_s, self.clock = max_requests_per_hour, wait_budget_s, clock
        self._recent: deque[float] = deque()
        self._cache: dict[tuple, Any] = {}
        self.stats = SieStats()

    @classmethod
    def from_env(cls, fallback: SiePort, **kw) -> SieServerless:
        base = os.environ.get("SIE_BASE_URL", BASE_URL)
        return cls(http_transport(base, api_key_from_env()), fallback, **kw)

    # ----------------------------------------------------------- plumbing
    def _request(self, key: tuple, path: str, body: dict[str, Any]) -> Any:
        if key in self._cache:
            self.stats.cache_hits += 1
            return self._cache[key]
        now = self.clock()
        while self._recent and self._recent[0] < now - 3600:
            self._recent.popleft()
        if len(self._recent) >= self.max_requests_per_hour:
            self.stats.budget_refusals += 1
            raise SieUnavailable("hourly SIE request budget used")
        self._recent.append(now)
        self.stats.requests += 1
        res = self.transport(path, body, self.wait_budget_s)
        self._cache[key] = res
        return res

    def _or_fallback(self, fn: Callable[[], Any], fallback: Callable[[], Any]) -> Any:
        try:
            return fn()
        except SieUnavailable as e:
            self.stats.fallbacks += 1
            if len(self.stats.errors) < 20:
                self.stats.errors.append(str(e))
            return fallback()

    # --------------------------------------------------------------- port
    def classify(self, text: str, labels: Sequence[str]) -> dict[str, float]:
        def remote() -> dict[str, float]:
            m = self.models.classify
            res = self._request(("classify", m, text, tuple(labels)), f"/v1/extract/{m}",
                                {"items": [{"text": text}], "params": {"labels": list(labels)}})
            scores = {c["label"]: float(c["score"]) for c in res["items"][0].get("classifications", [])}
            return {l: scores.get(l, 0.0) for l in labels}
        return self._or_fallback(remote, lambda: self.fallback.classify(text, labels))

    def extract(self, text: str, fields: Sequence[str]) -> dict[str, Any]:
        def remote() -> dict[str, Any]:
            m = self.models.extract
            res = self._request(("extract", m, text, tuple(fields)), f"/v1/extract/{m}",
                                {"items": [{"text": text}], "params": {"labels": list(fields)}})
            out: dict[str, Any] = dict.fromkeys(fields)
            for ent in sorted(res["items"][0].get("entities", []), key=lambda e: -float(e.get("score", 0))):
                if out.get(ent["label"]) is None:
                    out[ent["label"]] = ent["text"]
            return out
        return self._or_fallback(remote, lambda: self.fallback.extract(text, fields))

    def rerank(self, query: str, documents: Sequence[str]) -> list[float]:
        def remote() -> list[float]:
            m = self.models.rerank
            res = self._request(("rerank", m, query, tuple(documents)), f"/v1/score/{m}",
                                {"query": {"text": query}, "items": [{"text": d} for d in documents],
                                 "instruction": RERANK_INSTRUCTION})
            by_id = {s["item_id"]: float(s["score"]) for s in res["scores"]}
            return [by_id.get(f"item-{i}", 0.0) for i in range(len(documents))]
        return self._or_fallback(remote, lambda: self.fallback.rerank(query, documents))

    def guard(self, text: str) -> GuardResult:
        def remote() -> GuardResult:
            m = self.models.guard
            res = self._request(("guard", m, text), f"/v1/extract/{m}",
                                {"items": [{"text": text}], "params": {"labels": list(GUARD_LABELS)}})
            cls = res["items"][0].get("classifications", [])
            if not cls:  # no verdict is never treated as safe
                return GuardResult(False, "SIE guard returned no verdict")
            top = max(cls, key=lambda c: float(c["score"]))
            p_unsafe = float(top["score"]) if top["label"] == "unsafe" else 1.0 - float(top["score"])
            if p_unsafe >= 0.5:  # the repo's verdict rule
                return GuardResult(False, f"SIE harm screen: unsafe ({p_unsafe:.2f})")
            return GuardResult(True, f"SIE harm screen: safe (P(unsafe)={p_unsafe:.2f})")

        def local() -> GuardResult:
            # Fallback is the local regex guard; a cold or exhausted SIE never weakens to "allow everything".
            return self.fallback.guard(text)
        return self._or_fallback(remote, local)

    def encode(self, text: str) -> list[float]:
        def remote() -> list[float]:
            import math

            m = self.models.encode
            res = self._request(("encode", m, text), f"/v1/encode/{m}",
                                {"items": [{"text": text}], "params": {"output_types": ["dense"]}})
            dense = res["items"][0]["dense"]
            vals = [float(v) for v in (dense["values"] if isinstance(dense, dict) else dense)]
            norm = math.sqrt(sum(v * v for v in vals)) or 1.0
            return [v / norm for v in vals]
        return self._or_fallback(remote, lambda: self.fallback.encode(text))

    def encode_many(self, texts: Sequence[str], batch: int = 32) -> list[list[float]]:
        """Embeddings for many texts, up to `batch` per request (fewer requests than encode() one by one).
        Each text is cached on its own, so later single encode() calls reuse the result."""
        import math

        m = self.models.encode
        todo = [t for t in dict.fromkeys(texts) if ("encode", m, t) not in self._cache]
        for i in range(0, len(todo), batch):
            chunk = todo[i:i + batch]
            res = self._request(("encode-batch", m, tuple(chunk)), f"/v1/encode/{m}",
                                {"items": [{"text": t} for t in chunk], "params": {"output_types": ["dense"]}})
            for t, item in zip(chunk, res["items"]):
                dense = item["dense"]
                vals = [float(v) for v in (dense["values"] if isinstance(dense, dict) else dense)]
                norm = math.sqrt(sum(v * v for v in vals)) or 1.0
                self._cache[("encode", m, t)] = {"items": [{"dense": [v / norm for v in vals]}]}
        return [self.encode(t) for t in texts]

    def decide(self, text: str, question: str, choices: Sequence[str]) -> dict[str, float]:
        def remote() -> dict[str, float]:
            m = self.models.decide
            res = self._request(("decide", m, text, question, tuple(choices)), "/v1/decisions",
                                {"model": m, "input": text,
                                 "questions": [{"type": "choice", "name": "q", "instructions": question,
                                                "choices": [{"value": c} for c in choices]}]})
            ans = res["answers"][0]
            if ans.get("type") == "refusal":
                raise SieUnavailable("decide refused the question")
            probs = {p["value"]: float(p["probability"]) for p in ans.get("probabilities", [])}
            return {c: probs.get(c, 0.0) for c in choices}
        return self._or_fallback(remote, lambda: self.fallback.decide(text, question, choices))

    def warm_up(self) -> None:
        """One tiny request per model at start-up so cold models provision
        before the first incident (cached, so it costs once)."""
        saved, self.wait_budget_s = self.wait_budget_s, 300.0
        try:
            self.classify("warm up", ["a", "b"])
            self.extract("warm up", ["x"])
            self.rerank("warm up", ["a", "b"])
            self.guard("warm up")
            self.encode("warm up")
            self.decide("warm up", "Is this a test?", ["yes", "no"])
        finally:
            self.wait_budget_s = saved
