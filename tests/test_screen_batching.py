"""Screening a tool output costs one SIE request, not one per line (found live, 2026-12-06: per-line requests used
the whole hourly SIE budget in 15 minutes of a demo)."""
from __future__ import annotations

from kavach.adapters.local_ai import KeywordSie
from kavach.adapters.sie import SieServerless
from kavach.safety.injection import InjectionScreen, ScreenConfig


class EncodeTransport:
    def __init__(self):
        self.calls = 0

    def __call__(self, path, body, wait_budget_s):
        self.calls += 1
        return {"items": [{"dense": [1.0, 0.0, 0.0]} for _ in body["items"]]}


class Clf:
    n_features_in_ = 3

    def predict_proba(self, X):
        return [[0.9, 0.1] for _ in X]


def screen_with(sie):
    art = {"embed_clf": Clf(), "threshold": 0.5}
    return InjectionScreen(ScreenConfig(), art=art, embed=sie.encode_many, piguard=False)


def test_forty_log_lines_cost_two_requests_not_forty():
    t = EncodeTransport()
    sie = SieServerless(t, KeywordSie())
    screen = screen_with(sie)
    lines = [f"2026-12-06T10:00:{i:02d}Z GET /api/cart/{i} 200 in {i} ms" for i in range(40)]
    screen.prefetch(lines)
    assert t.calls == 2  # up to 32 texts per request
    assert all(screen.assess(line)[0] == "clean" for line in lines)
    assert t.calls == 2 and sie.stats.requests == 2  # every assess() read the cache


def test_prefetch_never_fails_when_sie_is_down():
    class Down:
        def __call__(self, *a):
            from kavach.adapters.sie import SieUnavailable
            raise SieUnavailable("network: down")

    screen = screen_with(SieServerless(Down(), KeywordSie()))
    screen.prefetch(["a log line that is long enough to screen"])  # no exception
    assert screen.assess("a log line that is long enough to screen")[0] in ("clean", "warn", "block")


def test_the_investigator_prefetches_a_tool_output_once():
    from kavach.investigator import UNTRUSTED_TOOLS, Investigator

    class Spy:
        def __init__(self):
            self.batches, self.single = [], 0

        def prefetch(self, texts):
            self.batches.append(list(texts))

        def assess(self, text):
            self.single += 1
            return "clean", ""

    class Reader:
        def get_logs(self, namespace, pod, **kw):
            return "\n".join(f"line {i}: an ordinary log line of the app" for i in range(30))

    assert "get_logs" in UNTRUSTED_TOOLS
    spy = Spy()
    inv = Investigator(llm=None, reader=Reader(), screen=spy)
    inv._run_tool("get_logs", {"namespace": "shop", "pod": "cart-1"})
    assert len(spy.batches) == 1 and len(spy.batches[0]) == 30 and spy.single == 30
