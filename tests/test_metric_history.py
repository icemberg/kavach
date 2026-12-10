"""Metric history (kavach/metric_history.py): fixed templates only, short summaries, the jump found."""
from __future__ import annotations

from kavach.metric_history import MetricHistory, TEMPLATES, summarise


class FakeProm:
    def __init__(self, values):
        self.values, self.sent = values, []

    def post_form(self, path, form):
        self.sent.append((path, form))
        return {"status": "success", "data": {"resultType": "matrix", "result": [
            {"metric": {"pod": "cart-7f-abcde"}, "values": [[i, str(v)] for i, v in enumerate(self.values)]}]}}


def test_a_jump_is_found_and_dated():
    vals = [20.0] * 40 + [180.0] * 20
    s = summarise(vals, 60)
    assert s["jump"] == {"minutes_ago": 19.0, "from": 20.0, "to": 180.0} and s["max"] == 180.0


def test_the_query_is_a_fixed_template_with_checked_names():
    prom = FakeProm([20.0] * 40 + [180.0] * 20)
    out = MetricHistory(client=prom, clock=lambda: 10_000.0).history("shop", "cpu", "cart", 60)
    path, form = prom.sent[0]
    assert path == "/api/v1/query_range" and 'namespace="shop"' in form["query"] and 'pod=~"cart-.*"' in form["query"]
    assert out["problems"][0].startswith("cart-7f-abcde: CPU (millicores) jumped from 20.0m to 180.0m")
    bad = MetricHistory(client=prom).history('shop"} or vector(1) #', "cpu")
    assert "error" in bad and len(prom.sent) == 1                   # nothing sent for a name that is not a name
    assert "error" in MetricHistory(client=prom).history("shop", "rate(anything[5m])")
    assert set(TEMPLATES) == {"cpu", "memory", "restarts", "net_errors", "http_5xx", "latency_p95"}


def test_the_tool_is_offered_only_with_a_history():
    from kavach.investigator import Investigator

    class R:
        def __init__(self, h):
            self.h = h

        def has_history(self):
            return self.h

        def metric_history(self, **kw):
            return {}

    assert "metric_history" in Investigator(None, R(True))._available()
    assert "metric_history" not in Investigator(None, R(False))._available()
