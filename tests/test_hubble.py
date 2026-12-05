from __future__ import annotations

import json

from kavach.adapters.hubble import parse_events


def ev(src, sport, dst, dport, verdict="FORWARDED", reply=False, proto="TCP", t="2026-11-30T15:52:01.123456789Z"):
    return json.dumps({"flow": {"time": t, "verdict": verdict, "is_reply": reply,
                                "IP": {"source": src, "destination": dst},
                                "l4": {proto: {"source_port": sport, "destination_port": dport}}}})


def test_forwarded_grouped_replies_skipped_dropped_counted():
    lines = [ev("10.0.0.1", 4000, "10.0.0.2", 80), ev("10.0.0.1", 4000, "10.0.0.2", 80),
             ev("10.0.0.2", 80, "10.0.0.1", 4000, reply=True),
             ev("10.0.0.66", 5000, "10.0.0.30", 6379, verdict="DROPPED"), "not json"]
    fwd, dropped = parse_events(lines)
    assert list(fwd) == [("10.0.0.1", 4000, "10.0.0.2", 80, "tcp")]
    assert fwd[("10.0.0.1", 4000, "10.0.0.2", 80, "tcp")][0] == 2
    assert dropped[("10.0.0.66", 5000, "10.0.0.30", 6379, "tcp")] == 1


def test_drops_named_after_a_kavach_policy_are_recognised_exactly():
    import json as _json

    from kavach.adapters import hubble

    def ev(src, dst, port, denied):
        flow = {"verdict": "DROPPED", "IP": {"source": src, "destination": dst},
                "l4": {"UDP": {"source_port": 40000, "destination_port": port}}, "time": "2026-12-02T00:00:00Z"}
        if denied:
            flow["egress_denied_by"] = [{"name": denied, "namespace": "shop"}]
        return _json.dumps({"flow": flow})

    own = set()
    _, dropped = hubble.parse_events([ev("10.0.0.4", "10.96.0.10", 53, "kavach-quarantine"),
                                      ev("10.0.0.2", "10.0.0.3", 6379, "someone-elses-mistake"),
                                      ev("10.0.0.5", "10.0.0.3", 6379, None)], own)  # Cilium 1.16: no name
    assert len(dropped) == 3 and [k[0] for k in own] == ["10.0.0.4"]


def test_flows_from_every_node_are_merged(monkeypatch):
    """Each Cilium agent sees only its own node; on two nodes both must be asked."""
    import json as _json
    import subprocess as _sp
    from types import SimpleNamespace

    from kavach.adapters.hubble import HubbleFlowSource

    def flow(src, dst):
        return _json.dumps({"flow": {"verdict": "FORWARDED", "IP": {"source": src, "destination": dst},
                                     "l4": {"TCP": {"source_port": 40000, "destination_port": 6379}},
                                     "time": "2026-12-02T00:00:00Z"}})
    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        if "get" in cmd:
            return SimpleNamespace(returncode=0, stdout="cilium-node1 cilium-node2 cilium-node3", stderr="")
        if "pod/cilium-node1" in cmd:
            return SimpleNamespace(returncode=0, stdout=flow("10.0.1.5", "10.0.1.9") + "\n", stderr="")
        if "pod/cilium-node2" in cmd:
            return SimpleNamespace(returncode=0, stdout=flow("10.0.2.7", "10.0.1.9") + "\n", stderr="")
        return SimpleNamespace(returncode=1, stdout="", stderr="agent restarting")

    monkeypatch.setattr(_sp, "run", fake_run)
    src = HubbleFlowSource(["shop"], context="test")
    flows = src.poll()
    assert sorted(f.src_ip for f in flows) == ["10.0.1.5", "10.0.2.7"]  # both nodes
    assert src.last_agent_failures and "cilium-node3" in src.last_agent_failures[0]  # one bad agent hides nothing


def test_a_poll_never_reads_further_back_than_the_window_limit():
    """Found live (2026-12-06): the poll after a 60 s pause held 4 polls of traffic, so every pod looked like a surge."""
    from datetime import datetime, timedelta, timezone

    from kavach.adapters.hubble import HubbleFlowSource

    now = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)
    src = HubbleFlowSource(["shop"], max_window_s=60)
    assert src._window_start(now) == now - timedelta(seconds=60)  # first poll: not the whole ring buffer
    src._last_poll = now - timedelta(seconds=15)
    assert src._window_start(now) == now - timedelta(seconds=15)  # normal: since the last poll
    src._last_poll = now - timedelta(minutes=10)
    assert src._window_start(now) == now - timedelta(seconds=60)  # after a stall: only the last 60 s
    explicit = HubbleFlowSource(["shop"], since="10m")
    assert explicit._window_start(now) is None  # an explicit first `since` is kept
    assert HubbleFlowSource(["shop"], max_window_s=None)._window_start(now) is None
