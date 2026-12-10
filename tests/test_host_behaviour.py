"""Per-workload behaviour model: features, history, training without labels, scoring and explanations."""
from __future__ import annotations

import random

import numpy as np

from kavach.detectors import host_behaviour as hb


def normal_records(minutes=60, seed=1):
    """A small cluster: loadgen -> frontend:80, frontend -> cart:8080, cart -> redis:6379, everyone -> DNS."""
    rnd = random.Random(seed)
    recs = []
    for m in range(minutes):
        for k in range(4):  # 4 polls a minute
            recs.append({"t": m * 60 + k * 15, "edges": [
                ["shop/loadgen", "shop/frontend", 80, rnd.randint(12, 16), rnd.randint(12, 16)],
                ["shop/loadgen", "kube-system/kube-dns", 53, rnd.randint(1, 3), rnd.randint(1, 3)],
                ["shop/frontend", "shop/cart", 8080, rnd.randint(12, 16), rnd.randint(3, 5)],
                ["shop/cart", "shop/redis", 6379, rnd.randint(10, 14), 1],
            ], "tcp": [["shop/loadgen", 0, 0]], "drops": []})
    return recs


def test_windows_group_polls_per_minute_and_workload():
    w = hb.windows_from_records(normal_records(minutes=2))
    assert sorted(w) == [0, 1]
    assert set(w[0]) == {"shop/loadgen", "shop/frontend", "shop/cart"}
    assert w[0]["shop/loadgen"].flows[("shop/frontend", 80)] >= 48  # 4 polls x 12+


def test_novelty_is_measured_against_the_workloads_own_past():
    h = hb.History()
    w = hb.Window()
    w.flows[("shop/redis", 6379)] = 10
    h.learn("shop/cart", w)
    new = hb.Window()
    new.flows[("shop/redis", 6379)] = 10
    new.flows[("shop/web", 22)] = 1
    f = h.features("shop/cart", new)
    assert f["new_edges"] == 1 and f["new_ports"] == 1 and f["new_dsts"] == 1 and f["unknown_src"] == 0
    assert h.features("shop/batch", new)["unknown_src"] == 1


def test_trained_on_normal_traffic_only_it_flags_a_workload_that_starts_probing():
    recs = normal_records(minutes=90)
    for k in range(4):  # minute 80: the cart starts probing 12 ports on the frontend, with refused connections
        recs.append({"t": 80 * 60 + k * 15, "edges": [["shop/cart", "shop/frontend", 2000 + 3 * k + j, 1, 1] for j in range(3)],
                     "tcp": [["shop/cart", 0, 3]], "drops": []})
    rows, _ = hb.feature_rows(hb.windows_from_records(recs), learn_until=60)
    train = [r for r in rows if 20 <= r["window"] < 60]
    test = [r for r in rows if r["window"] >= 60]
    model = hb.HostBehaviourModel(budget=0.01).fit(train)
    scores = model.score(test)
    probe = next(s for r, s in zip(test, scores) if r["window"] == 80 and r["src"] == "shop/cart")
    normal = [s for r, s in zip(test, scores) if not (r["window"] == 80 and r["src"] == "shop/cart")]
    assert probe >= model.threshold and probe > max(normal)
    why = model.explain(next(r for r in test if r["window"] == 80 and r["src"] == "shop/cart"))
    assert any(w.startswith("new_ports=") for w in why) and any(w.startswith("resets=") for w in why)
    # normal minutes after training stay mostly below the threshold (the budget is 1 %)
    assert np.mean(np.array(normal) >= model.threshold) <= 0.1


def test_model_round_trips_through_a_file(tmp_path):
    rows, _ = hb.feature_rows(hb.windows_from_records(normal_records(minutes=30)), learn_until=10)
    m = hb.HostBehaviourModel().fit([r for r in rows if r["window"] >= 10], warm_minutes=30)
    m.save(tmp_path / "m.joblib")
    n = hb.HostBehaviourModel.load(tmp_path / "m.joblib")
    assert n.threshold == m.threshold and n.meta["warm_minutes"] == 30
    assert np.allclose(n.score(rows[:5]), m.score(rows[:5]))


# ------------------------------------------------------------------ the live detector
from kavach.detectors.base import FlowBatch  # noqa: E402
from kavach.domain.models import FlowRecord  # noqa: E402

WORKLOADS = {"10.0.0.1": "shop/loadgen", "10.0.0.2": "shop/frontend", "10.0.0.3": "shop/cart", "10.0.0.4": "shop/redis",
             "10.0.0.5": "shop/batch"}


def flow(src, dst, dport, sport=40000, packets=1):
    return FlowRecord("x", src, dst, sport, dport, "tcp", 0.0, 0.0, 0.0, packets)


def normal_poll(rnd):
    return [flow("10.0.0.1", "10.0.0.2", 80, 40000 + rnd.randint(0, 999), rnd.randint(3, 5)),
            flow("10.0.0.2", "10.0.0.3", 8080, 41000 + rnd.randint(0, 999), rnd.randint(3, 5)),
            flow("10.0.0.3", "10.0.0.4", 6379, 42000, rnd.randint(2, 4)),
            flow("10.0.0.5", "10.0.0.4", 6379, 43000 + rnd.randint(0, 99), 1)]


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def make(warm=12):
    clock = Clock()
    d = hb.HostBehaviourDetector(None, warm_minutes=warm, min_rows=10, resolve=WORKLOADS.get, clock=clock)
    return d, clock


def run(d, clock, minutes, poll=normal_poll, seed=3):
    rnd = random.Random(seed)
    out = []
    for _ in range(minutes * 4):  # a poll every 15 s
        out += d.detect(FlowBatch(poll(rnd)))
        clock.t += 15
    return out


def test_the_detector_is_silent_while_it_learns_then_fits_a_model():
    d, clock = make(warm=12)
    assert run(d, clock, 12) == [] and d.learning
    run(d, clock, 1)
    assert not d.learning and d.model.meta["warm_minutes"] == 12


def test_after_learning_normal_minutes_are_usual_and_lateral_movement_is_flagged_with_reasons():
    d, clock = make(warm=12)
    run(d, clock, 13)
    normal = [s for s in run(d, clock, 10, seed=9) if s.is_anomaly]
    assert len(normal) <= 1  # the alarm budget is 0.5 % of normal minutes per part

    def attack(rnd):  # the batch job starts calling the frontend and the cart, and probes ports
        return normal_poll(rnd) + [flow("10.0.0.5", "10.0.0.2", 80), flow("10.0.0.5", "10.0.0.3", 8080),
                                   flow("10.0.0.5", "10.0.0.2", 22), flow("10.0.0.5", "10.0.0.2", 3306)]
    out = run(d, clock, 2, poll=attack)
    hit = [s for s in out if s.is_anomaly and s.evidence["workload"] == "shop/batch"]
    assert hit and hit[0].label == "UnusualBehaviour" and hit[0].subject.name == "10.0.0.5"
    assert any(w.startswith("new_edges=") for w in hit[0].evidence["why"])


def test_tcp_outcomes_and_drops_reach_the_features():
    from kavach.domain.models import HandshakeStat

    d, clock = make()
    d.detect(FlowBatch([flow("10.0.0.5", "10.0.0.2", 22)],
                       handshakes=[HandshakeStat("10.0.0.5", "10.0.0.2", 22, syn=5, synack=0, rst=4)],
                       dropped={("10.0.0.5", 40000, "10.0.0.9", 6379, "tcp"): 3}))
    w = d.window["shop/batch"]
    assert (w.unanswered, w.resets, w.drops) == (1, 4, 3)


def test_a_saved_state_is_used_after_a_restart(tmp_path):
    d, clock = make(warm=12)
    d.state_path = tmp_path / "hb.joblib"
    run(d, clock, 13)
    assert d.state_path.exists()
    e = hb.HostBehaviourDetector(None, warm_minutes=12, state_path=tmp_path / "hb.joblib", resolve=WORKLOADS.get)
    e.load()
    assert not e.learning and "shop/batch" in e.history.edges


def test_the_registry_uses_it_in_place_of_the_per_flow_isolation_forest():
    from kavach.bootstrap import DETECTORS

    assert "host_behaviour" in DETECTORS and "flow_isolation_forest" not in DETECTORS
