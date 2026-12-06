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
    probe = [s for r, s in zip(test, scores) if r["window"] == 80 and r["src"] == "shop/cart"][0]
    normal = [s for r, s in zip(test, scores) if not (r["window"] == 80 and r["src"] == "shop/cart")]
    assert probe >= model.threshold and probe > max(normal)
    why = model.explain([r for r in test if r["window"] == 80 and r["src"] == "shop/cart"][0])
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
