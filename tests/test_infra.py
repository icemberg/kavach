"""Node, disk and connectivity detection + decisions (no cluster needed)."""
from __future__ import annotations

from conftest import flow

from kavach.adapters.local_ai import KeywordSie, RulePlanner
from kavach.correlation import Correlator, Diagnoser
from kavach.detectors.base import ConnectivityBatch, NodeBatch, StorageBatch
from kavach.detectors.infra import ConnectivityDetector, DiskForecastDetector, NodeConditionDetector
from kavach.domain.models import NodeSample, StorageSample

MI = 2**20


# ----------------------------------------------------------------- node
def test_node_not_ready_needs_grace_period_and_pressure_is_reported():
    d = NodeConditionDetector(None)
    young = NodeSample("n1", {"Ready": "False"}, False, timestamp=1000, not_ready_since=990)
    old = NodeSample("n1", {"Ready": "False"}, False, timestamp=1000, not_ready_since=900)
    disk = NodeSample("n2", {"Ready": "True", "DiskPressure": "True"}, False, timestamp=1000)
    ok = NodeSample("n3", {"Ready": "True", "DiskPressure": "False"}, False, timestamp=1000)
    sigs = d.detect(NodeBatch([young, old, disk, ok]))
    assert sorted((s.subject.name, s.label) for s in sigs) == [("n1", "NodeNotReady"), ("n2", "DiskPressure")]


def test_node_failure_goes_to_a_person(cluster):
    sig = NodeConditionDetector(None).detect(NodeBatch([NodeSample("n1", {"Ready": "Unknown"}, False, 1000, 900)]))
    inc = Correlator(cluster).correlate(sig)[0]
    d = Diagnoser(KeywordSie()).diagnose(inc)
    planner = RulePlanner(cluster)
    assert d.category == "node_failure" and planner.plan(inc, d, ["rollout_restart"]) == []
    assert "cordon/drain" in planner.last_reason


# ----------------------------------------------------------------- disk
def _fill(d, pod, used_mib_series, limit_mib=60, t0=0.0, step=15.0):
    out = []
    for i, u in enumerate(used_mib_series):
        out = d.detect(StorageBatch([StorageSample("shop", pod, u * MI, limit_mib * MI, t0 + i * step, workload="cart")]))
    return out


def test_disk_forecast_flags_a_pod_before_it_is_full():
    d = DiskForecastDetector(None, horizon_s=900)
    sigs = _fill(d, "cart-1", [5, 10, 15, 20])  # +5 MiB per 15 s -> full in ~2 min, only 33 % used now
    assert sigs and sigs[0].label == "StorageFullSoon"
    assert sigs[0].evidence["used_ratio"] < 0.9 and sigs[0].evidence["minutes_to_full"] < 3


def test_a_burst_that_stopped_is_not_full_soon():
    d = DiskForecastDetector(None)
    assert _fill(d, "burst-1", [0, 54, 54, 54], limit_mib=90) == []  # 60 % and not growing any more


def test_disk_flat_usage_is_not_flagged_and_near_full_is():
    d = DiskForecastDetector(None)
    assert _fill(d, "steady-1", [30, 30, 30, 30]) == []
    assert _fill(d, "full-1", [56, 56, 56])[0].label == "StorageNearlyFull"


def test_disk_pressure_raises_the_storage_limit_when_there_is_one(cluster):
    cluster.add_deployment("cart", "shop", containers=[{"name": "cart", "resources": {"limits": {"ephemeral-storage": "60Mi"}}}])
    p = cluster.objects[("Pod", "shop", "cart-1")]
    p["spec"] = {"containers": [{"name": "cart", "resources": {"limits": {"ephemeral-storage": "60Mi"}}}]}
    sigs = _fill(DiskForecastDetector(None), "cart-1", [5, 10, 15, 20])
    inc = Correlator(cluster).correlate(sigs)[0]
    d = Diagnoser(KeywordSie()).diagnose(inc)
    plan = RulePlanner(cluster).plan(inc, d, ["set_resource_limits"])
    assert d.category == "disk_pressure" and [(x.remedy, x.params["resource"]) for x in plan] == [
        ("set_resource_limits", "ephemeral-storage")]


# --------------------------------------------------------- connectivity
CART, REDIS_POD, REDIS_SVC = "10.0.0.20", "10.0.0.30", "10.96.0.30"


def test_connectivity_loss_only_for_connections_that_used_to_work():
    d = ConnectivityDetector(None)
    d.detect(ConnectivityBatch([flow(CART, REDIS_POD, 6379)], {}))  # learn: cart->6379 works
    lost = d.detect(ConnectivityBatch([], {(CART, 40000, REDIS_SVC, 6379, "tcp"): 5}))
    assert [(s.subject.name, s.label, s.evidence["dst_port"]) for s in lost] == [(CART, "ConnectivityLoss", 6379)]
    never_worked = d.detect(ConnectivityBatch([], {("10.0.0.66", 40001, REDIS_SVC, 22, "tcp"): 9}))
    assert never_worked == []  # e.g. a blocked scan: not an outage


def test_connectivity_loss_goes_to_a_person_and_names_kavach_policies(cluster):
    cluster.apply({"kind": "NetworkPolicy", "metadata": {"name": "kavach-quarantine", "namespace": "shop"}, "spec": {}})
    d = ConnectivityDetector(None)
    d.detect(ConnectivityBatch([flow(CART, REDIS_POD, 6379)], {}))
    sigs = d.detect(ConnectivityBatch([], {(CART, 40000, REDIS_SVC, 6379, "tcp"): 5}))
    inc = Correlator(cluster).correlate(sigs)[0]
    dg = Diagnoser(KeywordSie()).diagnose(inc)
    planner = RulePlanner(cluster)
    assert dg.category == "connectivity_loss" and planner.plan(inc, dg, ["rollout_restart"]) == []
    assert "kavach-quarantine" in planner.last_reason


def test_after_a_disk_raise_a_refilling_pod_is_not_full_soon_until_it_is_nearly_full():
    """Found live (2026-12-08, tools/prevention_eval.py): 60 -> 90Mi for a pod that needs 75 MB; the new pod
    filled its scratch space again, and a false "full soon" went to a person."""
    d = DiskForecastDetector(repo=None)
    out = []
    for i, u in enumerate((20, 30, 40, 50)):  # first pod, limit 60: a real "full soon"
        out = d.detect(StorageBatch([StorageSample("shop", "job-a", u * MI, 60 * MI, i * 60.0, workload="job")]))
    assert [s.label for s in out] == ["StorageFullSoon"]
    for i, u in enumerate((15, 30, 45, 60, 75)):  # new pod, limit 90: refills to 75 MB, then stays
        out = d.detect(StorageBatch([StorageSample("shop", "job-b", u * MI, 90 * MI, 600 + i * 60.0, workload="job")]))
    assert out == []  # 75/90 = 0.83
    out = d.detect(StorageBatch([StorageSample("shop", "job-b", 82 * MI, 90 * MI, 960.0, workload="job")]))
    assert [s.label for s in out] == ["StorageNearlyFull"]  # 0.91: near the new limit counts
