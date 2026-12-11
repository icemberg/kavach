"""Every network attack and Kubernetes problem type gets a plan, or a clear reason why a person decides.

Each case runs the real pipeline (build_controller, suggest mode = dry run) with one scripted signal
and checks the remedy Kavach proposes. The cluster: frontend -> cart -> redis in `shop`, a compromised
`batch` pod, an Ingress in front of frontend, and two worker nodes.
"""
from __future__ import annotations

import pytest
from conftest import normal_traffic

from kavach.adapters.memory import InMemoryCluster, MemoryAuditLog, StaticApproval
from kavach.bootstrap import Settings, build_controller
from kavach.controller import Sources
from kavach.detectors.base import Detector, DetectorRegistry, FlowBatch
from kavach.domain.models import Domain, Signal, Subject, SubjectKind
from kavach.ports import FlowSource

N = Domain.NETWORK
IP, POD, WL, NODE = SubjectKind.IP, SubjectKind.POD, SubjectKind.WORKLOAD, SubjectKind.NODE
ATT, REDIS, FRONT, OUTSIDE = "10.0.0.66", "10.0.0.30", "10.0.0.10", "203.0.113.7"


@pytest.fixture
def shop(cluster) -> InMemoryCluster:
    cluster.add_ingress("shop", "shop", service="frontend")
    cluster.add_node("worker-1")
    cluster.add_node("worker-2")
    return cluster


def run(cluster, det: str, dom: Domain, subject: Subject, label: str, ev: dict) -> dict[str, list]:
    class Flows(FlowSource):
        def poll(self):
            return normal_traffic()

    class Scripted(Detector):
        consumes = FlowBatch
        domain = dom

        def __init__(self):
            super().__init__(repo=None)
            self.name = det

        def _load(self):
            pass

        def _detect(self, batch):
            return [Signal(det, dom, subject, 0.95, True, label, dict(ev))]

    reg = DetectorRegistry()
    reg.register(Scripted())
    audit = MemoryAuditLog()
    c = build_controller(Settings(mode="suggest", autonomy_ledger="", incident_memory=""), cluster=cluster,
                         sources=Sources(flows=Flows()), approval=StaticApproval(False), audit=audit, registry=reg)
    c.tick()
    entries = list(audit.entries())
    return {"plans": [(e["remedy"], e["changes"]) for e in entries if e["stage"] == "execute"],
            "escalate": [e["reason"] for e in entries if e["stage"] == "escalate"],
            "rejected": [e for e in entries if e["stage"] in ("plan_rejected", "guards")],
            "diagnosis": [e["diagnosis"] for e in entries if e["stage"] == "incident"]}


def remedies(r):
    return [name for name, _ in r["plans"]]


def change(r, kind):
    return next(c for _, cs in r["plans"] for c in cs if c["kind"] == kind)


# ------------------------------------------------------------------ network attacks
def test_icmp_flood_from_a_pod_isolates_the_attacker_not_the_victim(shop):
    r = run(shop, "attack_type_rules", N, Subject(IP, ATT), "ICMPFlood", {"role": "attacker", "target": REDIS, "icmp_packets": 9000})
    assert remedies(r) == ["isolate_pod"]
    assert change(r, "Pod")["name"] == "batch-1"


def test_syn_flood_from_outside_blocks_the_source_at_the_victim(shop):
    r = run(shop, "tcp_handshake", N, Subject(IP, OUTSIDE), "SynFlood", {"role": "attacker", "target": REDIS, "server": REDIS,
                                                                       "port": 6379, "attempts": 1299})
    assert remedies(r) == ["block_source_ip"]
    pol = change(r, "NetworkPolicy")
    assert pol["spec"]["spec"]["podSelector"]["matchLabels"] == {"app": "redis"}
    assert f"{OUTSIDE}/32" in str(pol["spec"])


def test_fanout_from_outside_blocks_the_source_at_the_most_hit_victim(shop):
    r = run(shop, "tcp_handshake", N, Subject(IP, OUTSIDE), "FailedConnectionFanout",
            {"role": "attacker", "target": REDIS, "failed_targets": 25})
    assert remedies(r) == ["block_source_ip"]


def test_distributed_flood_scales_the_victim_and_rate_limits_its_ingress(shop):
    r = run(shop, "tcp_handshake", N, Subject(IP, FRONT), "DDoS", {"role": "victim", "target": FRONT, "sources": 6, "attempts": 900})
    assert sorted(remedies(r)) == ["rate_limit_ingress", "scale_deployment"]
    assert change(r, "Deployment")["name"] == "frontend"


def test_distributed_flood_on_a_backend_without_ingress_only_scales(shop):
    r = run(shop, "tcp_handshake", N, Subject(IP, REDIS), "DDoS", {"role": "victim", "target": REDIS, "sources": 6, "attempts": 900})
    assert remedies(r) == ["scale_deployment"] and change(r, "Deployment")["name"] == "redis"


def test_icmp_flood_from_many_sources_is_handled_like_a_ddos(shop):
    r = run(shop, "attack_type_rules", N, Subject(IP, FRONT), "ICMPFlood", {"role": "victim", "target": FRONT, "sources": 20})
    assert "scale_deployment" in remedies(r)


def test_contract_violation_is_lateral_movement_and_isolates_the_source(shop):
    r = run(shop, "service_contract", N, Subject(IP, ATT), "ContractViolation",
            {"workload": "batch", "new_edges": ["cart:22", "frontend:3306"], "new_edge_count": 2})
    assert r["diagnosis"][0]["attack_type"] == "LateralMovement"
    assert remedies(r) == ["isolate_pod"] and change(r, "Pod")["name"] == "batch-1"


# ------------------------------------------------------------ connections and services
CONN = {"server": REDIS, "port": 6379, "attempts": 40, "accepted": 2, "refused": 38, "unanswered": 0,
        "clients": ["10.0.0.20"], "meaning": "nothing listens"}


def test_refused_connections_restart_the_server_workload(shop):
    r = run(shop, "tcp_handshake", Domain.CONNECTIVITY, Subject(IP, REDIS), "ConnectionRefused", CONN)
    assert remedies(r) == ["rollout_restart"] and change(r, "Deployment")["name"] == "redis"


def test_unanswered_connections_restart_the_server_workload(shop):
    r = run(shop, "tcp_handshake", Domain.CONNECTIVITY, Subject(IP, REDIS), "ConnectionTimeout",
            {**CONN, "refused": 0, "unanswered": 38, "meaning": "no answer"})
    assert remedies(r) == ["rollout_restart"]


def test_slow_server_gets_one_more_replica(shop):
    r = run(shop, "tcp_handshake", Domain.CONNECTIVITY, Subject(IP, REDIS), "HighLatency",
            {**CONN, "refused": 0, "accepted": 40, "handshake_ms": 1030.0, "usual_ms": 0.2, "meaning": "slow"})
    assert remedies(r) == ["scale_deployment"]


def test_service_without_ready_pods_restarts_its_workload(shop):
    r = run(shop, "service_endpoints", Domain.SERVICE, Subject(WL, "redis", "shop"), "NoReadyEndpoints",
            {"service": "redis", "meaning": "no ready pod"})
    assert remedies(r) == ["rollout_restart"]


def test_fatal_logs_restart_the_workload(shop):
    r = run(shop, "log_errors", Domain.SERVICE, Subject(POD, "cart-1", "shop"), "LogFatal",
            {"errors": 4, "fatal": 4, "workload": "cart", "meaning": "fatal"})
    assert remedies(r) == ["rollout_restart"]


def _released(shop, deployment: str, seconds_ago: float) -> None:
    """The Deployment's current revision (the last ReplicaSet) was created `seconds_ago`."""
    from datetime import datetime, timedelta, timezone

    sets = [o for (kind, _ns, _n), o in shop.objects.items() if kind == "ReplicaSet"
            and any(r.get("name") == deployment for r in o["metadata"].get("ownerReferences", []))]
    newest = max(sets, key=lambda o: int(o["metadata"]["annotations"]["deployment.kubernetes.io/revision"]))
    newest["metadata"]["creationTimestamp"] = (datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)).isoformat()


def test_error_burst_after_a_rollout_rolls_back_to_the_previous_version(shop):
    shop.add_rollout_history("cart", "shop", [{"image": "cart:1.0"}, {"image": "cart:1.1"}])
    _released(shop, "cart", 120)  # released two minutes ago
    r = run(shop, "log_errors", Domain.SERVICE, Subject(POD, "cart-1", "shop"), "LogErrorBurst",
            {"errors": 300, "fatal": 0, "workload": "cart", "meaning": "errors"})
    assert remedies(r) == ["rollout_undo"]
    tmpl = change(r, "Deployment")["spec"]["spec"]["template"]
    assert tmpl["spec"]["containers"][0]["image"] == "cart:1.0"


def test_error_burst_without_a_previous_version_goes_to_a_person(shop):
    r = run(shop, "log_errors", Domain.SERVICE, Subject(POD, "cart-1", "shop"), "LogErrorBurst",
            {"errors": 300, "fatal": 0, "workload": "cart", "meaning": "errors"})
    assert remedies(r) == [] and "rollout history" in r["escalate"][0]


def test_config_and_capacity_problems_still_go_to_a_person_with_the_next_check(shop):
    r = run(shop, "k8s_events", Domain.SERVICE, Subject(POD, "cart-1", "shop"), "Event:FailedMount",
            {"reasons": {"FailedMount": 3}, "meaning": "a volume cannot be mounted"})
    assert remedies(r) == [] and "Secret/ConfigMap/PVC" in r["escalate"][0]


# --------------------------------------------------------------------------- nodes
def test_not_ready_node_is_cordoned_when_another_node_can_take_the_pods(shop):
    r = run(shop, "node_conditions", Domain.NODE, Subject(NODE, "worker-1"), "NodeNotReady", {"conditions": ["NodeNotReady"]})
    assert remedies(r) == ["cordon_node"]
    assert change(r, "Node")["spec"] == {"spec": {"unschedulable": True}}


def test_single_node_cluster_is_never_cordoned(cluster):
    cluster.add_node("only-node")
    r = run(cluster, "node_conditions", Domain.NODE, Subject(NODE, "only-node"), "NodeNotReady", {"conditions": ["NodeNotReady"]})
    assert remedies(r) == [] and "no other ready node" in r["escalate"][0]


# --------------------------------------------------------------- the new remedies undo
def test_rollout_undo_and_cordon_are_reversible(shop):
    from kavach.domain.models import RemedyPlan
    from kavach.remedies.catalog import RemedyCatalog

    shop.add_rollout_history("cart", "shop", [{"image": "cart:1.0"}, {"image": "cart:1.1"}])
    cat = RemedyCatalog.default()
    before = shop.get("Deployment", "cart", "shop")
    rec = cat.get("rollout_undo").execute(shop, RemedyPlan("rollout_undo", Subject(WL, "cart", "shop"),
                                                           {"deployment": "cart", "namespace": "shop"}, "test"), dry_run=False)
    assert shop.get("Deployment", "cart", "shop")["spec"]["template"]["spec"]["containers"][0]["image"] == "cart:1.0"
    cat.get("rollout_undo").undo(shop, rec)
    assert shop.get("Deployment", "cart", "shop")["spec"]["template"] == before["spec"]["template"]

    rec = cat.get("cordon_node").execute(shop, RemedyPlan("cordon_node", Subject(NODE, "worker-1"), {"node": "worker-1"}, "t"),
                                         dry_run=False)
    assert shop.get("Node", "worker-1", "")["spec"]["unschedulable"] is True
    cat.get("cordon_node").undo(shop, rec)
    assert not shop.get("Node", "worker-1", "")["spec"].get("unschedulable")


# ------------------------------------------------- packet floods (kernel counters, detectors/packets.py)
def test_packet_flood_from_a_pod_isolates_it(shop):
    r = run(shop, "packet_rate", N, Subject(IP, ATT), "PacketFlood",
            {"role": "attacker", "target": REDIS, "sent_pps": 70000, "protocols": ["icmp"]})
    assert remedies(r) == ["isolate_pod"] and change(r, "Pod")["name"] == "batch-1"


def test_packet_flood_against_a_pod_from_outside_protects_the_victim(shop):
    r = run(shop, "packet_rate", N, Subject(IP, FRONT), "PacketFlood", {"role": "victim", "target": FRONT, "recv_pps": 60000})
    assert sorted(remedies(r)) == ["rate_limit_ingress", "scale_deployment"]


def test_packet_flood_with_unknown_sender_goes_to_a_person(shop):
    r = run(shop, "packet_rate", N, Subject(IP, REDIS), "PacketFlood", {"role": "unknown", "recv_pps": 60000, "sent_pps": 60000})
    assert remedies(r) == [] and "sender is not known" in r["escalate"][0]


def test_rising_latency_is_handled_before_the_server_is_too_slow(shop):
    r = run(shop, "tcp_handshake", Domain.CONNECTIVITY, Subject(IP, REDIS), "LatencyRising",
            {**CONN, "refused": 0, "accepted": 40, "handshake_ms": 32.0, "usual_ms": 0.3, "polls_to_limit": 2.2,
             "meaning": "slower every poll", "predicted": True})
    assert r["diagnosis"][0]["category"] == "network_latency" and remedies(r) == ["scale_deployment"]


def test_rising_failures_go_to_a_person_with_the_next_check(shop):
    r = run(shop, "tcp_handshake", Domain.CONNECTIVITY, Subject(IP, REDIS), "FailuresRising",
            {**CONN, "refused": 8, "accepted": 12, "failed_share": 0.4, "meaning": "a growing share fails", "predicted": True})
    assert remedies(r) == [] and "growing share of connections fails" in r["escalate"][0]


def test_rollout_undo_refuses_when_the_failing_version_is_no_longer_running(shop):
    """Found on the production-app test (2026-12-11): the image was fixed by someone else after the plan was made,
    and `undo` went back to the bad image. The plan names the failing version; when it is gone, nothing changes."""
    from kavach.domain.models import RemedyPlan
    from kavach.remedies.base import RemedyError
    from kavach.remedies.catalog import RemedyCatalog

    shop.add_rollout_history("cart", "shop", [{"image": "cart:1.0"}, {"image": "cart:bad"}])  # h2 = the failing one
    undo = RemedyCatalog.default().get("rollout_undo")
    plan = RemedyPlan("rollout_undo", Subject(WL, "cart", "shop"),
                      {"deployment": "cart", "namespace": "shop", "failing_hash": "h2"}, "test")
    assert undo.changes(shop, plan)  # still the failing version: going back is right
    shop.add_rollout_history("cart", "shop", [{"image": "cart:1.0"}, {"image": "cart:bad"}, {"image": "cart:1.0-fixed"}])
    before = shop.get("Deployment", "cart", "shop")
    with pytest.raises(RemedyError, match="changed since the plan"):
        undo.changes(shop, plan)  # someone fixed it (h3 runs now): undo would bring the bad image back
    assert shop.get("Deployment", "cart", "shop") == before


def test_a_service_whose_selector_matches_no_pod_is_not_restarted(shop):
    """Found on the production-app test (2026-12-11): a selector typo (app=currencysvc) got a rollout_restart."""
    shop.add_service("redis", "shop", {"app": "redsi"})  # the typo: no pod has app=redsi
    r = run(shop, "service_endpoints", Domain.SERVICE, Subject(WL, "redis", "shop"), "NoReadyEndpoints",
            {"service": "redis", "meaning": "no ready pod", "ready": 0, "not_ready": 0})
    assert remedies(r) == [] and "matches no pod" in r["escalate"][0] and "app=redis" in r["escalate"][0]


def test_a_service_whose_pods_are_still_starting_is_not_restarted(shop):
    """Found on the production-app test (2026-12-11): after a pod kill, the replacement pod was restarted while it
    was still starting."""
    from datetime import datetime, timedelta, timezone

    for (kind, _ns, _name), o in shop.objects.items():
        if kind == "Pod" and o.get("_workload") == "redis":
            o["metadata"]["creationTimestamp"] = (datetime.now(timezone.utc) - timedelta(seconds=20)).isoformat()
    r = run(shop, "service_endpoints", Domain.SERVICE, Subject(WL, "redis", "shop"), "NoReadyEndpoints",
            {"service": "redis", "meaning": "no ready pod", "ready": 0, "not_ready": 1})
    assert remedies(r) == [] and "Kubernetes is replacing them" in r["escalate"][0]


def test_the_workload_name_never_carries_the_namespace():
    from kavach.adapters.local_ai import _workload_of
    from kavach.domain.models import Incident

    pod = Subject(POD, "rec-1", "shop")
    normal = Signal("service_contract", Domain.NETWORK, pod, 0.0, False, "WithinContract", {"workload": "shop/rec"})
    anomalous = Signal("resource_anomaly:memory", Domain.RESOURCE, pod, 1.0, True, "memory_anomaly", {"workload": "rec"})
    assert _workload_of(Incident(pod, [normal, anomalous])) == "rec"
    assert _workload_of(Incident(pod, [normal])) == "rec"  # the prefix is stripped even then


def test_error_burst_long_after_a_release_does_not_roll_back(shop):
    """Found on the production-app test (2026-12-11): the frontend's errors came from a broken dependency, and a
    revision 45 min old was rolled back to an older, broken one."""
    shop.add_rollout_history("cart", "shop", [{"image": "cart:1.0"}, {"image": "cart:1.1"}])
    _released(shop, "cart", 45 * 60)
    r = run(shop, "log_errors", Domain.SERVICE, Subject(POD, "cart-1", "shop"), "LogErrorBurst",
            {"errors": 300, "fatal": 0, "workload": "cart", "meaning": "errors"})
    assert remedies(r) == [] and "not blamed on a release" in r["escalate"][0]


def test_a_workload_whose_dependency_is_down_is_not_restarted(cluster):
    """Found on the production-app test (2026-12-11): the frontend hung because currencyservice had no endpoints,
    and the frontend was restarted. The person gets the dependency; with it healthy, the restart is planned."""
    cluster.add_deployment("frontend", "shop", containers=[{"name": "server", "image": "fe:1",
                                                            "env": [{"name": "CURRENCY_ADDR", "value": "currency:7000"}]}])
    cluster.add_pod("frontend-1", "shop", "10.0.0.10", {"app": "frontend"}, workload="frontend")
    cluster.add_service("frontend", "shop", {"app": "frontend"})
    cluster.add_service("currency", "shop", {"app": "currencysvc"})  # selects nothing
    cluster.add_pod("currency-1", "shop", "10.0.0.11", {"app": "currency"}, workload="currency")
    r = run(cluster, "tcp_handshake", Domain.CONNECTIVITY, Subject(POD, "frontend-1", "shop"), "ConnectionTimeout",
            {**CONN, "refused": 0, "unanswered": 9, "meaning": "no answer", "workload": "frontend",
             "clients": ["10.0.0.77"]})
    assert remedies(r) == [] and "calls currency" in r["escalate"][0]
    cluster.add_service("currency", "shop", {"app": "currency"})  # fixed: the dependency has a pod again
    r = run(cluster, "tcp_handshake", Domain.CONNECTIVITY, Subject(POD, "frontend-1", "shop"), "ConnectionTimeout",
            {**CONN, "refused": 0, "unanswered": 9, "meaning": "no answer", "workload": "frontend",
             "clients": ["10.0.0.77"]})
    assert remedies(r) == ["rollout_restart"]
