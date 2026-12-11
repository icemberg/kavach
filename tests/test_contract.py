"""Learned service contract detector."""
from __future__ import annotations

from kavach.detectors.base import FlowBatch
from kavach.detectors.contract import ServiceContractDetector, is_request
from kavach.domain.models import FlowRecord

WL = {"10.0.0.1": "shop/frontend", "10.0.0.2": "shop/cart", "10.0.0.3": "shop/redis", "10.0.0.4": "shop/batch",
      "10.0.0.9": "shop/frontend", "10.0.0.53": "kube-system/coredns"}


def f(src, dst, dport, sport=40000, packets=1):
    return FlowRecord("x", src, dst, sport, dport, "tcp", 0.0, 0.0, 0.0, packets)


def normal():
    return [f("10.0.0.1", "10.0.0.2", 8080), f("10.0.0.2", "10.0.0.3", 6379), f("10.0.0.4", "10.0.0.3", 6379),
            f("10.0.0.2", "10.0.0.53", 53), f("10.0.0.3", "10.0.0.2", 45000, sport=6379)]  # last one: a reply


def learned(ticks=5, **kw):
    d = ServiceContractDetector(None, learn_ticks=ticks, resolve=WL.get, **kw)
    for _ in range(ticks):
        assert d.detect(FlowBatch(normal())) == []  # silent while learning
    return d


def by_ip(signals):
    return {s.subject.name: s for s in signals}


def test_replies_are_not_requests():
    assert not is_request(f("10.0.0.3", "10.0.0.2", 45000, sport=6379))
    assert is_request(f("10.0.0.2", "10.0.0.3", 6379))


def test_normal_traffic_stays_within_the_contract():
    d = learned()
    sig = d.detect(FlowBatch(normal()))
    assert sig and not any(s.is_anomaly for s in sig)


def test_lateral_movement_breaks_the_contract():
    d = learned()
    attack = normal() + [f("10.0.0.4", "10.0.0.1", 22), f("10.0.0.4", "10.0.0.2", 22)]
    s = by_ip(d.detect(FlowBatch(attack)))["10.0.0.4"]
    assert s.is_anomaly and s.label == "ContractViolation" and s.evidence["new_edge_count"] == 2
    assert "shop/frontend:22" in s.evidence["new_edges"] and s.evidence["workload"] == "shop/batch"


def test_a_new_pod_ip_of_a_known_workload_is_not_new():
    d = learned()
    sig = d.detect(FlowBatch(normal() + [f("10.0.0.9", "10.0.0.2", 8080)]))  # frontend restarted, new IP
    front = [s for s in sig if s.evidence["workload"] == "shop/frontend"]
    assert len(front) == 1 and not front[0].is_anomaly  # one workload, inside its contract


def test_a_flood_on_known_edges_is_a_volume_surge():
    d = learned()
    flood = normal() + [f("10.0.0.2", "10.0.0.53", 53, packets=400)]
    s = by_ip(d.detect(FlowBatch(flood)))["10.0.0.2"]
    assert s.is_anomaly and s.label == "VolumeSurge" and s.evidence["z"]["flows"] >= 6


def test_a_scan_is_caught_both_ways():
    d = learned()
    scan = normal() + [f("10.0.0.4", "10.0.0.3", p) for p in range(1, 60)]
    s = by_ip(d.detect(FlowBatch(scan)))["10.0.0.4"]
    assert s.is_anomaly and s.evidence["new_edge_count"] >= 50 and s.score > 0.99


def test_contract_is_saved_and_loaded(tmp_path):
    learned(contract_path=tmp_path / "c.json")  # learns and saves the contract
    assert (tmp_path / "c.json").exists()
    e = ServiceContractDetector(None, contract_path=tmp_path / "c.json", resolve=WL.get)
    s = by_ip(e.detect(FlowBatch(normal() + [f("10.0.0.4", "10.0.0.1", 22), f("10.0.0.4", "10.0.0.1", 23)])))
    assert e.learned and s["10.0.0.4"].is_anomaly


def test_one_new_edge_to_an_outside_host_counts_double():
    d = learned()
    beacon = normal() + [f("10.0.0.4", "203.0.113.10", 4444)]  # not resolvable: outside the cluster
    s = by_ip(d.detect(FlowBatch(beacon)))["10.0.0.4"]
    assert s.is_anomaly and s.evidence["new_outside"] == 1
    inside = normal() + [f("10.0.0.4", "10.0.0.1", 80)]  # one new edge inside the cluster: below the bar
    assert not by_ip(d.detect(FlowBatch(inside)))["10.0.0.4"].is_anomaly


def test_a_contract_violation_alone_opens_an_incident(cluster):
    """Decided from the live runs (5/5 attacks, 0 innocent hosts, 0/52 benign ticks)."""
    from kavach.correlation import Correlator
    from kavach.domain.models import Domain, Signal, Subject, SubjectKind

    subj = Subject(SubjectKind.IP, "10.0.0.66")
    sig = Signal("service_contract", Domain.NETWORK, subj, 0.9, True, "ContractViolation",
                 {"workload": "shop/batch", "new_edges": ["shop/frontend:22", "shop/cart:22"], "new_edge_count": 2})
    assert Correlator(cluster).correlate([sig])


def test_a_long_pause_between_polls_is_not_a_volume_surge():
    # Found live: the poll after a 60 s pause holds 4 ticks of normal traffic. Without the window that was a surge.
    d = ServiceContractDetector(None, learn_ticks=5, resolve=WL.get)
    busy = normal() + [f("10.0.0.2", "10.0.0.53", 53, packets=20)]
    for _ in range(5):
        d.detect(FlowBatch(busy, window_s=15.0))
    pause = normal() + [f("10.0.0.2", "10.0.0.53", 53, packets=80)]  # the same rate over 60 s
    cart = by_ip(d.detect(FlowBatch(pause, window_s=60.0)))["10.0.0.2"]
    assert not cart.is_anomaly
    # A real flood in a normal window is still found, and a flood stays a flood after a pause.
    flood = normal() + [f("10.0.0.2", "10.0.0.53", 53, packets=400)]
    assert by_ip(d.detect(FlowBatch(flood, window_s=15.0)))["10.0.0.2"].is_anomaly
    assert by_ip(d.detect(FlowBatch(flood * 4, window_s=60.0)))["10.0.0.2"].is_anomaly


def test_an_in_cluster_address_nobody_owns_is_not_a_new_or_outside_edge():
    """Found on the production-app test (2026-12-11): after a rollout, old connections to the replaced pod's IP
    (owned by nobody now) counted as new edges to an outside host, and a normal client looked like lateral
    movement. A public address still counts as outside."""
    d = learned()
    gone = normal() + [f("10.0.0.4", "10.0.0.99", 8080), f("10.0.0.4", "10.0.0.98", 8080)]  # pods that are gone
    s = by_ip(d.detect(FlowBatch(gone)))["10.0.0.4"]
    assert not s.is_anomaly and s.evidence["new_edge_count"] == 0 and s.evidence["new_outside"] == 0
    outside = normal() + [f("10.0.0.4", "203.0.113.10", 4444)]
    s = by_ip(d.detect(FlowBatch(outside)))["10.0.0.4"]
    assert s.is_anomaly and s.evidence["new_outside"] == 1


def test_count_noise_is_not_a_volume_surge():
    """A load generator's normal bursts reached z = 6.1 against a spread learned in 5 quiet minutes; counts vary
    by about sqrt(mean) even when nothing changes."""
    d = learned()
    base = normal()
    burst = base + base[: max(2, len(base) // 2)]  # half as many flows again: a burst, not an attack
    s = by_ip(d.detect(FlowBatch(burst)))
    assert not any(x.is_anomaly and x.label == "VolumeSurge" for x in s.values())


def test_dns_is_never_a_new_dependency_but_a_dns_flood_still_counts():
    d = ServiceContractDetector(None, learn_ticks=5, resolve=WL.get)
    quiet = [f("10.0.0.1", "10.0.0.2", 8080)]  # the frontend never resolved a name while learning
    for _ in range(5):
        d.detect(FlowBatch(quiet))
    s = by_ip(d.detect(FlowBatch(quiet + [f("10.0.0.1", "10.0.0.53", 53)])))["10.0.0.1"]
    assert s.evidence["new_edge_count"] == 0 and not s.is_anomaly
    s = by_ip(d.detect(FlowBatch(quiet + [f("10.0.0.1", "10.0.0.53", 53, packets=400)])))["10.0.0.1"]
    assert s.is_anomaly and s.label == "VolumeSurge"
