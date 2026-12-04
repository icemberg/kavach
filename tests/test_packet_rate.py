"""Packet floods from the kernel's per-pod counters (host-side lxc interfaces, read in the Cilium agent).

Found live 2026-12-03: a ping flood sent 408,127 packets in 6 s, and Hubble reported 4 flow events
(Cilium aggregates monitor events per connection), so no flow-based rule can count a flood that uses
one long flow (ICMP echo, UDP, keep-alive TCP). The interface counters showed 70,000 packets/s on
both pods against about 10/s on normal pods.
"""
from __future__ import annotations

from kavach.adapters.hubble import parse_lxc_counters
from kavach.detectors.base import PacketBatch
from kavach.detectors.packets import PacketRateDetector
from kavach.domain.models import Domain, PacketSample

ATT, VIC, WEB, OTHER = "10.0.0.66", "10.0.0.30", "10.0.0.10", "10.0.0.20"


def test_counter_lines_map_to_pods_and_directions():
    text = "lxcaaa 100 200 1000 2000\nlxcbbb 5 6 7 8\nlxc_health 1 1 1 1\n"
    endpoints = {"lxcaaa": (ATT, "kv-eval", "probe"), "lxcbbb": (VIC, "kv-eval", "api")}
    out = {s.ip: s for s in parse_lxc_counters(text, endpoints, ts=50.0)}
    # host-side rx = packets the pod SENT; host-side tx = packets the pod RECEIVED
    assert out[ATT].sent_packets == 100 and out[ATT].recv_packets == 200 and out[ATT].sent_bytes == 1000
    assert out[ATT].pod == "probe" and out[ATT].namespace == "kv-eval" and set(out) == {ATT, VIC}


def s(ip, sent, recv, ts, pod=""):
    return PacketSample(ip, "shop", pod or ip, float(sent), float(recv), 0.0, 0.0, ts)


def feed(d, polls, initiators=()):
    """polls: list of {ip: (sent_rate, recv_rate)}; counters grow by rate * 15 s per poll."""
    tot, out = {}, []
    for i, rates in enumerate(polls):
        samples = []
        for ip, (rs, rr) in rates.items():
            a, b = tot.get(ip, (0.0, 0.0))
            tot[ip] = (a + rs * 15, b + rr * 15)
            samples.append(s(ip, *tot[ip], ts=i * 15.0))
        out = d.detect(PacketBatch(samples, list(initiators) if i == len(polls) - 1 else []))
    return out


NORMAL = {ATT: (10, 10), VIC: (12, 12), WEB: (11, 11), OTHER: (9, 9)}


def test_normal_traffic_never_alarms():
    d = PacketRateDetector(repo=None)
    assert feed(d, [NORMAL] * 12) == []


def test_ping_flood_names_the_pod_that_started_it_and_not_the_one_that_answers():
    d = PacketRateDetector(repo=None)
    flood = {**NORMAL, ATT: (70000, 70000), VIC: (70000, 70000)}
    out = feed(d, [NORMAL] * 8 + [flood], initiators=[(ATT, VIC, "icmp")])
    assert [(x.label, x.subject.name) for x in out] == [("PacketFlood", ATT)]
    ev = out[0].evidence
    assert ev["role"] == "attacker" and ev["target"] == VIC and "icmp" in ev["protocols"]
    assert out[0].domain is Domain.NETWORK


def test_one_way_flood_without_flow_records_uses_the_direction_of_the_counters():
    d = PacketRateDetector(repo=None)
    flood = {**NORMAL, ATT: (90000, 20), VIC: (12, 90000)}  # e.g. UDP flood the victim does not answer
    out = feed(d, [NORMAL] * 8 + [flood])
    assert [(x.label, x.subject.name, x.evidence["role"]) for x in out] == [("PacketFlood", ATT, "attacker")]
    assert out[0].evidence["target"] == VIC


def test_flood_from_outside_names_the_victim():
    d = PacketRateDetector(repo=None)
    flood = {**NORMAL, WEB: (300, 60000)}  # receives a flood, no pod in the cluster sends it
    out = feed(d, [NORMAL] * 8 + [flood], initiators=[("203.0.113.7", WEB, "udp")])
    assert [(x.subject.name, x.evidence["role"]) for x in out] == [(WEB, "victim")]


def test_a_busy_pod_is_judged_against_its_own_usual_rate():
    d = PacketRateDetector(repo=None)
    busy = {**NORMAL, WEB: (5000, 5000)}  # a busy server: 5,000 packets/s is its normal
    assert feed(d, [busy] * 8 + [{**busy, WEB: (9000, 9000)}]) == []  # under 20 x its usual rate


def test_a_new_pod_needs_the_floor_and_the_flood_is_not_learned():
    d = PacketRateDetector(repo=None)
    assert feed(d, [{"10.0.9.9": (1500, 10)}] * 2) == []  # under the floor of 2,000 packets/s
    d = PacketRateDetector(repo=None)
    flood = {**NORMAL, ATT: (50000, 10), VIC: (10, 50000)}
    out = feed(d, [NORMAL] * 8 + [flood] * 3)
    assert [x.subject.name for x in out] == [ATT]  # still alarms on the third flood poll


def test_counter_reset_after_a_restart_is_not_a_flood():
    d = PacketRateDetector(repo=None)
    feed(d, [NORMAL] * 8)
    assert d.detect(PacketBatch([s(ATT, 5, 5, ts=200.0)], [])) == []  # counters went down: new interface


def test_udp_flood_victim_that_answers_with_icmp_errors_is_not_an_attacker():
    """Live 2026-12-03 (runs/service_net_eval_20261203-124113.json): the attacked pod answered the UDP flood
    with ICMP 'port unreachable' (rate-limited by the kernel), Hubble showed that as a flow it started to
    the surging attacker, and the plan isolated the victim too."""
    d = PacketRateDetector(repo=None)
    flood = {**NORMAL, ATT: (90000, 1000), VIC: (1000, 90000)}
    out = feed(d, [NORMAL] * 8 + [flood], initiators=[(ATT, VIC, "udp"), (VIC, ATT, "icmp")])
    assert [(x.subject.name, x.evidence["role"]) for x in out] == [(ATT, "attacker")]
    assert out[0].evidence["protocols"] == ["udp"]
