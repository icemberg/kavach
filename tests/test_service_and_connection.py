"""Service disruptions (events, endpoints, logs) and connection health (TCP handshakes)."""
from __future__ import annotations

import json

from kavach.adapters.hubble import parse_handshakes
from kavach.detectors.base import EventBatch, HandshakeBatch, LogBatch, ServiceBatch
from kavach.detectors.connection import ConnectionHealthDetector
from kavach.detectors.service import (EventStormDetector, LogErrorBurstDetector, ServiceEndpointsDetector,
                                      count_errors)
from kavach.domain.models import Domain, EventSample, HandshakeStat, LogSample, ServiceSample


def ev(reason, count, uid="u1", kind="Pod", name="cart-1", msg="msg", typ="Warning", workload="cart"):
    return EventSample("shop", kind, name, reason, typ, count, msg, 0.0, uid, workload)


# ------------------------------------------------------------------ events
def test_old_events_are_history_and_a_new_critical_event_alarms_at_once():
    d = EventStormDetector(repo=None)
    assert d.detect(EventBatch([ev("FailedMount", 7)])) == []  # first poll only learns counters
    assert d.detect(EventBatch([ev("FailedMount", 7)])) == []  # nothing new
    out = d.detect(EventBatch([ev("FailedMount", 8, msg='MountVolume.SetUp failed for volume "cfg": secret "db" not found')]))
    assert len(out) == 1 and out[0].label == "Event:FailedMount" and out[0].domain is Domain.SERVICE
    assert "secret" in out[0].evidence["events"][0]


def test_repeating_reasons_need_several_repeats_and_normal_events_never_alarm():
    d = EventStormDetector(repo=None, min_repeats=3)
    d.detect(EventBatch([]))
    assert d.detect(EventBatch([ev("Unhealthy", 1, uid="p")])) == []
    assert d.detect(EventBatch([ev("Unhealthy", 2, uid="p")])) == []
    out = d.detect(EventBatch([ev("Unhealthy", 3, uid="p", msg="Readiness probe failed: HTTP probe failed with statuscode: 503")]))
    assert [s.label for s in out] == ["Event:Unhealthy"]
    assert d.detect(EventBatch([ev("Pulled", 50, uid="n", typ="Normal"), ev("SomethingElse", 9, uid="x")])) == []


def test_controller_events_name_the_workload():
    d = EventStormDetector(repo=None)
    d.detect(EventBatch([]))
    out = d.detect(EventBatch([ev("FailedCreate", 1, uid="rs", kind="ReplicaSet", name="cart-7f9",
                                  msg='pods "cart-7f9-x" is forbidden: exceeded quota: compute', workload="cart")]))
    assert out[0].subject.kind.value == "workload" and out[0].subject.name == "cart"


def test_a_pod_event_carries_its_workload_so_it_maps_to_a_fix_on_that_workload():
    """Found live (console scene 3, 2026-12-03): a late BackOff event about the pod that the memory fix had
    just replaced opened a second incident and went to a person, because the event had no workload and so
    did not match the open fix on Deployment 'leaky'. The pod name gives it even when the pod is gone."""
    from kavach.adapters.k8s_sources import _deployment_of_pod_name
    from kavach.controller import _watch_key

    d = EventStormDetector(repo=None, min_repeats=1)
    d.detect(EventBatch([]))
    out = d.detect(EventBatch([ev("BackOff", 1, uid="b", name="leaky-fb566b595-ntxg8", workload="leaky")]))
    assert out[0].subject.kind.value == "pod" and out[0].evidence["workload"] == "leaky"
    assert _watch_key(out[0].subject, out) == "workload:shop/leaky"
    assert _deployment_of_pod_name("leaky-fb566b595-ntxg8") == "leaky"
    assert _deployment_of_pod_name("redis-0") == "" and _deployment_of_pod_name("kube-apiserver-kavach") == ""


# --------------------------------------------------------------- endpoints
def test_a_service_that_lost_all_ready_endpoints_is_an_outage_but_a_new_one_is_not():
    d = ServiceEndpointsDetector(repo=None)
    assert d.detect(ServiceBatch([ServiceSample("shop", "new", 0, 1)])) == []  # never served yet
    assert d.detect(ServiceBatch([ServiceSample("shop", "cart", 2, 0)])) == []
    out = d.detect(ServiceBatch([ServiceSample("shop", "cart", 0, 2)]))
    assert [s.label for s in out] == ["NoReadyEndpoints"] and out[0].evidence["ready_before"] == 2
    assert d.detect(ServiceBatch([ServiceSample("shop", "cart", 1, 1)])) == []  # partly back: serving
    assert d.detect(ServiceBatch([ServiceSample("shop", "ext", 0, 0, has_selector=False)])) == []


# -------------------------------------------------------------------- logs
def test_error_counting_knows_common_formats():
    lines = ['{"level":"error","msg":"db timeout"}', "level=error msg=x", "INFO ok", "panic: nil map",
             '10.0.0.1 - - [x] "GET / HTTP/1.1" 503 12 "-" "curl"', "Traceback (most recent call last):", "all good"]
    errors, fatal, examples = count_errors(lines)
    assert errors == 5 and fatal == 2 and len(examples) == 3


def test_log_burst_uses_the_workloads_own_baseline_and_does_not_learn_the_outage():
    d = LogErrorBurstDetector(repo=None, learn_polls=4, min_errors=10)

    def s(errors, fatal=0, pod="api-1"):
        return LogSample("shop", pod, "api", 100, errors, fatal, ("ERROR x",))

    for e in (3, 4, 2, 3, 5):
        assert d.detect(LogBatch([s(e)])) == []  # a noisy-but-normal app: a few errors every poll
    assert d.detect(LogBatch([s(9)])) == []  # below the floor
    out = d.detect(LogBatch([s(60, pod="api-2")]))  # new pod name, same workload baseline
    assert [x.label for x in out] == ["LogErrorBurst"]
    assert d.detect(LogBatch([s(60)]))  # still an outage: the burst was not learned as normal
    assert [x.label for x in d.detect(LogBatch([s(1, fatal=3)]))] == ["LogFatal"]


# ------------------------------------------------------------ handshakes
def _flow(src, sp, dst, dp, flags, t, verdict="FORWARDED"):
    return json.dumps({"flow": {"time": f"2026-12-02T10:00:{t:06.3f}Z", "verdict": verdict,
                                "IP": {"source": src, "destination": dst},
                                "l4": {"TCP": {"source_port": sp, "destination_port": dp, "flags": flags}}}})


def test_handshake_parsing_counts_distinct_attempts_and_measures_rtt():
    lines = [
        _flow("10.0.0.5", 40001, "10.0.0.9", 8080, {"SYN": True}, 1.000),
        _flow("10.0.0.5", 40001, "10.0.0.9", 8080, {"SYN": True}, 1.001),  # same packet, 2nd observation point
        _flow("10.0.0.9", 8080, "10.0.0.5", 40001, {"SYN": True, "ACK": True}, 1.004),
        _flow("10.0.0.5", 40002, "10.0.0.9", 8080, {"SYN": True}, 2.000),
        _flow("10.0.0.9", 8080, "10.0.0.5", 40002, {"RST": True, "ACK": True}, 2.001),
        _flow("10.0.0.5", 40003, "10.0.0.9", 8080, {"SYN": True}, 3.000),  # unanswered
        _flow("10.0.0.5", 40004, "10.0.0.9", 8080, {"SYN": True}, 3.500, verdict="DROPPED"),  # policy: not counted
        _flow("10.0.0.5", 40005, "10.0.0.9", 8080, {"SYN": True}, 9.900),  # too young: answer may come next poll
        _flow("10.0.0.7", 50000, "10.0.0.8", 53, {"ACK": True}, 10.000),
    ]
    [h] = parse_handshakes(lines)
    assert (h.src, h.dst, h.dport, h.syn, h.synack, h.rst) == ("10.0.0.5", "10.0.0.9", 8080, 3, 1, 1)
    assert h.rtt_ms == (4.0,)


def hs(src, dst, port, syn, ok, rst, rtt=()):
    return HandshakeStat(src, dst, port, syn, ok, rst, tuple(rtt))


def test_refused_and_unanswered_only_on_ports_that_served_before():
    d = ConnectionHealthDetector(repo=None)
    assert d.detect(HandshakeBatch([hs("10.0.0.5", "10.0.0.9", 9999, 10, 0, 10)])) == []  # never served: no outage
    d.detect(HandshakeBatch([hs("10.0.0.5", "10.0.0.9", 8080, 10, 10, 0)]))
    out = d.detect(HandshakeBatch([hs("10.0.0.5", "10.0.0.9", 8080, 8, 1, 7)]))
    assert [s.label for s in out] == ["ConnectionRefused"] and out[0].subject.name == "10.0.0.9"
    out = d.detect(HandshakeBatch([hs("10.0.0.5", "10.0.0.9", 8080, 8, 1, 0)]))
    assert [s.label for s in out] == ["ConnectionTimeout"]
    assert d.detect(HandshakeBatch([hs("10.0.0.5", "10.0.0.9", 8080, 3, 0, 3)])) == []  # too few attempts


def test_latency_alarm_against_the_servers_own_baseline():
    d = ConnectionHealthDetector(repo=None, learn_polls=4)
    for _ in range(5):
        assert d.detect(HandshakeBatch([hs("c", "s", 80, 5, 5, 0, [0.2, 0.3, 0.25, 0.3, 0.2])])) == []
    assert d.detect(HandshakeBatch([hs("c", "s", 80, 5, 5, 0, [3, 4, 3])])) == []  # slower but under the 50 ms floor
    out = d.detect(HandshakeBatch([hs("c", "s", 80, 5, 5, 0, [210, 190, 205])]))
    assert [s.label for s in out] == ["HighLatency"] and out[0].evidence["handshake_ms"] == 205


def test_one_client_failing_against_many_targets_is_an_attack_signal():
    d = ConnectionHealthDetector(repo=None, fanout=10)
    stats = [hs("10.0.0.66", "10.0.0.30", p, 1, 0, 1) for p in range(20, 32)]
    out = d.detect(HandshakeBatch(stats))
    assert [s.label for s in out] == ["FailedConnectionFanout"] and out[0].domain is Domain.NETWORK
    assert out[0].subject.name == "10.0.0.66"
    assert not any(s.label == "ConnectionRefused" for s in out)  # the scanned server is not "down"


def test_one_client_flooding_one_port_is_a_syn_flood_even_when_the_server_answers():
    # Live finding (2026-12-03): 1,299 SYNs in 8 s from one new pod to one port, all answered with
    # SYN+ACK, raised no alarm: not refused, not a fan-out, and the contract ignores one new port.
    d = ConnectionHealthDetector(repo=None, learn_polls=4)
    for _ in range(5):  # the server's usual load: 16 new connections per poll (busiest shop client)
        assert d.detect(HandshakeBatch([hs("10.0.0.5", "10.0.0.9", 8080, 16, 16, 0)])) == []
    flood = [hs("10.0.0.5", "10.0.0.9", 8080, 16, 16, 0), hs("10.0.0.66", "10.0.0.9", 8080, 1299, 1299, 0)]
    out = d.detect(HandshakeBatch(flood))
    assert [s.label for s in out] == ["SynFlood"] and out[0].domain is Domain.NETWORK
    assert out[0].subject.name == "10.0.0.66" and out[0].evidence["attempts"] == 1299  # the attacker, not the victim
    # the flood is not learned as the server's normal load: the next flood alarms again
    assert [s.label for s in d.detect(HandshakeBatch(flood))] == ["SynFlood"]


def test_busy_normal_clients_and_a_busy_server_are_not_floods():
    d = ConnectionHealthDetector(repo=None, learn_polls=4)
    many = [hs(f"10.0.1.{i}", "10.0.0.9", 80, 60, 60, 0) for i in range(10)]  # 600 per poll in total, 60 each
    for _ in range(8):
        assert d.detect(HandshakeBatch(many)) == []
    # one client at 180 per poll: three times its usual rate, but under the floor of 200
    assert d.detect(HandshakeBatch(many[1:] + [hs("10.0.1.0", "10.0.0.9", 80, 180, 180, 0)])) == []
    # 250 from one client is above the floor, but not 10 x the server's usual 600 per poll
    assert d.detect(HandshakeBatch(many[1:] + [hs("10.0.1.0", "10.0.0.9", 80, 250, 250, 0)])) == []


def test_a_new_server_with_no_history_needs_the_floor():
    d = ConnectionHealthDetector(repo=None)
    assert d.detect(HandshakeBatch([hs("c", "new", 80, 150, 150, 0)])) == []
    assert [s.label for s in d.detect(HandshakeBatch([hs("c", "new2", 80, 400, 0, 0)]))] == ["SynFlood"]


# --------------------------------------------------------- end to end
def test_service_disruption_reaches_a_person_with_the_cause_and_the_next_check(cluster):
    from kavach.adapters.memory import MemoryAuditLog, StaticApproval
    from kavach.bootstrap import Settings, build_controller
    from kavach.controller import Sources
    from kavach.ports import EventSource

    class Events(EventSource):
        def __init__(self):
            self.ticks = [[], [ev("FailedMount", 1, msg='secret "db-creds" not found')]]

        def poll(self):
            return self.ticks.pop(0) if self.ticks else []

    audit = MemoryAuditLog()
    c = build_controller(Settings(mode="enforce", autonomy_ledger="", incident_memory="", detectors=["k8s_events"]),
                         cluster=cluster, sources=Sources(events=Events()), approval=StaticApproval(True), audit=audit)
    c.tick()
    c.tick()
    inc = [e for e in audit.entries() if e["stage"] == "incident"]
    esc = [e for e in audit.entries() if e["stage"] == "escalate"]
    assert inc and inc[0]["diagnosis"]["category"] == "service_disruption"
    assert esc and "Secret/ConfigMap/PVC" in esc[0]["reason"]
    assert not [e for e in audit.entries() if e["stage"] == "execute"]


def test_connection_flood_from_many_clients_is_a_ddos_on_the_server():
    d = ConnectionHealthDetector(repo=None, learn_polls=4)
    for _ in range(5):
        assert d.detect(HandshakeBatch([hs("10.0.0.5", "10.0.0.9", 8080, 16, 16, 0)])) == []
    # 4 clients, each under the one-client floor of 200, together 25 x the usual load
    flood = [hs(f"10.0.2.{i}", "10.0.0.9", 8080, 100, 100, 0) for i in range(4)]
    out = d.detect(HandshakeBatch(flood))
    assert [s.label for s in out] == ["DDoS"] and out[0].subject.name == "10.0.0.9"
    ev = out[0].evidence
    assert ev["role"] == "victim" and ev["target"] == "10.0.0.9" and ev["sources"] == 4 and ev["attempts"] == 400


def test_flood_and_fanout_signals_name_the_victim_for_an_outside_attacker():
    d = ConnectionHealthDetector(repo=None)
    out = d.detect(HandshakeBatch([hs("203.0.113.7", "10.0.0.9", 8080, 900, 900, 0)]))
    assert out[0].label == "SynFlood" and out[0].evidence["target"] == "10.0.0.9" and out[0].evidence["role"] == "attacker"
    d = ConnectionHealthDetector(repo=None, fanout=10)
    stats = [hs("203.0.113.7", "10.0.0.30", p, 1, 0, 1) for p in range(20, 32)] + [hs("203.0.113.7", "10.0.0.31", 22, 1, 0, 1)]
    out = d.detect(HandshakeBatch(stats))
    assert out[0].label == "FailedConnectionFanout" and out[0].evidence["target"] == "10.0.0.30"


# ------------------------------------------------ predicting connection problems before the outage
def test_handshake_time_that_keeps_rising_is_predicted_before_it_crosses_the_limit():
    d = ConnectionHealthDetector(repo=None, learn_polls=4)
    for _ in range(6):  # usual: 0.3 ms
        assert d.detect(HandshakeBatch([hs("c", "s", 80, 5, 5, 0, [0.3, 0.3, 0.3])])) == []
    out = []
    for ms in (8, 16, 24, 32):  # still under the 50 ms limit, but rising every poll
        out = d.detect(HandshakeBatch([hs("c", "s", 80, 5, 5, 0, [ms] * 3)]))
    assert [s.label for s in out] == ["LatencyRising"]
    assert out[0].evidence["polls_to_limit"] <= 3 and out[0].evidence["handshake_ms"] == 32


def test_failures_that_keep_rising_are_predicted_before_most_attempts_fail():
    d = ConnectionHealthDetector(repo=None)
    d.detect(HandshakeBatch([hs("c", "s", 80, 20, 20, 0)]))  # served before
    out = []
    for refused in (2, 5, 8):  # 10 %, 25 %, 40 % refused: rising, still under 50 %
        out = d.detect(HandshakeBatch([hs("c", "s", 80, 20, 20 - refused, refused)]))
    assert [s.label for s in out] == ["FailuresRising"]


def test_noisy_or_falling_values_are_not_predicted():
    d = ConnectionHealthDetector(repo=None, learn_polls=4)
    for _ in range(6):
        d.detect(HandshakeBatch([hs("c", "s", 80, 5, 5, 0, [0.3, 0.3, 0.3])]))
    out = []
    for ms in (8, 3, 9, 4):  # up and down: no trend
        out = d.detect(HandshakeBatch([hs("c", "s", 80, 5, 5, 0, [ms] * 3)]))
    assert out == []
