

def _sig(detector, subject_ip, label, evidence=None, domain=None):
    from kavach.domain.models import Domain, Signal, Subject, SubjectKind

    return Signal(detector, domain or Domain.NETWORK, Subject(SubjectKind.IP, subject_ip), 1.0, True, label, evidence or {})


def test_retries_to_a_server_that_does_not_answer_are_a_symptom_not_an_attack():
    """Found live on Online Boutique: the frontend stalled, the load generator retried, its traffic jumped, and the
    service contract called it lateral movement. The client's surge must not open an incident of its own."""
    from kavach.adapters.memory import InMemoryCluster
    from kavach.correlation import Correlator
    from kavach.domain.models import Domain

    c = InMemoryCluster()
    c.add_pod("loadgen", "shop", "10.0.0.77", {"app": "loadgen"})
    c.add_pod("frontend", "shop", "10.0.0.10", {"app": "frontend"})
    stalled = _sig("tcp_handshake", "10.0.0.10", "ConnectionTimeout", {"clients": ["10.0.0.77"]}, Domain.CONNECTIVITY)
    surge = _sig("service_contract", "10.0.0.77", "VolumeSurge", {"new_edge_count": 0})
    incidents = Correlator(c).correlate([stalled, surge])
    subjects = {i.subject.name for i in incidents}
    assert "loadgen" not in subjects and "10.0.0.77" not in subjects  # no incident on the client
    assert any(i.subject.name in ("frontend", "10.0.0.10") for i in incidents)  # the stalled server still is one
    kept = [s for i in incidents for s in i.signals if s.label == "RetrySurge"]
    assert all(not s.is_anomaly for s in kept)


def test_a_flood_or_a_new_edge_from_that_client_still_opens_an_incident():
    from kavach.adapters.memory import InMemoryCluster
    from kavach.correlation import Correlator
    from kavach.domain.models import Domain

    c = InMemoryCluster()
    c.add_pod("bad", "shop", "10.0.0.66", {"app": "bad"})
    stalled = _sig("tcp_handshake", "10.0.0.10", "ConnectionTimeout", {"clients": ["10.0.0.66"]}, Domain.CONNECTIVITY)
    flood = _sig("tcp_handshake", "10.0.0.66", "SynFlood", {"server": "10.0.0.10"})
    new_edges = _sig("service_contract", "10.0.0.66", "VolumeSurge", {"new_edge_count": 3})
    for extra in ([flood, _sig("service_contract", "10.0.0.66", "VolumeSurge", {"new_edge_count": 0})], [new_edges]):
        incidents = Correlator(c).correlate([stalled, *extra])
        assert any(i.subject.name in ("bad", "10.0.0.66") for i in incidents), extra


def test_a_client_that_is_losing_its_server_is_retrying_too():
    from kavach.adapters.memory import InMemoryCluster
    from kavach.correlation import Correlator
    from kavach.domain.models import Domain

    c = InMemoryCluster()
    c.add_pod("loadgen", "shop", "10.0.0.77", {"app": "loadgen"})
    loss = _sig("connectivity_baseline", "10.0.0.77", "ConnectivityLoss", {"dst_ips": ["10.0.0.10"], "dst_port": 8080},
                Domain.CONNECTIVITY)
    surge = _sig("service_contract", "10.0.0.77", "VolumeSurge", {"new_edge_count": 0})
    incidents = Correlator(c).correlate([loss, surge])
    votes = {s.detector for i in incidents for s in i.signals if s.is_anomaly}
    assert "service_contract" not in votes  # the surge is the retries, not a second (attack) vote


def test_an_imminent_limit_forecast_is_trusted_on_its_own():
    """Found on the production-app test (2026-12-11): 417 of 450 MiB, 0.2 min to the limit, went to a person at
    confidence 0.33 because no other model had voted yet."""
    from kavach.adapters.local_ai import KeywordSie
    from kavach.correlation import Diagnoser
    from kavach.domain.models import Domain, Incident, Signal, Subject, SubjectKind

    pod = Subject(SubjectKind.POD, "rec-7d9f8b6c4d-abcde", "shop")
    soon = Signal("exhaustion_forecast", Domain.RESOURCE, pod, 1.0, True, "MemoryLimitSoon",
                  {"used": 417, "limit": 450, "used_ratio": 0.927, "minutes_to_limit": 0.2, "workload": "rec"})
    far = Signal("exhaustion_forecast", Domain.RESOURCE, pod, 1.0, True, "MemoryLimitSoon",
                 {"used": 300, "limit": 450, "used_ratio": 0.66, "minutes_to_limit": 40, "workload": "rec"})
    others = [Signal(d, Domain.RESOURCE, pod, 0.1, False, None, {}) for d in ("resource_anomaly:memory", "pod_failure_lstm")]
    assert Diagnoser(KeywordSie()).diagnose(Incident(pod, [soon, *others])).confidence == 1.0
    assert Diagnoser(KeywordSie()).diagnose(Incident(pod, [far, *others])).confidence < 1.0
