from __future__ import annotations

from kavach.detectors.health import ModelHealthMonitor
from kavach.domain.models import Domain, Signal, Subject, SubjectKind


def tick(det, flagged, total):
    return [Signal(det, Domain.NETWORK, Subject(SubjectKind.IP, f"10.0.0.{i}"), 0.9 if i < flagged else 0.1, i < flagged)
            for i in range(total)]


def test_an_attack_on_few_hosts_is_not_drift():
    m = ModelHealthMonitor(patience=3)
    for _ in range(5):
        m.observe(tick("flow_random_forest", flagged=2, total=10))
    assert m.drifting() == []


def test_a_model_flagging_most_hosts_for_several_ticks_is_drifting():
    m = ModelHealthMonitor(patience=3)
    m.observe(tick("flow_random_forest", 8, 10))
    m.observe(tick("flow_random_forest", 8, 10))
    assert m.drifting() == []  # not yet: needs 3 ticks in a row
    m.observe(tick("flow_random_forest", 9, 10))
    assert m.drifting() == ["flow_random_forest"]
    m.observe(tick("flow_random_forest", 1, 10))
    assert m.drifting() == []  # recovers


def test_rules_and_tiny_samples_are_ignored():
    m = ModelHealthMonitor(patience=1)
    m.observe(tick("attack_type_rules", 10, 10) + tick("flow_ann", 2, 2))
    assert m.drifting() == []
