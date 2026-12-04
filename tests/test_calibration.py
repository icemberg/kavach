from __future__ import annotations

from kavach.detectors.calibration import SiteCalibration
from kavach.domain.models import Domain, Signal, Subject, SubjectKind

IP = Subject(SubjectKind.IP, "10.0.0.1")


def sig(det, score):
    return Signal(det, Domain.NETWORK, IP, score, score > 0.5)


def test_threshold_moves_above_normal_scores_and_saturated_models_stop_voting(tmp_path):
    base = [sig("flow_random_forest", 0.62), sig("flow_random_forest", 0.70), sig("traffic_gnn_lstm", 0.999),
            sig("attack_type_rules", 0.9)]
    cal = SiteCalibration.from_baseline(base)
    assert cal.thresholds["flow_random_forest"].threshold == 0.75
    assert cal.thresholds["traffic_gnn_lstm"].saturated
    assert "attack_type_rules" not in cal.thresholds  # rules are never recalibrated
    cal.save(tmp_path / "c.json")
    cal = SiteCalibration.load(tmp_path / "c.json")
    out = cal.apply([sig("flow_random_forest", 0.70), sig("flow_random_forest", 0.95), sig("traffic_gnn_lstm", 1.0),
                     sig("attack_type_rules", 0.9)])
    assert [s.is_anomaly for s in out] == [False, True, False, True]


def test_threshold_can_move_down_when_normal_scores_are_zero():
    """Measured live: healthy pods 0.0000, an OOM-looping pod 0.116."""
    cal = SiteCalibration.from_baseline([sig("pod_failure_lstm", 0.0)] * 200)
    assert cal.thresholds["pod_failure_lstm"].threshold == 0.05
    assert cal.apply([sig("pod_failure_lstm", 0.116)])[0].is_anomaly
