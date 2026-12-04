"""Pod-failure LSTM: a high score from OLD restarts must not open an incident.

Found live (runs/console_live_e2e.txt): after a minikube restart, the healthy
'cart' pod had 6 lifetime restarts, the LSTM scored it high, and the agent
asked to restart it. The model reads the lifetime count, so the detector now
marks the signal active only while the pod is failing now.
"""
from __future__ import annotations

from kavach.detectors.calibration import SiteCalibration, SiteThreshold
from kavach.detectors.workload import PodFailureDetector
from kavach.domain.models import Domain, Signal, Subject, SubjectKind


def det(recent: int = 3) -> PodFailureDetector:
    return PodFailureDetector(repo=None, recent_samples=recent)  # no model needed for the rule


def test_old_restarts_on_a_running_pod_are_not_active():
    d = det()
    assert [d._active("shop/cart", "Running", 6) for _ in range(5)] == [False] * 5


def test_growing_restarts_are_active_then_expire():
    d = det(recent=3)
    assert d._active("shop/leaky", "Running", 1) is False  # first look: nothing to compare yet
    assert d._active("shop/leaky", "Running", 2) is True  # restarted since the last look
    assert d._active("shop/leaky", "Running", 2) is True  # still inside the recent window
    assert d._active("shop/leaky", "Running", 2) is True
    assert d._active("shop/leaky", "Running", 2) is False  # window passed without a new restart


def test_not_running_is_active_at_once():
    d = det()
    for status in ("CrashLoopBackOff", "Pending", "Failed", "Unknown"):
        assert d._active(f"shop/{status}", status, 0) is True
    assert d._active("shop/done", "Succeeded", 0) is False


def test_pods_are_tracked_separately():
    d = det()
    d._active("shop/a", "Running", 1)
    assert d._active("shop/b", "Running", 5) is False  # b's first look, not a's history


def _sig(score: float, active):
    ev = {"workload": "cart"} if active is None else {"workload": "cart", "active": active}
    return Signal("pod_failure_lstm", Domain.POD_HEALTH, Subject(SubjectKind.POD, "cart-0", "shop"), score,
                  True, "PodFailureRisk", ev)


def test_calibration_keeps_the_not_active_mark():
    cal = SiteCalibration({"pod_failure_lstm": SiteThreshold(0.05, 0.0, 100, False, "")})
    inactive, active, legacy = cal.apply([_sig(0.9, False), _sig(0.9, True), _sig(0.9, None)])
    assert inactive.is_anomaly is False  # high score, but the pod is healthy now
    assert active.is_anomaly is True
    assert legacy.is_anomaly is True  # detectors without the mark behave as before
    low = cal.apply([_sig(0.01, True)])[0]
    assert low.is_anomaly is False
