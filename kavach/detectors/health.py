"""Model health monitor: notices when a model goes stale on this cluster.

Measured earlier: models trained on another cluster flagged most normal hosts
until they were recalibrated. The same thing happens later when traffic,
workloads or versions change. An attack raises the scores of a FEW subjects;
a stale model raises the scores of MOST subjects. So a detector is DRIFTING
when, for `patience` ticks in a row, more than `share` of the subjects it
scored are above its threshold. A drifting detector is reported (and can be
recalibrated); it is not silently trusted.
"""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Deque, Dict, List

from kavach.domain.models import Signal


@dataclass(frozen=True)
class DetectorHealth:
    detector: str
    status: str  # "ok" | "drifting" | "warming up"
    share_flagged: float  # share of scored subjects above threshold, last tick
    subjects: int
    advice: str = ""


class ModelHealthMonitor:
    # Rules and very small subject counts say nothing about drift.
    IGNORE = ("attack_type_rules", "pod_status_rules", "node_conditions", "disk_forecast", "connectivity_baseline")

    def __init__(self, share: float = 0.5, patience: int = 3, min_subjects: int = 4):
        self.share, self.patience, self.min_subjects = share, patience, min_subjects
        self._history: Dict[str, Deque[float]] = defaultdict(lambda: deque(maxlen=patience))
        self._last: Dict[str, DetectorHealth] = {}

    def observe(self, signals: List[Signal]) -> List[DetectorHealth]:
        by_det: Dict[str, List[Signal]] = defaultdict(list)
        for s in signals:
            if s.detector not in self.IGNORE:
                by_det[s.detector].append(s)
        for det, sigs in by_det.items():
            subjects = {s.subject.key() for s in sigs}
            flagged = {s.subject.key() for s in sigs if s.is_anomaly}
            if len(subjects) < self.min_subjects:
                self._last[det] = DetectorHealth(det, "warming up", 0.0, len(subjects))
                continue
            share = len(flagged) / len(subjects)
            hist = self._history[det]
            hist.append(share)
            drifting = len(hist) == self.patience and all(x > self.share for x in hist)
            self._last[det] = DetectorHealth(
                det, "drifting" if drifting else "ok", round(share, 3), len(subjects),
                "most subjects score above threshold for several ticks: the model no longer fits this "
                "cluster; run `kavach calibrate` while the cluster is healthy" if drifting else "")
        return list(self._last.values())

    def drifting(self) -> List[str]:
        return sorted(d for d, h in self._last.items() if h.status == "drifting")
