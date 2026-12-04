"""Per-site threshold calibration ("baseline learning").

The models were trained on another cluster's traffic. On a new cluster their
scores keep their ranking but shift (measured: RandomForest and GNN+LSTM both
flagged normal shop traffic). Calibration records known-normal traffic on THIS
cluster and sets each detector's threshold just above the highest score it
gave to normal traffic. A detector whose normal scores already reach ~1.0
cannot separate normal from abnormal here and is marked saturated (it then
never votes), which is reported instead of hidden.
"""
from __future__ import annotations

import dataclasses
import json
from collections import defaultdict
from pathlib import Path
from typing import Dict, Iterable, List

from kavach.domain.models import Signal

# Rules are not probabilistic; they are not recalibrated.
NOT_CALIBRATED = ("attack_type_rules", "pod_status_rules", "node_conditions", "disk_forecast", "connectivity_baseline",
                  "service_contract", "tcp_handshake", "k8s_events", "service_endpoints", "log_errors")  # rules, forecasts and the learned contract: their scores are not probabilities
SATURATED_AT = 0.99
MARGIN = 0.05  # threshold = highest normal score + MARGIN
FLOOR = 0.05   # never alarm below this score, whatever the baseline


def site_threshold(baseline_max: float) -> float:
    """Two-way: a model that scores normal traffic high gets a higher threshold,
    one that scores normal traffic ~0 gets a lower one (measured: the pod model
    scored every healthy pod 0.0000 and an OOM-looping pod 0.116, below its
    trained 0.5). Saturated models never vote."""
    if baseline_max >= SATURATED_AT:
        return 1.01
    return round(min(max(baseline_max + MARGIN, FLOOR), 0.999), 4)


@dataclasses.dataclass(frozen=True)
class SiteThreshold:
    threshold: float
    baseline_max: float
    samples: int
    saturated: bool
    max_subject: str = ""  # which subject gave the highest normal score: check it really was healthy


class SiteCalibration:
    def __init__(self, thresholds: Dict[str, SiteThreshold]):
        self.thresholds = thresholds

    # ------------------------------------------------------------- build
    @classmethod
    def from_baseline(cls, signals: Iterable[Signal]) -> "SiteCalibration":
        scores: Dict[str, List[float]] = defaultdict(list)
        top: Dict[str, str] = {}
        for s in signals:
            if s.detector not in NOT_CALIBRATED:
                if not scores[s.detector] or s.score > max(scores[s.detector]):
                    top[s.detector] = s.subject.key()
                scores[s.detector].append(float(s.score))
        return cls({det: _entry(max(vals), len(vals), top.get(det, "")) for det, vals in scores.items()})

    def recomputed(self) -> "SiteCalibration":
        """Re-derive thresholds from the stored baseline maxima (no new recording)."""
        return SiteCalibration({d: _entry(t.baseline_max, t.samples, t.max_subject) for d, t in self.thresholds.items()})

    # --------------------------------------------------------------- use
    def apply(self, signals: List[Signal]) -> List[Signal]:
        out = []
        for s in signals:
            t = self.thresholds.get(s.detector)
            # A detector can mark a high score as not actionable now (evidence "active": False,
            # e.g. old restarts of a pod that is healthy now); a site threshold must not undo that.
            active = s.evidence.get("active", True) is not False
            out.append(s if t is None else dataclasses.replace(s, is_anomaly=s.score > t.threshold and active))
        return out

    # ----------------------------------------------------------- persist
    def save(self, path: Path) -> None:
        Path(path).write_text(json.dumps({k: dataclasses.asdict(v) for k, v in self.thresholds.items()}, indent=2))

    @classmethod
    def load(cls, path: Path) -> "SiteCalibration":
        raw = json.loads(Path(path).read_text())
        return cls({k: SiteThreshold(**v) for k, v in raw.items()})


def _entry(top: float, n: int, subject: str = "") -> SiteThreshold:
    return SiteThreshold(site_threshold(top), round(top, 4), n, top >= SATURATED_AT, subject)
