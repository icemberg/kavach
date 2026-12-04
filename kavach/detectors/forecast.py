"""Predict CPU and memory exhaustion BEFORE it happens (Guidewire Phase 1: "predicting these issues before
they occur"; Phase 2: "scaling pods when resource exhaustion is predicted, optimizing CPU or memory").

The same forecasting model as disk_forecast: a least-squares trend of each pod's own use, and the time
until it reaches its limit.

  MemoryLimitSoon   memory is still growing and reaches the container limit within `horizon_s`:
                    the kernel would OOM-kill the pod. A fix now (raise the limit) prevents the crash.
  MemoryNearLimit   memory that the kernel cannot free (RSS, when the kubelet gives it) is at >= `near` of
                    the limit (no growth needed). File cache counts in the working set, but it is freed on
                    demand: a pod that wrote files sat at 90 % of its limit with no risk (found live).
  CPULimitSoon      CPU use reaches the CPU limit within `horizon_s` (throttling: the app gets slow),
                    or it has stayed at >= `near` of the limit for `sustain` polls

A pod without a limit has no "full", so it is never forecast (the resource models still watch it).
"""
from __future__ import annotations

from collections import defaultdict, deque
from typing import Deque, Dict, List, Tuple

from kavach.detectors.base import Detector, ResourceBatch
from kavach.detectors.infra import DiskForecastDetector
from kavach.domain.models import Domain, ResourceSample, Signal, Subject, SubjectKind


class ExhaustionForecastDetector(Detector):
    name = "exhaustion_forecast"
    domain = Domain.RESOURCE
    consumes = ResourceBatch

    def __init__(self, repo, horizon_s: float = 900.0, near: float = 0.9, history: int = 8, min_points: int = 3,
                 sustain: int = 2):
        super().__init__(repo)
        self.horizon_s, self.near, self.min_points, self.sustain = horizon_s, near, min_points, sustain
        self._mem: Dict[str, Deque[Tuple[float, float]]] = defaultdict(lambda: deque(maxlen=history))
        self._cpu: Dict[str, Deque[Tuple[float, float]]] = defaultdict(lambda: deque(maxlen=history))

    def _load(self) -> None:
        pass

    def _eta(self, h, limit: float) -> float:
        """Seconds until the trend reaches `limit`; inf when it is not growing now."""
        if len(h) < self.min_points or not (h[-1][1] > h[-2][1]):
            return float("inf")
        slope = DiskForecastDetector._slope(h)
        return (limit - h[-1][1]) / slope if slope > 0 else float("inf")

    def _detect(self, batch: ResourceBatch) -> List[Signal]:
        out: List[Signal] = []
        for s in batch.samples:
            key = f"{s.namespace}/{s.pod}"
            for res, hist, used, limit in (("memory", self._mem[key], s.memory_usage, s.memory_limit),
                                           ("cpu", self._cpu[key], s.cpu_usage, s.cpu_limit)):
                if not hist or s.timestamp > hist[-1][0]:
                    hist.append((s.timestamp, used))
                if limit <= 0:
                    continue
                ratio, eta = used / limit, self._eta(hist, limit)
                if res == "memory":
                    # The trend stays on the working set: a leak into /dev/shm is not in RSS, but it is
                    # never freed either. The static "near" check uses RSS when the kubelet gives it.
                    held = s.memory_rss if s.memory_rss >= 0 else used
                    label = ("MemoryLimitSoon" if eta <= self.horizon_s and ratio < 1.0 else
                             "MemoryNearLimit" if held / limit >= self.near else None)
                    if label == "MemoryNearLimit":
                        used = held
                else:
                    held = len(hist) >= self.sustain and all(u >= self.near * limit for _, u in list(hist)[-self.sustain:])
                    label = "CPULimitSoon" if (eta <= self.horizon_s and ratio < 1.0) or held else None
                if label:
                    out.append(self._signal(s, res, label, used, limit, eta))
        return out

    def _signal(self, s: ResourceSample, res: str, label: str, used: float, limit: float, eta: float) -> Signal:
        unit = "MiB" if res == "memory" else "cores"
        meaning = {"MemoryLimitSoon": "memory keeps growing and will reach the limit: the pod would be OOM-killed",
                   "MemoryNearLimit": "memory is close to the limit",
                   "CPULimitSoon": "CPU use reaches the limit: the application is throttled (slow)"}[label]
        ev = {"resource": res, "used": round(used, 3), "limit": round(limit, 3), "unit": unit,
              "used_ratio": round(used / limit, 3), "meaning": meaning, "workload": s.workload}
        if res == "memory":
            ev["measure"] = "rss" if label == "MemoryNearLimit" and s.memory_rss >= 0 else "working set"
        if eta != float("inf"):
            ev["minutes_to_limit"] = round(eta / 60.0, 1)
        return Signal(self.name, Domain.RESOURCE, Subject(SubjectKind.POD, s.pod, s.namespace),
                      min(1.0, used / limit), True, label, ev)
