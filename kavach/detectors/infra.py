"""Detectors for node health, disk and connectivity.

node_conditions        RULE      Kubernetes reports node health exactly (Ready,
                                 Memory/Disk/PID pressure); a model would only guess it.
disk_forecast          FORECAST  online linear trend of each pod's (or node's) disk use:
                                 flags >= 90 % full, or predicted full within the
                                 horizon - "predict before it occurs". Learns per
                                 subject from its own samples; needs no training set.
connectivity_baseline BASELINE   learns which (client, destination port) connections
                                 work; flags a client when one of them starts being
                                 dropped. Not an attack detector: it finds outages
                                 (backend down, a policy that blocks real traffic).
"""
from __future__ import annotations

from collections import defaultdict, deque
from typing import Deque, Dict, List, Tuple

from kavach.detectors.base import ConnectivityBatch, Detector, NodeBatch, StorageBatch
from kavach.domain.models import Domain, Signal, StorageSample, Subject, SubjectKind

PRESSURE = ("MemoryPressure", "DiskPressure", "PIDPressure", "NetworkUnavailable")


class NodeConditionDetector(Detector):
    name = "node_conditions"
    domain = Domain.NODE
    consumes = NodeBatch

    def __init__(self, repo, not_ready_after_s: float = 30.0):
        super().__init__(repo)
        self.not_ready_after_s = not_ready_after_s

    def _load(self) -> None:
        pass

    def _detect(self, batch: NodeBatch) -> List[Signal]:
        out = []
        for n in batch.nodes:
            problems = [c for c in PRESSURE if n.conditions.get(c) == "True"]
            ready = n.conditions.get("Ready") == "True"
            if not ready and n.not_ready_since and n.timestamp - n.not_ready_since >= self.not_ready_after_s:
                problems.insert(0, "NodeNotReady")
            if problems:
                out.append(Signal(self.name, Domain.NODE, Subject(SubjectKind.NODE, n.node), 1.0, True, problems[0],
                                  {"conditions": problems, "unschedulable": n.unschedulable,
                                   "not_ready_for_s": round(n.timestamp - n.not_ready_since) if n.not_ready_since else 0}))
        return out


class DiskForecastDetector(Detector):
    name = "disk_forecast"
    domain = Domain.STORAGE
    consumes = StorageBatch

    def __init__(self, repo, full_at: float = 0.9, horizon_s: float = 900.0, history: int = 8, min_points: int = 3):
        super().__init__(repo)
        self.full_at, self.horizon_s, self.min_points = full_at, horizon_s, min_points
        self._hist: Dict[str, Deque[Tuple[float, float]]] = defaultdict(lambda: deque(maxlen=history))
        self._first_limit: Dict[Tuple[str, str], float] = {}  # (namespace, workload) -> first limit seen

    def _load(self) -> None:
        pass

    @staticmethod
    def _slope(points) -> float:
        """Least-squares slope (bytes per second) - the forecasting model."""
        n = len(points)
        mt = sum(t for t, _ in points) / n
        mu = sum(u for _, u in points) / n
        den = sum((t - mt) ** 2 for t, _ in points)
        return sum((t - mt) * (u - mu) for t, u in points) / den if den else 0.0

    def _detect(self, batch: StorageBatch) -> List[Signal]:
        out = []
        for s in batch.samples:
            if s.limit_bytes <= 0:
                continue  # no limit: "full" is not defined for this subject
            key = f"{s.namespace}/{s.name}"
            h = self._hist[key]
            if not h or s.timestamp > h[-1][0]:
                h.append((s.timestamp, s.used_bytes))
            ratio = s.used_bytes / s.limit_bytes
            slope = self._slope(h) if len(h) >= self.min_points else 0.0
            # Forecast only while it is STILL growing at the latest measurement: a one-time
            # burst that has stopped is not "full soon" (measured: it caused a rollback).
            growing_now = len(h) >= 2 and h[-1][1] > h[-2][1]
            eta = (s.limit_bytes - s.used_bytes) / slope if slope > 0 and growing_now else float("inf")
            # After the limit was raised (by Kavach or a person), the new pod fills its scratch space again for a
            # few minutes: only "nearly full" counts then, not the trend (found live, 2026-12-08: 60 -> 90Mi
            # for a pod that needs 75 MB, then a false "full soon" sent to a person while it refilled).
            raised = False
            if not s.is_node:
                first = self._first_limit.setdefault((s.namespace, s.workload or s.name), s.limit_bytes)
                raised = s.limit_bytes > first * 1.01
            soon = eta <= self.horizon_s and not raised
            label = "StorageNearlyFull" if ratio >= self.full_at else ("StorageFullSoon" if soon else None)
            if label:
                out.append(self._signal(s, label, ratio, eta, slope))
        return out

    def _signal(self, s: StorageSample, label: str, ratio: float, eta: float, slope: float) -> Signal:
        subject = Subject(SubjectKind.NODE, s.name) if s.is_node else Subject(SubjectKind.POD, s.name, s.namespace)
        return Signal(self.name, Domain.STORAGE, subject, min(1.0, ratio), True, label,
                      {"used_mib": round(s.used_bytes / 2**20, 1), "limit_mib": round(s.limit_bytes / 2**20, 1),
                       "used_ratio": round(ratio, 3), "minutes_to_full": None if eta == float("inf") else round(eta / 60, 1),
                       "growth_mib_per_min": round(slope * 60 / 2**20, 2), "workload": s.workload})


class ConnectivityDetector(Detector):
    name = "connectivity_baseline"
    domain = Domain.CONNECTIVITY
    consumes = ConnectivityBatch

    def __init__(self, repo, memory_ticks: int = 20, min_drops: int = 3):
        super().__init__(repo)
        self.memory_ticks, self.min_drops = memory_ticks, min_drops
        self._tick = 0
        self._last_ok: Dict[Tuple[str, int], int] = {}  # (client ip, dst port) -> tick it last worked

    def _load(self) -> None:
        pass

    def _detect(self, batch: ConnectivityBatch) -> List[Signal]:
        self._tick += 1
        for f in batch.flows:
            self._last_ok[(f.src_ip, int(f.dst_port))] = self._tick
        drops: Dict[Tuple[str, int], int] = defaultdict(int)
        targets: Dict[Tuple[str, int], set] = defaultdict(set)
        for (src, _sp, dst, dport, _proto), n in batch.dropped.items():
            drops[(src, int(dport))] += n
            targets[(src, int(dport))].add(dst)
        out = []
        for edge, n in drops.items():
            last = self._last_ok.get(edge)
            worked_recently = last is not None and self._tick - last <= self.memory_ticks
            if n >= self.min_drops and worked_recently:
                src, port = edge
                out.append(Signal(self.name, Domain.CONNECTIVITY, Subject(SubjectKind.IP, src), 1.0, True,
                                  "ConnectivityLoss",
                                  {"dst_port": port, "dropped": n, "dst_ips": sorted(targets[edge])[:5],
                                   "last_worked_ticks_ago": self._tick - last}))
        return out
