"""Workload detectors: pod failure (LSTM) and resource anomalies (CPU, memory)."""
from __future__ import annotations

import dataclasses
from collections import defaultdict, deque
from typing import Deque, Dict, List


from kavach.detectors import features as F
from kavach.detectors.base import Detector, PodBatch, ResourceBatch
from kavach.domain.models import Domain, ResourceSample, Signal, Subject, SubjectKind


HEALTHY_STATUSES = ("Running", "Succeeded")


class PodFailureDetector(Detector):
    """Legacy LSTM architecture (LSTM64 -> LSTM32 -> Dense16 -> sigmoid), retrained
    on non-leaky features; the original weights' feature pipeline was lost.

    The model reads the pod's LIFETIME restart count, so a healthy pod that was
    restarted by a node or cluster reboot keeps a high score forever (found live:
    after a minikube restart it asked to restart a healthy 'cart'). The score is
    kept, but the signal is marked active only when the pod is failing NOW: it is
    not Running, or its restart count went up within the last `recent_samples`
    observations. Site calibration keeps that mark (Signal.evidence["active"])."""

    name = "pod_failure_lstm"
    domain = Domain.POD_HEALTH
    consumes = PodBatch
    artefact = "pod_failure_lstm"

    def __init__(self, repo, recent_samples: int = 20):
        super().__init__(repo)
        self.recent_samples = recent_samples
        self._restarts: Dict[str, Deque[int]] = defaultdict(lambda: deque(maxlen=recent_samples + 1))

    def _active(self, key: str, status: str, restarts: int) -> bool:
        seen = self._restarts[key]
        seen.append(restarts)
        growing = len(seen) >= 2 and seen[-1] > seen[0]
        return status not in HEALTHY_STATUSES or growing

    runtime = ""  # "onnx" or "tensorflow", set on load

    def _load(self) -> None:
        import joblib

        from kavach.detectors import onnx_runtime

        spec = self.repo.spec(self.artefact)
        onnx = onnx_runtime.load(self.repo, self.artefact)
        if onnx is not None:
            self._predict, self.runtime = onnx.predict, "onnx"
        else:
            from kavach.detectors.keras_compat import load_keras as load_model  # Windows-saved files on Linux

            model = load_model(self.repo.path(self.artefact, "model"))
            self._predict, self.runtime = (lambda X: model.predict(X, verbose=0).ravel()), "tensorflow"
        self._scaler = joblib.load(self.repo.path(self.artefact, "scaler"))
        self._features = list(spec.features)
        self._threshold = spec.threshold

    def _detect(self, batch: PodBatch) -> List[Signal]:
        df = F.pods_to_frame(batch.pods)
        X = self._scaler.transform(df[self._features].to_numpy(dtype="float32")).reshape(len(df), 1, len(self._features))
        p = self._predict(X)
        out = []
        for row, score in zip(df.itertuples(index=False), p):
            active = self._active(f"{row.namespace}/{row.pod_name}", str(row.status), int(row.restarts))
            out.append(Signal(
                detector=self.name,
                domain=Domain.POD_HEALTH,
                subject=Subject(SubjectKind.POD, row.pod_name, row.namespace),
                score=float(score),
                is_anomaly=bool(score > self._threshold) and active,
                label="PodFailureRisk",
                evidence={"restarts": int(row.restarts), "status": row.status, "workload": row.workload,
                          "events": list(row.events), "active": active},
            ))
        return out


class PodStatusRuleDetector(Detector):
    """Fast, high-precision companion to the pod LSTM: Kubernetes itself reports
    the failure. Measured live: the LSTM needs >= 6 restarts (score 0.007 at 5,
    0.12 at 6, 0.78 at 7), which takes ~5 min of back-off; this rule fires at
    `min_restarts`. The LSTM still votes and raises confidence when it agrees."""

    name = "pod_status_rules"
    domain = Domain.POD_HEALTH
    consumes = PodBatch
    FAILING = ("CrashLoopBackOff", "OOMKilled", "Error", "CreateContainerError")
    # Stuck before the app ever runs: no restarts happen, so the LSTM (a restart
    # counter in practice) can never see these. Measured in fault injection.
    STUCK = ("ImagePullBackOff", "ErrImagePull", "InvalidImageName", "CreateContainerConfigError")
    UNSCHEDULABLE_AFTER_S = 60

    def __init__(self, repo, min_restarts: int = 3):
        super().__init__(repo)
        self.min_restarts = min_restarts

    def _load(self) -> None:  # rule: no artefact
        pass

    def _detect(self, batch: PodBatch) -> List[Signal]:
        out: List[Signal] = []
        for p in batch.pods:
            label = p.status
            if p.status == "Pending" and not p.node and p.uptime_seconds >= self.UNSCHEDULABLE_AFTER_S:
                label = "Unschedulable"
            failing = ((p.status in self.FAILING and p.restarts >= self.min_restarts)
                       or p.status in self.STUCK or label == "Unschedulable")
            if failing:
                out.append(Signal(self.name, Domain.POD_HEALTH, Subject(SubjectKind.POD, p.pod, p.namespace),
                                  min(1.0, 0.5 + p.restarts / 20), True, label,
                                  {"restarts": p.restarts, "status": p.status, "workload": p.workload,
                                   "events": list(p.events)}))
        return out


class ResourceAnomalyDetector(Detector):
    """Legacy resource model: gradient boosting over usage vs. the pod's own
    recent history. One model per target (cpu, memory). Stateful: keeps the
    last few samples per pod to build the rolling features."""

    name = "resource_anomaly"
    domain = Domain.RESOURCE
    consumes = ResourceBatch
    TARGETS = ("cpu_anomaly", "memory_anomaly")

    def __init__(self, repo, history: int = F.RESOURCE_WINDOW + 1):
        super().__init__(repo)
        self._history: Dict[str, Deque[ResourceSample]] = defaultdict(lambda: deque(maxlen=history))

    def _load(self) -> None:
        import joblib

        self._models = {t: joblib.load(self.repo.path(f"resource_{t}", "model")) for t in self.TARGETS}
        self._thresholds = {t: self.repo.spec(f"resource_{t}").threshold for t in self.TARGETS}
        self._scale_to = dict(self.repo.spec("resource_cpu_anomaly").options.get("rescale_to", {}))

    def _rescaled(self, s: ResourceSample) -> ResourceSample:
        """Map a pod onto the training scale, keeping its ratios (usage/limit,
        request/limit). Measured: the models fire on 0.5-4 core / 256-8192 MiB
        pods but not on the same ratios at 0.05 core / 64 MiB; rescaled, a CPU
        hog scores 0.82 (raw 0.10) and memory at 75% of limit 0.52 (raw 0.24),
        while healthy pods are unchanged."""
        cpu_t, mem_t = self._scale_to.get("cpu_limit"), self._scale_to.get("memory_limit")
        fc = cpu_t / s.cpu_limit if cpu_t and s.cpu_limit > 0 else 1.0
        fm = mem_t / s.memory_limit if mem_t and s.memory_limit > 0 else 1.0
        return dataclasses.replace(
            s, cpu_request=s.cpu_request * fc, cpu_limit=s.cpu_limit * fc, cpu_usage=s.cpu_usage * fc,
            memory_request=s.memory_request * fm, memory_limit=s.memory_limit * fm, memory_usage=s.memory_usage * fm)

    def _detect(self, batch: ResourceBatch) -> List[Signal]:
        latest: Dict[str, ResourceSample] = {}
        for s in sorted(batch.samples, key=lambda s: s.timestamp):
            key = f"{s.namespace}/{s.pod}"
            s = self._rescaled(s)
            self._history[key].append(s)
            latest[key] = s
        rows = [x for key in latest for x in self._history[key]]
        feats = F.resource_features(F.resources_to_frame(rows), group_by=("namespace", "pod_name"))
        current = feats.groupby(["namespace", "pod_name"], sort=False).tail(1)
        current = current.dropna(subset=list(F.RESOURCE_FEATURES))  # need >= 2 samples of history
        if current.empty:
            return []
        X = current[list(F.RESOURCE_FEATURES)]
        out: List[Signal] = []
        for target in self.TARGETS:
            p = self._models[target].predict_proba(X)[:, 1]
            for row, score in zip(current.itertuples(index=False), p):
                out.append(
                    Signal(
                        detector=f"{self.name}:{target.split('_')[0]}",
                        domain=Domain.RESOURCE,
                        subject=Subject(SubjectKind.POD, row.pod_name, row.namespace),
                        score=float(score),
                        is_anomaly=bool(score > self._thresholds[target]),
                        label=target,
                        evidence={
                            "cpu_usage": float(row.cpu_usage), "cpu_limit": float(row.cpu_limit),
                            "memory_usage": float(row.memory_usage), "memory_limit": float(row.memory_limit),
                            "workload": row.workload,
                        },
                    )
                )
        return out
