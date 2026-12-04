"""Service disruptions from Kubernetes events, pod logs and Service endpoints.

Goal 4 of the 2025 project: service disruptions seen in logs and events. Before this module,
events only helped explain an incident another detector had opened. These detectors open incidents
on their own, from facts Kubernetes reports exactly (rules, no labelled data needed) and from
baselines learned per pod while the cluster is healthy.

  k8s_events         Warning events of every object kind
                     * critical reasons: one NEW occurrence is enough (volume cannot mount, pod
                       sandbox / CNI failure, eviction, kernel OOM kill, Job failed, ReplicaSet or Job
                       cannot create pods (quota, admission), PVC cannot be provisioned, HPA cannot
                       read metrics, hooks failing)
                     * repeating reasons (BackOff, Unhealthy probe, Failed, FailedSync, ...): an alarm
                       when the event's own counter grows by >= `min_repeats` within `window_s`
  service_endpoints  a Service with a selector that had ready endpoints and now has none
  log_errors         error lines per pod and poll against the pod's own learned baseline
                     (median + z * MAD), plus fatal lines (panic, Traceback, FATAL, OOM)

Event and log text is written by applications, and so possibly by an attacker. It is passed on
as evidence["events"] / evidence["logs"], which the controller screens for prompt injection.
"""
from __future__ import annotations

import re
import statistics
import time
from collections import defaultdict, deque
from typing import Deque, Dict, List, Tuple

from kavach.detectors.base import Detector, EventBatch, LogBatch, ServiceBatch
from kavach.domain.models import Domain, Signal, Subject, SubjectKind

CRITICAL_REASONS = {
    "FailedMount": "a volume cannot be mounted (missing Secret/ConfigMap/PVC, or a storage error)",
    "FailedAttachVolume": "a volume cannot be attached to the node",
    "FailedCreatePodSandBox": "the pod's network sandbox cannot be created (CNI / node networking)",
    "NetworkNotReady": "the node's pod network is not ready",
    "Evicted": "the pod was evicted (node pressure)",
    "OOMKilling": "the kernel OOM killer stopped a process",
    "SystemOOM": "the node ran out of memory",
    "BackoffLimitExceeded": "a Job failed too many times",
    "DeadlineExceeded": "a Job ran past its deadline",
    "FailedCreate": "the controller cannot create pods (quota, admission webhook or invalid spec)",
    "ProvisioningFailed": "a PersistentVolumeClaim cannot be provisioned",
    "FailedGetResourceMetric": "the autoscaler cannot read metrics, so it cannot scale",
    "FailedComputeMetricsReplicas": "the autoscaler cannot compute replicas",
    "FailedPostStartHook": "a postStart hook fails",
    "FailedPreStopHook": "a preStop hook fails",
    "FailedKillPod": "a pod cannot be stopped",
}
REPEATING_REASONS = {
    "BackOff": "a container keeps restarting or an image keeps failing to pull",
    "Unhealthy": "a liveness/readiness/startup probe keeps failing (the pod gets no traffic or restarts)",
    "Failed": "a container or image operation keeps failing",
    "FailedSync": "the kubelet cannot sync the pod",
    "ProbeWarning": "a probe keeps warning",
    "DNSConfigForming": "the pod's DNS configuration is incomplete",
    "FailedScheduling": "the pod cannot be scheduled",
}


class EventStormDetector(Detector):
    name = "k8s_events"
    domain = Domain.SERVICE
    consumes = EventBatch

    def __init__(self, repo, min_repeats: int = 3, window_s: float = 300.0):
        super().__init__(repo)
        self.min_repeats, self.window_s = min_repeats, window_s
        self._seen_count: Dict[str, int] = {}  # event uid -> last counter seen
        self._growth: Dict[Tuple[str, str, str, str], Deque[Tuple[float, int]]] = defaultdict(deque)
        self._started = False

    def _load(self) -> None:
        pass

    def _detect(self, batch: EventBatch) -> List[Signal]:
        now = time.time()
        first = not self._started  # the first poll only learns counters: old events are history
        self._started = True
        alarms: Dict[Tuple[str, str, str], Dict] = {}
        for e in batch.events:
            if e.type != "Warning" or e.reason not in CRITICAL_REASONS and e.reason not in REPEATING_REASONS:
                continue
            key = e.uid or f"{e.namespace}/{e.kind}/{e.name}/{e.reason}"
            before = self._seen_count.get(key)
            self._seen_count[key] = e.count
            if first:
                continue
            new = e.count if before is None else max(0, e.count - before)
            if new == 0:
                continue
            obj = (e.namespace, e.kind, e.name)
            if e.reason in CRITICAL_REASONS:
                hit = alarms.setdefault(obj, {"reasons": {}, "texts": [], "workload": e.workload})
                hit["reasons"][e.reason] = hit["reasons"].get(e.reason, 0) + new
                hit["texts"].append(f"{e.reason}: {e.message}"[:400])
                continue
            g = self._growth[(e.namespace, e.kind, e.name, e.reason)]
            g.append((now, new))
            while g and now - g[0][0] > self.window_s:
                g.popleft()
            total = sum(n for _, n in g)
            if total >= self.min_repeats:
                hit = alarms.setdefault(obj, {"reasons": {}, "texts": [], "workload": e.workload})
                hit["reasons"][e.reason] = total
                hit["texts"].append(f"{e.reason} (x{total} in {int(self.window_s)} s): {e.message}"[:400])
        out = []
        for (ns, kind, name), hit in alarms.items():
            subject = (Subject(SubjectKind.POD, name, ns) if kind == "Pod"
                       else Subject(SubjectKind.WORKLOAD, hit["workload"] or name, ns))
            top = max(hit["reasons"], key=lambda r: (r in CRITICAL_REASONS, hit["reasons"][r]))
            out.append(Signal(self.name, Domain.SERVICE, subject, 1.0, True, f"Event:{top}", {
                "object": f"{kind}/{name}", "reasons": hit["reasons"], "workload": hit["workload"],
                "meaning": CRITICAL_REASONS.get(top) or REPEATING_REASONS.get(top, ""),
                "events": hit["texts"][-5:]}))
        return out


class ServiceEndpointsDetector(Detector):
    name = "service_endpoints"
    domain = Domain.SERVICE
    consumes = ServiceBatch

    def __init__(self, repo):
        super().__init__(repo)
        self._had_ready: Dict[Tuple[str, str], int] = {}  # service -> most ready endpoints seen

    def _load(self) -> None:
        pass

    def _detect(self, batch: ServiceBatch) -> List[Signal]:
        out = []
        for s in batch.services:
            key = (s.namespace, s.name)
            best = self._had_ready.get(key, 0)
            if s.ready > best:
                self._had_ready[key] = s.ready
            if not s.has_selector or best == 0 or s.ready > 0:
                continue  # never served (nothing to lose yet), or still serving
            out.append(Signal(self.name, Domain.SERVICE, Subject(SubjectKind.WORKLOAD, s.name, s.namespace), 1.0, True,
                              "NoReadyEndpoints",
                              {"service": f"{s.namespace}/{s.name}", "ready": s.ready, "not_ready": s.not_ready,
                               "ready_before": best,
                               "meaning": "every request to this Service fails: none of its pods is ready"}))
        return out


ERROR_LINE = re.compile(r'\b(ERROR|ERR|CRITICAL|SEVERE)\b|level=(error|fatal)|"(level|severity)"\s*:\s*"(error|fatal|critical)"'
                        r'|\bException\b|\bfailed to\b|" 5\d\d \d', re.I)
FATAL_LINE = re.compile(r"\bpanic:|\bFATAL\b|Traceback \(most recent call last\)|OutOfMemoryError|segmentation fault"
                        r"|SIGSEGV|\bout of memory\b", re.I)


def count_errors(lines) -> Tuple[int, int, List[str]]:
    """-> (error lines, fatal lines, up to 3 examples). Shared by the live source and the tests."""
    errors = fatal = 0
    examples: List[str] = []
    for line in lines:
        f = bool(FATAL_LINE.search(line))
        e = f or bool(ERROR_LINE.search(line))
        fatal += f
        errors += e
        if e and len(examples) < 3:
            examples.append(line[:300])
    return errors, fatal, examples


class LogErrorBurstDetector(Detector):
    name = "log_errors"
    domain = Domain.SERVICE
    consumes = LogBatch

    def __init__(self, repo, learn_polls: int = 6, z: float = 6.0, min_errors: int = 10, min_fatal: int = 2,
                 history: int = 40):
        super().__init__(repo)
        self.learn_polls, self.z, self.min_errors, self.min_fatal = learn_polls, z, min_errors, min_fatal
        self._hist: Dict[Tuple[str, str], Deque[int]] = defaultdict(lambda: deque(maxlen=history))

    def _load(self) -> None:
        pass

    def _detect(self, batch: LogBatch) -> List[Signal]:
        out = []
        for s in batch.logs:
            # per workload, not per pod: a restarted pod gets a new name but the same normal error rate
            h = self._hist[(s.namespace, s.workload or s.pod)]
            learned = len(h) >= self.learn_polls
            med = statistics.median(h) if h else 0.0
            mad = statistics.median([abs(x - med) for x in h]) if h else 0.0
            limit = med + self.z * max(mad, 1.0)
            burst = learned and s.errors >= max(self.min_errors, limit)
            fatal = s.fatal >= self.min_fatal
            if burst or fatal:
                out.append(Signal(self.name, Domain.SERVICE, Subject(SubjectKind.POD, s.pod, s.namespace), 1.0, True,
                                  "LogFatal" if fatal else "LogErrorBurst",
                                  {"errors": s.errors, "fatal": s.fatal, "lines": s.lines, "usual_errors": round(med, 1),
                                   "limit": round(limit, 1), "logs": list(s.examples),
                                   "meaning": ("the application logs fatal errors" if fatal else
                                               f"{s.errors} error lines where {med:.0f} is usual")}))
            if not (burst or fatal):
                h.append(s.errors)  # learn only from normal polls, so a long outage does not become normal
        return out
