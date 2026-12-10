"""AI inference workloads (vLLM and compatible servers): the signals CPU, memory and restarts miss.

When an LLM server's KV cache fills up, it preempts running requests and latency jumps; the earliest warning is the
preemption counter, then the waiting queue. Kavach scrapes the server's Prometheus metrics (and reads its logs):

  KVCacheSaturated   KV-cache use >= `kv_full` on two reads in a row: new requests will push old ones out
  Preempting         the preemption counter grew since the last read: requests are being evicted and recomputed
  QueueBacklog       waiting requests >= `min_queue` and >= 2x the running ones, and still growing
  GPUOutOfMemory     GPU memory >= 97 % (DCGM), or "CUDA out of memory" in the server's log
  ModelLoadFailure   the server's log says the model failed to load

Fix: more replicas (scale_deployment) for a backlog or a full cache; anything else goes to a person.
"""
from __future__ import annotations

import logging
import re
import urllib.request
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Sequence

from kavach.adapters.httpjson import check_url
from kavach.detectors.base import Detector
from kavach.domain.models import Domain, Signal, Subject, SubjectKind

log = logging.getLogger(__name__)

METRICS = {  # our name -> metric names used by servers (vLLM v0 and v1 names)
    "waiting": ("vllm:num_requests_waiting",),
    "running": ("vllm:num_requests_running",),
    "kv_cache": ("vllm:gpu_cache_usage_perc", "vllm:kv_cache_usage_perc"),
    "preemptions": ("vllm:num_preemptions_total", "vllm:num_preemptions"),
    "gpu_mem_used": ("DCGM_FI_DEV_FB_USED",),
    "gpu_mem_free": ("DCGM_FI_DEV_FB_FREE",),
}
OOM = re.compile(r"CUDA out of memory|OutOfMemoryError|torch\.OutOfMemoryError", re.I)
LOAD_FAIL = re.compile(r"(failed|error)( while)? (to )?load(ing)? (the )?model|model .* (could not|cannot) be loaded", re.I)


@dataclass(frozen=True)
class InferenceSample:
    namespace: str
    workload: str
    metrics: dict[str, float]
    log_lines: Sequence[str] = field(default_factory=tuple)


@dataclass(frozen=True)
class InferenceBatch:
    samples: Sequence[InferenceSample]


def parse_prometheus(text: str) -> dict[str, float]:
    """Sum of every series of each metric we know (labels dropped)."""
    out: dict[str, float] = {}
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^([a-zA-Z_:][\w:]*)(?:\{[^}]*\})?\s+([-+0-9.eE]+|NaN)", line)
        if not m or m.group(2) == "NaN":
            continue
        for ours, names in METRICS.items():
            if m.group(1) in names:
                out[ours] = out.get(ours, 0.0) + float(m.group(2))
    return out


class InferenceMetricsSource:
    """Scrapes each target's /metrics. targets: [{"namespace", "workload", "url"}]."""

    def __init__(self, targets: list[dict[str, str]], logs=None, timeout: float = 5.0):
        self.targets, self.logs, self.timeout = targets, logs, timeout

    def poll(self) -> list[InferenceSample]:
        out = []
        for t in self.targets:
            try:
                with urllib.request.urlopen(check_url(t["url"]), timeout=self.timeout) as r:  # noqa: S310  (checked)
                    metrics = parse_prometheus(r.read().decode("utf-8", "replace"))
            except Exception:
                log.debug("ignored a failed best-effort step", exc_info=True)
                continue
            lines = self.logs(t) if callable(self.logs) else ()
            out.append(InferenceSample(t["namespace"], t["workload"], metrics, tuple(lines or ())))
        return out


class InferenceHealthDetector(Detector):
    name = "inference_health"
    domain = Domain.RESOURCE
    consumes = InferenceBatch

    def __init__(self, repo=None, kv_full: float = 0.9, min_queue: int = 5, rising_polls: int = 3):
        super().__init__(repo)
        self.kv_full, self.min_queue, self.rising_polls = kv_full, min_queue, rising_polls
        self._hist: dict[str, deque[dict[str, float]]] = defaultdict(lambda: deque(maxlen=6))

    def _load(self) -> None:
        pass

    def _detect(self, batch: InferenceBatch) -> list[Signal]:
        out = []
        for s in batch.samples:
            key = f"{s.namespace}/{s.workload}"
            h = self._hist[key]
            prev = h[-1] if h else None
            h.append(dict(s.metrics))
            m = s.metrics
            labels = []
            if prev is not None and m.get("kv_cache", 0) >= self.kv_full and prev.get("kv_cache", 0) >= self.kv_full:
                labels.append(("KVCacheSaturated", f"KV cache {m['kv_cache']:.0%} full on two reads"))
            if prev is not None and m.get("preemptions", 0) > prev.get("preemptions", 0):
                labels.append(("Preempting", f"{m['preemptions'] - prev.get('preemptions', 0):g} requests preempted since the last read"))
            waits = [x.get("waiting", 0) for x in list(h)[-self.rising_polls:]]
            if (len(waits) == self.rising_polls and waits[-1] >= self.min_queue and waits[-1] >= 2 * m.get("running", 0)
                    and all(b > a for a, b in zip(waits, waits[1:]))):
                labels.append(("QueueBacklog", f"{waits[-1]:g} requests waiting, {m.get('running', 0):g} running, rising"))
            used, free = m.get("gpu_mem_used"), m.get("gpu_mem_free")
            if (used and free is not None and used / (used + free) >= 0.97) or any(OOM.search(x) for x in s.log_lines):
                labels.append(("GPUOutOfMemory", "GPU memory exhausted"))
            if any(LOAD_FAIL.search(x) for x in s.log_lines):
                labels.append(("ModelLoadFailure", "the model failed to load"))
            for label, meaning in labels:
                out.append(Signal(self.name, Domain.RESOURCE, Subject(SubjectKind.WORKLOAD, s.workload, s.namespace), 1.0,
                                  True, label, {"workload": s.workload, "meaning": meaning,
                                                **{k: round(v, 3) for k, v in m.items()}}))
        return out
