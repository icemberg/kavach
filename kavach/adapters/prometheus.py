"""Resource usage from Prometheus instead of metrics-server and the kubelet summary.

PrometheusResourceSource produces the same ResourceSample as KubernetesResourceSource, in the same
units (CPU cores, memory MiB), from instant queries to the Prometheus HTTP API (/api/v1/query):

  cpu_usage       rate(container_cpu_usage_seconds_total[rate_window])   cAdvisor (kubelet)
  memory_usage    container_memory_working_set_bytes                     cAdvisor
  memory_rss      container_memory_rss  (-1 when the series is missing)  cAdvisor
  requests/limits kube_pod_container_resource_requests / _limits         kube-state-metrics
  restart_count   kube_pod_container_status_restarts_total               kube-state-metrics
  workload        kube_pod_owner                                         kube-state-metrics

Without kube-state-metrics (no kube_pod_info series for the watched namespaces), requests, limits,
restarts and the workload are read from the Kubernetes API, exactly like KubernetesResourceSource.

Rules kept from KubernetesResourceSource: a pod without usage numbers yet is skipped (no zeros reported
as real usage); per-container values are summed per pod. Container-level series only (container!="",
container!="POD"): the pod cgroup and the pause container would count twice. Duplicate series of one
container (two scrape jobs, a restarted container's old cgroup) are folded with max before the sum.
NaN and infinite samples count as missing.

Failure contract (Controller._poll): if Prometheus cannot be reached or rejects the usage queries,
poll() raises; the controller records a `source_error` and uses no resource data this tick. The
optional queries (RSS, kube-state-metrics) degrade instead: RSS becomes -1, and without
kube-state-metrics the Kubernetes API is used.
"""
from __future__ import annotations

import math
import re
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from kavach.adapters._http import HttpSourceError, JsonHttpClient
from kavach.domain.models import ResourceSample
from kavach.ports import ResourceSource

# Namespace names are DNS-1123 labels. They go into a PromQL regex, so anything else is refused.
NAMESPACE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
DURATION = re.compile(r"^[0-9]+(ms|s|m|h)$")
MIB = float(2**20)

PodKey = Tuple[str, str]


class PrometheusError(HttpSourceError):
    """Prometheus answered, but with status "error" or a result that is not an instant vector."""


def _finite(v: Any) -> Optional[float]:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if math.isfinite(f) else None


def _owner_workload(kind: str, name: str, pod: str) -> str:
    """Same rule as k8s_sources._workload: ReplicaSet 'web-7d9f8' -> 'web'; no owner -> the pod name."""
    if not name or name == "<none>" or not kind or kind == "<none>":
        return pod
    return name.rsplit("-", 1)[0] if kind == "ReplicaSet" else name


class PrometheusResourceSource(ResourceSource):
    def __init__(self, namespaces: Sequence[str], base_url: str, *, rate_window: str = "2m",
                 timeout: float = 10.0, bearer_token: Optional[str] = None, bearer_token_file: Optional[str] = None,
                 ca_file: Optional[str] = None, insecure_skip_verify: bool = False,
                 headers: Optional[Dict[str, str]] = None, in_cluster: bool = False, kube=None,
                 client: Optional[JsonHttpClient] = None):
        """`base_url`: e.g. http://prometheus-server.monitoring.svc:80 or https://thanos-query:9090/prefix.
        `rate_window`: the CPU rate range; at least 4 scrape intervals. `kube`: an object with
        `pods(namespace)` (k8s_sources._KubeReader); created lazily, only when kube-state-metrics is absent."""
        bad = [n for n in namespaces if not NAMESPACE.match(n)]
        if bad:
            raise ValueError(f"not a Kubernetes namespace name: {bad}")
        if not DURATION.match(rate_window):
            raise ValueError(f"rate_window must look like 2m / 90s, got {rate_window!r}")
        self.namespaces = list(namespaces)
        self.rate_window = rate_window
        self.in_cluster = in_cluster
        self._kube = kube
        self.http = client or JsonHttpClient(base_url, timeout=timeout, bearer_token=bearer_token,
                                             bearer_token_file=bearer_token_file, ca_file=ca_file,
                                             insecure_skip_verify=insecure_skip_verify, headers=headers)
        self.last_mode = ""  # "kube-state-metrics" | "kubernetes-api": where requests/limits came from
        self.last_warnings: List[str] = []  # optional queries that failed this poll

    # ------------------------------------------------------------ queries
    def _sel(self, extra: str = "") -> str:
        ns = "|".join(self.namespaces)
        return "{" + f'namespace=~"{ns}"' + (f",{extra}" if extra else "") + "}"

    def _container_sum(self, expr: str) -> str:
        return f"sum by (namespace, pod) (max by (namespace, pod, container) ({expr}))"

    def queries(self) -> Dict[str, str]:
        c = self._sel('container!="",container!="POD"')
        res = self._sel('resource=~"cpu|memory"')
        return {
            "cpu": self._container_sum(f"rate(container_cpu_usage_seconds_total{c}[{self.rate_window}])"),
            "memory": self._container_sum(f"container_memory_working_set_bytes{c}"),
            "rss": self._container_sum(f"container_memory_rss{c}"),
            "info": f"count by (namespace, pod) (kube_pod_info{self._sel()})",
            "limits": ("sum by (namespace, pod, resource) (max by (namespace, pod, container, resource) "
                       f"(kube_pod_container_resource_limits{res}))"),
            "requests": ("sum by (namespace, pod, resource) (max by (namespace, pod, container, resource) "
                         f"(kube_pod_container_resource_requests{res}))"),
            "restarts": self._container_sum(f"kube_pod_container_status_restarts_total{self._sel()}"),
            "owners": f"max by (namespace, pod, owner_kind, owner_name) (kube_pod_owner{self._sel()})",
        }

    def _query(self, promql: str, at: float) -> List[Dict[str, Any]]:
        doc = self.http.post_form("/api/v1/query", {"query": promql, "time": f"{at:.3f}"})
        if doc.get("status") != "success":
            raise PrometheusError(f"prometheus: {doc.get('errorType', '')} {str(doc.get('error', ''))[:200]}".strip())
        data = doc.get("data") or {}
        if data.get("resultType") != "vector":
            raise PrometheusError(f"prometheus: expected an instant vector, got {data.get('resultType')!r}")
        return [r for r in data.get("result") or [] if isinstance(r, dict)]

    def _vector(self, promql: str, at: float, *labels: str) -> Dict[Tuple[str, ...], float]:
        """-> {(namespace, pod, *labels): value}; NaN/Inf samples and series without the labels are left out."""
        out: Dict[Tuple[str, ...], float] = {}
        for r in self._query(promql, at):
            m, value = r.get("metric") or {}, r.get("value") or [None, None]
            v = _finite(value[1] if len(value) > 1 else None)
            key = tuple(m.get(k, "") for k in ("namespace", "pod") + labels)
            if v is None or not key[0] or not key[1]:
                continue
            out[key] = v
        return out

    def _optional(self, name: str, promql: str, at: float, *labels: str) -> Optional[Dict[Tuple[str, ...], float]]:
        try:
            return self._vector(promql, at, *labels)
        except HttpSourceError as e:
            self.last_warnings.append(f"{name}: {str(e)[:200]}")
            return None

    # --------------------------------------------------------------- poll
    def poll(self) -> List[ResourceSample]:
        if not self.namespaces:
            return []
        now = time.time()
        self.last_warnings = []
        q = self.queries()
        cpu = self._vector(q["cpu"], now)  # these two raise: without usage there is nothing to report
        mem = self._vector(q["memory"], now)
        usage = {k: (cpu[k], mem[k] / MIB) for k in cpu.keys() & mem.keys()}
        rss = self._optional("rss", q["rss"], now) or {}
        info = self._optional("kube-state-metrics", q["info"], now)
        if info:
            self.last_mode = "kube-state-metrics"
            out = self._from_ksm(q, now, usage, rss, set(info))
        else:
            self.last_mode = "kubernetes-api"
            out = self._from_api(now, usage, rss)
        return sorted(out, key=lambda s: (s.namespace, s.pod))

    def _from_ksm(self, q: Dict[str, str], now: float, usage, rss, known) -> List[ResourceSample]:
        lim = self._optional("limits", q["limits"], now, "resource") or {}
        req = self._optional("requests", q["requests"], now, "resource") or {}
        restarts = self._optional("restarts", q["restarts"], now) or {}
        owners: Dict[PodKey, Tuple[str, str]] = {}
        for ns, pod, kind, name in sorted(self._optional("owners", q["owners"], now, "owner_kind", "owner_name") or {}):
            owners.setdefault((ns, pod), (kind, name))  # first owner, like k8s_sources._workload
        out = []
        for (ns, pod), (cpu, mem) in usage.items():
            if (ns, pod) not in known:
                continue  # kube-state-metrics has not seen the pod yet: its limits are unknown, not zero
            kind, name = owners.get((ns, pod), ("", ""))
            out.append(ResourceSample(
                namespace=ns, pod=pod,
                cpu_request=req.get((ns, pod, "cpu"), 0.0), cpu_limit=lim.get((ns, pod, "cpu"), 0.0),
                memory_request=req.get((ns, pod, "memory"), 0.0) / MIB,
                memory_limit=lim.get((ns, pod, "memory"), 0.0) / MIB,
                cpu_usage=cpu, memory_usage=mem, restart_count=int(restarts.get((ns, pod), 0)),
                timestamp=now, workload=_owner_workload(kind, name, pod),
                memory_rss=rss[(ns, pod)] / MIB if (ns, pod) in rss else -1.0,
            ))
        return out

    def _kube_reader(self):
        if self._kube is None:
            from kavach.adapters.k8s_sources import _KubeReader

            self._kube = _KubeReader(self.namespaces, self.in_cluster)
        return self._kube

    def _from_api(self, now: float, usage, rss) -> List[ResourceSample]:
        from kavach.adapters.k8s_sources import _status_and_termination, _workload, cpu_cores, memory_mib

        kube = self._kube_reader()
        out = []
        for ns in self.namespaces:
            for pod in kube.pods(ns):
                name = pod.metadata.name
                if (ns, name) not in usage:
                    continue  # no metrics yet: skip rather than report zeros as real usage
                req = [c.resources.requests or {} for c in pod.spec.containers]
                lim = [c.resources.limits or {} for c in pod.spec.containers]
                _, restarts, _ = _status_and_termination(pod)
                cpu, mem = usage[(ns, name)]
                out.append(ResourceSample(
                    namespace=ns, pod=name,
                    cpu_request=sum(cpu_cores(r.get("cpu")) for r in req), cpu_limit=sum(cpu_cores(l.get("cpu")) for l in lim),
                    memory_request=sum(memory_mib(r.get("memory")) for r in req),
                    memory_limit=sum(memory_mib(l.get("memory")) for l in lim),
                    cpu_usage=cpu, memory_usage=mem, restart_count=restarts, timestamp=now,
                    workload=_workload(pod), memory_rss=rss[(ns, name)] / MIB if (ns, name) in rss else -1.0,
                ))
        return out
