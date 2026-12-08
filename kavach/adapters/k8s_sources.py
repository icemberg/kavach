"""Live sources from a Kubernetes cluster.

KubernetesPodSource      pod status, restarts, uptime + usage (metrics-server)
                         + recent Warning events / last termination text
KubernetesResourceSource requests/limits + usage, in the resource model's
                         training units (CPU cores, memory MiB)

Both read the API once per tick per namespace (no per-pod calls).
"""
from __future__ import annotations

import re

import time
from collections import defaultdict
from datetime import timezone
from typing import Dict, List, Optional, Sequence, Tuple

from kavach.domain.models import EventSample, LogSample, NodeSample, PodSample, ResourceSample, ServiceSample, StorageSample
from kavach.ports import EventSource, LogSource, NodeSource, PodSource, ResourceSource, ServiceSource, StorageSource

_MEM = {"Ki": 1 / 1024, "Mi": 1.0, "Gi": 1024.0, "Ti": 1024.0 ** 2, "K": 1e3 / 2**20, "M": 1e6 / 2**20, "G": 1e9 / 2**20}


def cpu_cores(q: Optional[str]) -> float:
    if not q:
        return 0.0
    q = str(q)
    if q.endswith("n"):
        return float(q[:-1]) / 1e9
    if q.endswith("u"):
        return float(q[:-1]) / 1e6
    if q.endswith("m"):
        return float(q[:-1]) / 1e3
    return float(q)


def memory_mib(q: Optional[str]) -> float:
    if not q:
        return 0.0
    q = str(q)
    for suffix in sorted(_MEM, key=len, reverse=True):
        if q.endswith(suffix):
            return float(q[: -len(suffix)]) * _MEM[suffix]
    return float(q) / 2**20  # plain bytes


def pod_usage(custom, ns: str) -> Dict[str, Tuple[float, float]]:
    """pod -> (cpu cores, memory MiB) summed over containers; {} if metrics-server is absent."""
    try:
        items = custom.list_namespaced_custom_object("metrics.k8s.io", "v1beta1", ns, "pods")["items"]
    except Exception:  # noqa: BLE001 - metrics-server not installed / not ready yet
        return {}
    return {
        it["metadata"]["name"]: (
            sum(cpu_cores(c["usage"].get("cpu")) for c in it["containers"]),
            sum(memory_mib(c["usage"].get("memory")) for c in it["containers"]),
        )
        for it in items
    }


def warning_event_texts(events, cutoff: float) -> Dict[str, List[str]]:
    """pod -> Warning event texts newer than `cutoff` (free text: SIE extract reads these)."""
    out: Dict[str, List[str]] = defaultdict(list)
    for ev in events:
        if ev.type != "Warning" or ev.involved_object.kind != "Pod":
            continue
        ts = ev.last_timestamp or ev.event_time or ev.first_timestamp
        if ts is not None and ts.timestamp() < cutoff:
            continue
        out[ev.involved_object.name].append(f"{ev.reason}: {ev.message}")
    return out


class _KubeReader:
    """Shared API access (DRY for both sources)."""

    def __init__(self, namespaces: Sequence[str], in_cluster: bool = False, event_window_s: float = 300):
        from kubernetes import client, config

        (config.load_incluster_config if in_cluster else config.load_kube_config)()
        self.core = client.CoreV1Api()
        self.custom = client.CustomObjectsApi()
        self.namespaces = list(namespaces)
        self.event_window_s = event_window_s

    def pods(self, ns: str):
        return self.core.list_namespaced_pod(ns).items

    def events(self, ns: str):
        return self.core.list_namespaced_event(ns).items

    def usage(self, ns: str) -> Dict[str, Tuple[float, float]]:
        """pod -> (cpu cores, memory MiB) summed over containers; {} if metrics-server is absent."""
        return pod_usage(self.custom, ns)

    def warning_events(self, ns: str) -> Dict[str, List[str]]:
        """pod -> recent Warning event texts (free text: SIE extract reads these)."""
        cutoff = time.time() - self.event_window_s
        return warning_event_texts(self.events(ns), cutoff)


_DEPLOYMENT_POD = re.compile(r"^(?P<deployment>[a-z0-9]([-a-z0-9]*[a-z0-9])?)-[a-z0-9]{6,10}-[a-z0-9]{5}$")


def _deployment_of_pod_name(name: str) -> str:
    """'leaky-fb566b595-ntxg8' -> 'leaky' (Deployment pods are named <deployment>-<replicaset hash>-<5>)."""
    m = _DEPLOYMENT_POD.match(name)
    return m.group("deployment") if m else ""


def _workload(pod) -> str:
    owners = pod.metadata.owner_references or []
    if owners and owners[0].kind == "ReplicaSet":
        return owners[0].name.rsplit("-", 1)[0]
    return owners[0].name if owners else pod.metadata.name


def _status_and_termination(pod) -> Tuple[str, int, List[str]]:
    statuses = pod.status.container_statuses or []
    restarts = sum(s.restart_count for s in statuses)
    status, texts = pod.status.phase or "Unknown", []
    for s in statuses:
        if s.state and s.state.waiting and s.state.waiting.reason:
            status = s.state.waiting.reason  # e.g. CrashLoopBackOff, ImagePullBackOff
        last = s.last_state.terminated if s.last_state else None
        if last is not None:
            texts.append(f"container {s.name} terminated, failure reason {last.reason}, exit code {last.exit_code}"
                         + (f", message {last.message}" if last.message else ""))
    return status, restarts, texts


def pod_samples(ns: str, pods, usage: Dict[str, Tuple[float, float]], events: Dict[str, List[str]],
                now: float) -> List[PodSample]:
    """PodSamples of one namespace from pod objects, metrics and Warning texts (shared with the watch cache)."""
    out: List[PodSample] = []
    for pod in pods:
        name = pod.metadata.name
        status, restarts, termination = _status_and_termination(pod)
        started = pod.status.start_time or pod.metadata.creation_timestamp
        cpu, mem = usage.get(name, (0.0, 0.0))
        out.append(PodSample(
            namespace=ns, pod=name, node=pod.spec.node_name or "", status=status, restarts=restarts,
            uptime_seconds=(now - started.timestamp()) if started else 0.0,
            container_count=len(pod.spec.containers), cpu_cores=cpu, memory_mb=mem, timestamp=now,
            workload=_workload(pod), events=tuple(termination + events.get(name, [])[-5:]),
        ))
    return out


class KubernetesPodSource(PodSource):
    def __init__(self, namespaces: Sequence[str], in_cluster: bool = False):
        self.k = _KubeReader(namespaces, in_cluster)

    def poll(self) -> List[PodSample]:
        now = time.time()
        out: List[PodSample] = []
        for ns in self.k.namespaces:
            usage, events = self.k.usage(ns), self.k.warning_events(ns)
            out += pod_samples(ns, self.k.pods(ns), usage, events, now)
        return out


class KubernetesResourceSource(ResourceSource):
    def __init__(self, namespaces: Sequence[str], in_cluster: bool = False):
        self.k = _KubeReader(namespaces, in_cluster)

    def _rss(self) -> Tuple[Dict[Tuple[str, str], float], Dict[Tuple[str, str], float]]:
        """(namespace, pod) -> anonymous memory in MiB, and -> the kubelet's pod working set in MiB (-2: no stats
        yet), from the kubelet summary; empty if it cannot be read."""
        import json as _json

        out: Dict[Tuple[str, str], float] = {}
        ws: Dict[Tuple[str, str], float] = {}
        try:
            for node in self.k.core.list_node().items:
                resp = self.k.core.connect_get_node_proxy_with_path(node.metadata.name, "stats/summary",
                                                                    _preload_content=False)
                for p in _json.loads(resp.data).get("pods", []):
                    key = (p["podRef"]["namespace"], p["podRef"]["name"])
                    pod_rss = (p.get("memory") or {}).get("rssBytes")  # the pod cgroup (minikube, cgroup v2)
                    rss = [c.get("memory", {}).get("rssBytes") for c in p.get("containers", [])]
                    if pod_rss is not None:
                        out[key] = pod_rss / 2**20
                    elif rss and all(r is not None for r in rss):
                        out[key] = sum(rss) / 2**20
                    mem = p.get("memory") or {}
                    ws[key] = mem["workingSetBytes"] / 2**20 if mem.get("usageBytes") and \
                        mem.get("workingSetBytes") is not None else -2.0
        except Exception:  # noqa: BLE001 - without it, the working set is used, as before
            return {}, {}
        return out, ws

    def poll(self) -> List[ResourceSample]:
        now = time.time()
        out: List[ResourceSample] = []
        rss, kws = self._rss()
        for ns in self.k.namespaces:
            usage = self.k.usage(ns)
            for pod in self.k.pods(ns):
                name = pod.metadata.name
                if name not in usage:
                    continue  # no metrics yet: skip rather than report zeros as real usage
                req = [c.resources.requests or {} for c in pod.spec.containers]
                lim = [c.resources.limits or {} for c in pod.spec.containers]
                _, restarts, _ = _status_and_termination(pod)
                out.append(ResourceSample(
                    namespace=ns, pod=name,
                    cpu_request=sum(cpu_cores(r.get("cpu")) for r in req), cpu_limit=sum(cpu_cores(l.get("cpu")) for l in lim),
                    memory_request=sum(memory_mib(r.get("memory")) for r in req),
                    memory_limit=sum(memory_mib(l.get("memory")) for l in lim),
                    cpu_usage=usage[name][0], memory_usage=usage[name][1], restart_count=restarts,
                    timestamp=now, workload=_workload(pod), memory_rss=rss.get((ns, name), -1.0),
                    memory_kubelet_ws=kws.get((ns, name), -1.0),
                ))
        return out


class KubernetesNodeSource(NodeSource):
    def __init__(self, in_cluster: bool = False):
        from kubernetes import client, config

        (config.load_incluster_config if in_cluster else config.load_kube_config)()
        self.core = client.CoreV1Api()

    def poll(self) -> List[NodeSample]:
        now = time.time()
        out = []
        for n in self.core.list_node().items:
            conds = {c.type: c.status for c in (n.status.conditions or [])}
            ready = next((c for c in (n.status.conditions or []) if c.type == "Ready"), None)
            since = ready.last_transition_time.timestamp() if ready is not None and ready.status != "True" and ready.last_transition_time else 0.0
            out.append(NodeSample(n.metadata.name, conds, bool(n.spec.unschedulable), now, since))
        return out


def _stat_time(stat, default: float) -> float:
    from datetime import datetime

    t = (stat or {}).get("time")
    if not t:
        return default
    return datetime.strptime(t.rstrip("Z")[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()


class KubernetesStorageSource(StorageSource):
    """Disk use from the kubelet's own stats (the numbers it evicts on):
    pod ephemeral storage vs its limit, and node root filesystem vs capacity."""

    def __init__(self, namespaces: Sequence[str], in_cluster: bool = False):
        self.k = _KubeReader(namespaces, in_cluster)

    def poll(self) -> List[StorageSample]:
        import json as _json

        now = time.time()
        limits, workloads = {}, {}
        for ns in self.k.namespaces:
            for pod in self.k.pods(ns):
                lim = sum(memory_mib((c.resources.limits or {}).get("ephemeral-storage")) for c in pod.spec.containers)
                limits[(ns, pod.metadata.name)] = lim * 2**20
                workloads[(ns, pod.metadata.name)] = _workload(pod)
        out: List[StorageSample] = []
        for node in self.k.core.list_node().items:
            # _preload_content=False: the client otherwise returns str(dict) (single quotes), not JSON
            resp = self.k.core.connect_get_node_proxy_with_path(node.metadata.name, "stats/summary",
                                                                _preload_content=False)
            stats = _json.loads(resp.data)
            fs = stats.get("node", {}).get("fs", {})
            if fs.get("capacityBytes"):
                out.append(StorageSample("", node.metadata.name, float(fs.get("usedBytes", 0)), float(fs["capacityBytes"]),
                                         _stat_time(fs, now), is_node=True))
            for p in stats.get("pods", []):
                key = (p["podRef"]["namespace"], p["podRef"]["name"])
                if key in limits:
                    eph = p.get("ephemeral-storage") or {}
                    # the kubelet re-measures volumes about once a minute: use ITS time, so a
                    # repeated old measurement is not mistaken for a new, flat point
                    out.append(StorageSample(key[0], key[1], float(eph.get("usedBytes", 0)), limits[key],
                                             _stat_time(eph, now), workload=workloads[key]))
        return out


# ------------------------------------------------------------ service disruptions
def _event_ts(ev) -> float:
    ts = ev.last_timestamp or ev.event_time or ev.first_timestamp
    return ts.timestamp() if ts is not None else 0.0


def event_samples(ns: str, pods, events) -> List[EventSample]:
    """EventSamples of one namespace from pod and event objects (shared with the watch cache)."""
    out: List[EventSample] = []
    pod_workload = {p.metadata.name: _workload(p) for p in pods}
    for ev in events:
        obj = ev.involved_object
        count = ev.count or (ev.series.count if getattr(ev, "series", None) else 0) or 1
        if obj.kind == "Pod":  # a pod a fix just replaced is gone, but its events stay: use its name
            workload = pod_workload.get(obj.name) or _deployment_of_pod_name(obj.name or "")
        elif obj.kind == "ReplicaSet":
            workload = obj.name.rsplit("-", 1)[0]
        else:
            workload = obj.name or ""
        out.append(EventSample(ns, obj.kind or "", obj.name or "", ev.reason or "", ev.type or "", int(count),
                               (ev.message or "")[:500], _event_ts(ev), ev.metadata.uid or "", workload))
    return out


class KubernetesEventSource(EventSource):
    """Warning and Normal events of every object kind (one list call per namespace)."""

    def __init__(self, namespaces: Sequence[str], in_cluster: bool = False):
        self.k = _KubeReader(namespaces, in_cluster)

    def poll(self) -> List[EventSample]:
        out: List[EventSample] = []
        for ns in self.k.namespaces:
            pods = self.k.pods(ns)
            out += event_samples(ns, pods, self.k.events(ns))
        return out


class KubernetesServiceSource(ServiceSource):
    """Each Service with a count of ready and not-ready endpoint addresses. Cluster DNS (kube-dns) is
    always watched too: without a ready DNS pod every Service lookup in the cluster fails."""

    def __init__(self, namespaces: Sequence[str], in_cluster: bool = False,
                 always: Sequence[Tuple[str, str]] = (("kube-system", "kube-dns"),)):
        self.k = _KubeReader(namespaces, in_cluster)
        self.always = list(always)

    def poll(self) -> List[ServiceSample]:
        out: List[ServiceSample] = []
        extra = {ns for ns, _ in self.always if ns not in self.k.namespaces}
        for ns in list(self.k.namespaces) + sorted(extra):
            only = {name for n, name in self.always if n == ns} if ns in extra else None
            eps = {e.metadata.name: e for e in self.k.core.list_namespaced_endpoints(ns).items}
            for svc in self.k.core.list_namespaced_service(ns).items:
                if only is not None and svc.metadata.name not in only:
                    continue
                ep = eps.get(svc.metadata.name)
                subsets = (ep.subsets or []) if ep is not None else []
                ready = sum(len(s.addresses or []) for s in subsets)
                not_ready = sum(len(s.not_ready_addresses or []) for s in subsets)
                out.append(ServiceSample(ns, svc.metadata.name, ready, not_ready, bool(svc.spec.selector)))
        return out


class KubernetesLogSource(LogSource):
    """Error statistics of each running pod's recent log lines. One API call per container, capped by
    bytes, reading only the seconds since the last poll (plus one second of overlap)."""

    def __init__(self, namespaces: Sequence[str], in_cluster: bool = False, limit_bytes: int = 200_000,
                 first_window_s: int = 20):
        self.k = _KubeReader(namespaces, in_cluster)
        self.limit_bytes, self.first_window_s = limit_bytes, first_window_s
        self._last = 0.0

    def poll(self) -> List[LogSample]:
        from kavach.detectors.service import count_errors

        now = time.time()
        since = self.first_window_s if not self._last else max(1, int(now - self._last) + 1)
        self._last = now
        out: List[LogSample] = []
        for ns in self.k.namespaces:
            for pod in self.k.pods(ns):
                if (pod.status.phase or "") != "Running":
                    continue
                lines: List[str] = []
                for c in pod.spec.containers:
                    try:
                        text = self.k.core.read_namespaced_pod_log(pod.metadata.name, ns, container=c.name,
                                                                   since_seconds=since, limit_bytes=self.limit_bytes)
                    except Exception:  # noqa: BLE001 - a container that just restarted has no log yet
                        continue
                    lines += [l for l in (text or "").splitlines() if l.strip()]
                errors, fatal, examples = count_errors(lines)
                out.append(LogSample(ns, pod.metadata.name, _workload(pod), len(lines), errors, fatal, tuple(examples)))
        return out
