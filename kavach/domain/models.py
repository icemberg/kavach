"""Domain types shared by every stage. Pure data: no I/O, no framework imports."""
from __future__ import annotations

import enum
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


class Domain(str, enum.Enum):
    NETWORK = "network"
    POD_HEALTH = "pod_health"
    RESOURCE = "resource"
    NODE = "node"
    STORAGE = "storage"
    CONNECTIVITY = "connectivity"
    SERVICE = "service"  # service disruptions seen in Kubernetes events, logs and Service endpoints


class SubjectKind(str, enum.Enum):
    IP = "ip"
    POD = "pod"
    WORKLOAD = "workload"
    NAMESPACE = "namespace"
    CLUSTER = "cluster"
    NODE = "node"


class Risk(str, enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass(frozen=True)
class Subject:
    """What a signal or remedy is about."""

    kind: SubjectKind
    name: str
    namespace: str = ""

    def key(self) -> str:
        return f"{self.kind.value}:{self.namespace}/{self.name}"


# ------------------------------------------------------------------ inputs
@dataclass(frozen=True)
class FlowRecord:
    """One NetFlow record. Field names follow the AssureMOSS/Packetbeat schema
    the legacy models were trained on, so one feature pipeline serves both."""

    flow_id: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str  # "tcp" | "udp" | "icmp"
    bytes: float
    duration: float
    timestamp: float  # unix seconds
    packets: float = 0.0
    label: Optional[str] = None  # only present in labelled replays


@dataclass(frozen=True)
class PodSample:
    """Point-in-time view of a pod (status + usage)."""

    namespace: str
    pod: str
    node: str
    status: str
    restarts: int
    uptime_seconds: float
    container_count: int
    cpu_cores: float
    memory_mb: float
    timestamp: float
    workload: str = ""
    events: Tuple[str, ...] = ()  # free text: Warning events, last termination reason


@dataclass(frozen=True)
class EventSample:
    """One Kubernetes event (any object kind). `count` is the event's own repeat counter."""

    namespace: str
    kind: str  # involved object kind: Pod, ReplicaSet, Deployment, Job, PersistentVolumeClaim, ...
    name: str
    reason: str
    type: str  # "Warning" | "Normal"
    count: int
    message: str
    last_ts: float
    uid: str = ""  # event uid: counts are compared per event
    workload: str = ""  # owning workload for pods/replicasets, "" if unknown


@dataclass(frozen=True)
class ServiceSample:
    """A Service and how many of its endpoints are ready."""

    namespace: str
    name: str
    ready: int
    not_ready: int
    has_selector: bool = True


@dataclass(frozen=True)
class LogSample:
    """Error statistics of one pod's log lines since the last poll."""

    namespace: str
    pod: str
    workload: str
    lines: int
    errors: int
    fatal: int
    examples: Tuple[str, ...] = ()  # a few error lines (free text an attacker may write: screened)


@dataclass(frozen=True)
class PacketSample:
    """Kernel packet counters of one pod's network interface (cumulative; host-side lxc device).
    sent = packets the pod sent (host-side rx), recv = packets the pod received (host-side tx)."""

    ip: str
    namespace: str
    pod: str
    sent_packets: float
    recv_packets: float
    sent_bytes: float
    recv_bytes: float
    timestamp: float


@dataclass(frozen=True)
class HandshakeStat:
    """TCP connection attempts from `src` to `dst:dport` in one poll (from Hubble TCP flags)."""

    src: str
    dst: str
    dport: int
    syn: int  # connection attempts (SYN without ACK)
    synack: int  # accepted (SYN+ACK reply)
    rst: int  # refused (RST reply to the client)
    rtt_ms: Tuple[float, ...] = ()  # SYN -> SYN+ACK time per accepted attempt (same observation point)


@dataclass(frozen=True)
class ResourceSample:
    """Requests/limits + usage, the schema of the legacy resource model."""

    namespace: str
    pod: str
    cpu_request: float
    cpu_limit: float
    memory_request: float
    memory_limit: float
    cpu_usage: float
    memory_usage: float
    restart_count: int
    timestamp: float
    workload: str = ""
    # Anonymous memory (MiB) from the kubelet; -1 = unknown. memory_usage is the working set, which also
    # counts file cache that the kernel frees on demand (found live: a pod that writes files sat at 90 %).
    memory_rss: float = -1.0
    # The kubelet's own pod working set (MiB): usage minus inactive file cache, so the files a pod writes do
    # not count, but /dev/shm does. -1 = no kubelet summary; -2 = the kubelet has the pod but no stats yet
    # (a new pod's first ~20 s: every number is wrong then). metrics-server's memory_usage counts the cache.
    memory_kubelet_ws: float = -1.0


@dataclass(frozen=True)
class NodeSample:
    """A node's conditions, e.g. {"Ready": "True", "DiskPressure": "False"}."""

    node: str
    conditions: Dict[str, str]
    unschedulable: bool
    timestamp: float
    not_ready_since: float = 0.0  # unix time the Ready condition last changed away from True (0 = ready)


@dataclass(frozen=True)
class StorageSample:
    """Disk use of one pod (ephemeral storage) or one node (root filesystem)."""

    namespace: str  # "" for a node
    name: str  # pod or node name
    used_bytes: float
    limit_bytes: float  # pod ephemeral-storage limit, or node filesystem capacity
    timestamp: float
    workload: str = ""
    is_node: bool = False


# ----------------------------------------------------------------- outputs
@dataclass(frozen=True)
class Signal:
    """One detector's opinion about one subject."""

    detector: str
    domain: Domain
    subject: Subject
    score: float  # 0..1, higher = more anomalous
    is_anomaly: bool
    label: Optional[str] = None  # e.g. "PortScan", "CrashLoopRisk", "cpu_anomaly"
    evidence: Dict[str, Any] = field(default_factory=dict)
    at: float = field(default_factory=time.time)


@dataclass
class Incident:
    subject: Subject
    signals: List[Signal]
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    opened_at: float = field(default_factory=time.time)
    symptoms: List[str] = field(default_factory=list)  # subjects whose alarms this incident explains

    @property
    def domains(self) -> Tuple[Domain, ...]:
        return tuple(sorted({s.domain for s in self.signals}, key=lambda d: d.value))

    @property
    def labels(self) -> Tuple[str, ...]:
        return tuple(sorted({s.label for s in self.signals if s.label}))

    @property
    def confidence(self) -> float:
        """Share of detectors that agree, counted only among detectors that look
        at the same kind of data (domain) as the ones that fired. A CPU alarm is
        not contradicted by a quiet pod-crash model."""
        anomalous = [s for s in self.signals if s.is_anomaly]
        domains = {s.domain for s in anomalous}
        peers = {s.detector for s in self.signals if s.domain in domains}
        return len({s.detector for s in anomalous}) / max(1, len(peers))

    @property
    def anomalous_labels(self) -> Tuple[str, ...]:
        return tuple(sorted({s.label for s in self.signals if s.is_anomaly and s.label}))


@dataclass(frozen=True)
class Diagnosis:
    incident_id: str
    category: str  # e.g. "network_attack", "pod_failure", "resource_pressure"
    attack_type: Optional[str]
    confidence: float
    rationale: str
    runbook: Optional[str] = None
    facts: Dict[str, Any] = field(default_factory=dict)  # fields SIE extracted from event text


@dataclass(frozen=True)
class RemedyPlan:
    remedy: str
    subject: Subject
    params: Dict[str, Any]
    rationale: str


@dataclass(frozen=True)
class ResourceChange:
    """What a remedy will touch; used by guards before anything runs."""

    kind: str  # "NetworkPolicy", "Deployment", "Ingress"
    name: str
    namespace: str
    action: str  # "create" | "patch"
    spec: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class GuardVerdict:
    allowed: bool
    guard: str
    reason: str


@dataclass
class ExecutionRecord:
    plan: RemedyPlan
    changes: List[ResourceChange]
    snapshot: Dict[str, Any]
    dry_run: bool
    applied_at: float = field(default_factory=time.time)


@dataclass(frozen=True)
class VerificationReport:
    passed: bool
    checks: Dict[str, bool]
    details: Dict[str, Any] = field(default_factory=dict)
