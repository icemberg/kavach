"""Ports: the small interfaces the core depends on (Dependency Inversion).

Each port is deliberately narrow (Interface Segregation) so a test can fake
exactly the one capability it needs.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from kavach.domain.models import (
    Diagnosis,
    FlowRecord,
    Incident,
    NodeSample,
    PodSample,
    RemedyPlan,
    ResourceSample,
    StorageSample,
)


# ------------------------------------------------------------------ cluster
@dataclass(frozen=True)
class PodInfo:
    name: str
    namespace: str
    ip: str
    labels: Dict[str, str] = field(default_factory=dict)
    workload: str = ""


class InvestigatorPort(ABC):
    """The LLM investigator (kavach/investigator.py): reads the cluster with read-only tools and reports a cause."""

    @abstractmethod
    def investigate(self, alarm: str, catalogue: Sequence[str], namespace: Optional[str] = None): ...


class ClusterPort(ABC):
    """Everything remedies and guards need from Kubernetes. No delete of
    arbitrary objects: `remove_managed` only removes objects Kavach created."""

    MANAGED_LABEL = ("app.kubernetes.io/managed-by", "kavach")

    @abstractmethod
    def resolve_ip(self, ip: str) -> Optional[PodInfo]: ...

    @abstractmethod
    def pods(self, namespace: Optional[str] = None) -> List[PodInfo]: ...

    @abstractmethod
    def get(self, kind: str, name: str, namespace: str) -> Optional[Dict[str, Any]]: ...

    @abstractmethod
    def apply(self, obj: Dict[str, Any], dry_run: bool = False) -> Dict[str, Any]:
        """Create or replace an object. Kavach always stamps MANAGED_LABEL on it."""

    @abstractmethod
    def patch(self, kind: str, name: str, namespace: str, patch: Dict[str, Any], dry_run: bool = False) -> Dict[str, Any]: ...

    @abstractmethod
    def resolve_service_ip(self, ip: str) -> Optional[Tuple[str, Dict[str, str]]]:
        """(namespace, pod selector) of the Service with this ClusterIP, else None."""

    @abstractmethod
    def serves_traffic(self, pod: str, namespace: str) -> bool:
        """True if a Service selects this pod, i.e. it is a server, not a client."""

    @abstractmethod
    def list_network_policies(self, namespace: Optional[str] = None) -> List[Dict[str, Any]]: ...

    @abstractmethod
    def remove_managed(self, kind: str, name: str, namespace: str) -> None:
        """Remove an object only if it carries MANAGED_LABEL; raise otherwise."""

    # Optional reads for the remediation planner. The defaults mean "unknown", and the planner then
    # sends the incident to a person instead of guessing.
    def nodes(self) -> List[Dict[str, Any]]:
        """Node objects (to decide whether a cordon leaves somewhere for the pods to go)."""
        return []

    def replica_sets(self, deployment: str, namespace: str) -> List[Dict[str, Any]]:
        """ReplicaSets owned by a Deployment (its rollout history)."""
        return []

    def ingresses_for_service(self, service: str, namespace: str) -> List[str]:
        """Names of Ingresses that route to this Service."""
        return []

    def services_for_pod(self, pod: str, namespace: str) -> List[str]:
        """Names of Services whose selector matches this pod."""
        return []


# ------------------------------------------------------------------ sources
class FlowSource(ABC):
    @abstractmethod
    def poll(self) -> List[FlowRecord]: ...


class PodSource(ABC):
    @abstractmethod
    def poll(self) -> List[PodSample]: ...


class ResourceSource(ABC):
    @abstractmethod
    def poll(self) -> List[ResourceSample]: ...


class NodeSource(ABC):
    @abstractmethod
    def poll(self) -> List["NodeSample"]: ...


class StorageSource(ABC):
    @abstractmethod
    def poll(self) -> List["StorageSample"]: ...


class EventSource(ABC):
    @abstractmethod
    def poll(self) -> List["EventSample"]: ...


class ServiceSource(ABC):
    @abstractmethod
    def poll(self) -> List["ServiceSample"]: ...


class LogSource(ABC):
    @abstractmethod
    def poll(self) -> List["LogSample"]: ...


# ----------------------------------------------------------------------- AI
@dataclass(frozen=True)
class GuardResult:
    safe: bool
    reason: str
    # which check said "unsafe": "injection_cues" (structural injection signs: a warning for the
    # approver inside ContentGuard, measured to fire on documents that quote attacks), "shell", "harm"...
    category: str = ""


class SiePort(ABC):
    """The four SIE capabilities Kavach uses (Superlinked Inference Engine)."""

    @abstractmethod
    def classify(self, text: str, labels: Sequence[str]) -> Dict[str, float]: ...

    @abstractmethod
    def extract(self, text: str, fields: Sequence[str]) -> Dict[str, Any]: ...

    @abstractmethod
    def rerank(self, query: str, documents: Sequence[str]) -> List[float]: ...

    @abstractmethod
    def guard(self, text: str) -> GuardResult: ...

    @abstractmethod
    def decide(self, text: str, question: str, choices: Sequence[str]) -> Dict[str, float]:
        """Typed choice question about a text -> probability per choice."""

    @abstractmethod
    def encode(self, text: str) -> List[float]:
        """Dense embedding, L2-normalised (used by incident memory)."""


class PlannerPort(ABC):
    """Chooses a remedy from the catalogue. Implementations may use an LLM,
    but can only return names present in `catalog`."""

    @abstractmethod
    def plan(self, incident: Incident, diagnosis: Diagnosis, catalog: Sequence[str]) -> List[RemedyPlan]:
        """Ordered steps; empty list = no safe automatic action, escalate to a human."""


# ----------------------------------------------------------------- approval
class ApprovalPort(ABC):
    who: str = "a person"  # recorded in the audit log and the fix receipt

    @abstractmethod
    def request(self, plan: RemedyPlan, summary: str) -> bool:
        """Blocking ask; True = approved."""


# -------------------------------------------------------------------- audit
class AuditLog(ABC):
    @abstractmethod
    def record(self, stage: str, payload: Dict[str, Any]) -> None: ...

    @abstractmethod
    def entries(self) -> Iterable[Dict[str, Any]]: ...
