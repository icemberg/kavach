"""Detector contract (Strategy + Template Method) and registry.

A detector turns one batch of one input stream into Signals. The controller
never knows which models exist: it asks the registry for every available
detector that consumes a given batch type (Open/Closed).
"""
from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple, Type

from kavach.domain.models import Domain, FlowRecord, NodeSample, PodSample, ResourceSample, Signal, StorageSample
from kavach.detectors.repository import ModelRepository

log = logging.getLogger(__name__)


# Typed batches let the registry route each stream to the right detectors.
@dataclass(frozen=True)
class FlowBatch:
    flows: Sequence[FlowRecord]
    window_s: Optional[float] = None  # seconds since the previous poll (None: not known)
    handshakes: Sequence[object] = ()  # TCP attempts of this poll (HandshakeStat), when the source has them
    dropped: Optional[Dict[tuple, int]] = None  # policy drops of this poll, by flow tuple


@dataclass(frozen=True)
class PodBatch:
    pods: Sequence[PodSample]


@dataclass(frozen=True)
class ResourceBatch:
    samples: Sequence[ResourceSample]


@dataclass(frozen=True)
class NodeBatch:
    nodes: Sequence[NodeSample]


@dataclass(frozen=True)
class StorageBatch:
    samples: Sequence[StorageSample]


@dataclass(frozen=True)
class ConnectivityBatch:
    """Forwarded flows of this tick + dropped attempts {(src, sport, dst, dport, proto): events}."""

    flows: Sequence[FlowRecord]
    dropped: Dict[Tuple[str, int, str, int, str], int]


@dataclass(frozen=True)
class EventBatch:
    events: Sequence["EventSample"]


@dataclass(frozen=True)
class ServiceBatch:
    services: Sequence["ServiceSample"]


@dataclass(frozen=True)
class LogBatch:
    logs: Sequence["LogSample"]


@dataclass(frozen=True)
class HandshakeBatch:
    stats: Sequence["HandshakeStat"]


@dataclass(frozen=True)
class PacketBatch:
    samples: Sequence["PacketSample"]
    initiators: Sequence[Tuple[str, str, str]] = ()  # (src ip, dst ip, protocol) of flows started this poll


class Detector(ABC):
    name: str = ""
    domain: Domain = Domain.NETWORK
    consumes: Type = FlowBatch
    artefact: str = ""  # manifest key; empty for detectors with no learned weights

    def __init__(self, repo: ModelRepository):
        self.repo = repo
        self._loaded = False

    def load(self) -> None:
        if not self._loaded:
            self._load()
            self._loaded = True

    def detect(self, batch) -> List[Signal]:
        """Template method: guards the input type, then delegates."""
        if not isinstance(batch, self.consumes):
            raise TypeError(f"{self.name} consumes {self.consumes.__name__}, got {type(batch).__name__}")
        self.load()
        if not _batch_len(batch):
            return []
        return self._detect(batch)

    @abstractmethod
    def _load(self) -> None: ...

    @abstractmethod
    def _detect(self, batch) -> List[Signal]: ...


def _batch_len(batch) -> int:
    if isinstance(batch, ConnectivityBatch):  # a tick can have only dropped attempts
        return len(batch.flows) + len(batch.dropped)
    if isinstance(batch, EventBatch):  # an empty first poll still ends the "learn old counters" phase
        return 1
    for attr in ("flows", "pods", "samples", "nodes", "services", "logs", "stats", "events"):
        if hasattr(batch, attr):
            return len(getattr(batch, attr))
    return 0


class DetectorRegistry:
    """Holds detectors; loads them defensively so one broken model never
    takes the others down."""

    def __init__(self) -> None:
        self._detectors: Dict[str, Detector] = {}
        self.unavailable: Dict[str, str] = {}
        self.calibration = None  # optional SiteCalibration: per-site thresholds

    def register(self, detector: Detector) -> None:
        if detector.name in self._detectors:
            raise ValueError(f"duplicate detector name: {detector.name}")
        self._detectors[detector.name] = detector

    def get(self, name: str) -> Optional["Detector"]:
        """The registered detector with this name, or None (it is not on)."""
        return self._detectors.get(name)

    def load_all(self) -> None:
        for name, det in list(self._detectors.items()):
            try:
                det.load()
            except Exception as e:  # noqa: BLE001 - isolate any model failure
                log.error("detector %s failed to load: %s", name, e)
                self.unavailable[name] = f"{type(e).__name__}: {e}"
                del self._detectors[name]

    def for_batch(self, batch) -> List[Detector]:
        return [d for d in self._detectors.values() if isinstance(batch, d.consumes)]

    def run(self, batch) -> List[Signal]:
        signals: List[Signal] = []
        for det in self.for_batch(batch):
            try:
                signals.extend(det.detect(batch))
            except Exception as e:  # noqa: BLE001
                log.exception("detector %s failed on a batch: %s", det.name, e)
        return self.calibration.apply(signals) if self.calibration is not None else signals

    def get(self, name: str) -> Optional["Detector"]:
        return self._detectors.get(name)

    @property
    def names(self) -> List[str]:
        return sorted(self._detectors)
