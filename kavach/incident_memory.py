"""Incident memory: Kavach remembers how past incidents ended.

Each closed incident (fixed and verified, fix undone, or sent to a person) is
stored with an SIE embedding of its *type* - category, attack type, the labels
of the models that fired, facts read from events. No pod names or numbers, so
repeated incidents of one type share the same text and hit the SIE cache
(costs one encode per incident TYPE, not per incident).

On a new incident Kavach:
  * shows the most similar past incidents and how they ended (audit, receipt);
  * refuses to repeat a remedy that FAILED for a very similar incident and
    never succeeded for one: it sends the incident to a person instead.
"""
from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path

import numpy as np

from kavach.domain.models import Diagnosis, Incident
from kavach.ports import SiePort

VERIFIED, FAILED, ESCALATED = "fixed and verified", "fix failed and was undone", "sent to a person"


@dataclass(frozen=True)
class Memory:
    incident: str
    summary: str
    remedy: str
    outcome: str
    ts: float
    vector: list[float]


@dataclass(frozen=True)
class Match:
    incident: str
    similarity: float
    remedy: str
    outcome: str
    summary: str


def summarize(inc: Incident, d: Diagnosis) -> str:
    """Type-level description: what kind of problem, never which pod."""
    import re

    def plain(x: str) -> str:
        return re.sub(r"(?<=[a-z])(?=[A-Z])", " ", x).replace("_", " ").lower()

    parts = [plain(d.category)]
    if d.attack_type:
        parts.append(plain(d.attack_type))
    parts += [plain(l) for l in inc.anomalous_labels]
    if d.facts.get("failure reason"):
        parts.append(f"failure reason {d.facts['failure reason']}".lower())
    parts.append(f"{inc.subject.kind.value} subject")
    return ", ".join(dict.fromkeys(parts))  # keep order, drop repeats


class JsonlMemoryStore:
    """Default store: one JSON object per line, append-only."""

    def __init__(self, path: Path):
        self.path = Path(path)

    def load(self) -> list[Memory]:
        if not self.path.exists():
            return []
        return [Memory(**json.loads(line)) for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()]

    def append(self, m: Memory) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(asdict(m)) + "\n")


class IncidentMemory:
    """`store`: anything with load() -> List[Memory] and append(Memory), e.g. a Postgres table shared by several
    replicas. Without one, `path` gives the JSONL file store; with neither, memory lives in this process only."""

    def __init__(self, sie: SiePort, path: Path | None = None, min_similarity: float = 0.8,
                 block_similarity: float = 0.95, store=None):
        self.sie, self.path = sie, Path(path) if path else None
        self.min_similarity, self.block_similarity = min_similarity, block_similarity
        self.store = store if store is not None else (JsonlMemoryStore(self.path) if self.path else None)
        self.items: list[Memory] = self.store.load() if self.store else []

    def refresh(self) -> None:
        """Re-read the store (a standby replica that just became leader sees what the old leader learnt)."""
        if self.store:
            self.items = self.store.load()

    def remember(self, incident_id: str, summary: str, remedy: str, outcome: str) -> None:
        m = Memory(incident_id, summary, remedy, outcome, time.time(), self.sie.encode(summary))
        self.items.append(m)
        if self.store:
            self.store.append(m)

    def similar(self, summary: str, k: int = 3) -> list[Match]:
        if not self.items:
            return []
        q = self.sie.encode(summary)
        same = [m for m in self.items if len(m.vector) == len(q)]
        if not same:
            return []
        # one matrix product instead of a Python loop per stored incident (measured 2026-12-11: 958 calls took 2.5 s
        # in a 10-tick replay); the matrix is rebuilt only when the memory changed
        key = (len(self.items), len(q), id(self.items[-1]))
        if getattr(self, "_mat_key", None) != key:
            self._mat, self._mat_items, self._mat_key = np.asarray([m.vector for m in same], dtype=float), same, key
        sims = self._mat @ np.asarray(q, dtype=float)
        scored = [(float(v), m) for v, m in zip(sims, self._mat_items) if v >= self.min_similarity]
        scored.sort(key=lambda s: -s[0])
        return [Match(m.incident, round(sim, 3), m.remedy, m.outcome, m.summary) for sim, m in scored[:k]]

    def known_bad(self, summary: str, remedy: str) -> Match | None:
        """A very similar past incident where THIS remedy failed, and no very
        similar incident where it worked."""
        close = [m for m in self.similar(summary, k=20) if m.similarity >= self.block_similarity and m.remedy == remedy]
        if any(m.outcome == VERIFIED for m in close):
            return None
        return next((m for m in close if m.outcome == FAILED), None)

    def stats(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for m in self.items:
            out[m.outcome] = out.get(m.outcome, 0) + 1
        return out
