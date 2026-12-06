"""Per-workload behaviour model: an Isolation Forest that learns THIS cluster's normal traffic.

Replaces the per-flow network models, which needed byte counts and flow durations that Hubble does not report
(they are 0 live) and which were trained on another network's labelled attacks. This model needs no attack labels:
it learns what each workload normally does during a warm-up and scores how unusual each workload's minute is.

Features per source workload and minute (all from Hubble):
  counts   flows, distinct peers, distinct ports, connections, busiest-port share, well-known-port share
  novelty  new (peer, port) pairs, new peers, new ports, never-seen workload, flows against its own usual median
  tcp      SYNs that got no answer, resets, policy drops

Offline check under deployment rules (tools/model_bakeoff.py, AssureMOSS): counts + novelty caught 12/12 attacker
hosts; AUC 0.95-0.96 on two of three captures. It ranks well but cannot act alone (base rate): it is a triage signal.
"""
from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

import numpy as np

COUNTS = ["n_flows", "n_dsts", "n_dports", "n_conns", "top_dport_share", "wellknown_share"]
NOVELTY = ["new_edges", "new_dsts", "new_ports", "unknown_src", "rel_flows"]
TCP = ["unanswered", "resets", "drops"]
FEATURES = COUNTS + NOVELTY + TCP

Edge = Tuple[str, int]  # (peer, destination port)


@dataclass
class Window:
    """What one source workload did in one window: edges with flow and connection counts, and TCP outcomes."""
    flows: Dict[Edge, int] = field(default_factory=lambda: defaultdict(int))
    conns: Dict[Edge, int] = field(default_factory=lambda: defaultdict(int))
    unanswered: int = 0
    resets: int = 0
    drops: int = 0


@dataclass
class History:
    """Who each workload talks to, on which ports, and how much: learned during the warm-up, then frozen."""
    edges: Dict[str, set] = field(default_factory=lambda: defaultdict(set))
    dsts: Dict[str, set] = field(default_factory=lambda: defaultdict(set))
    ports: Dict[str, set] = field(default_factory=lambda: defaultdict(set))
    volume: Dict[str, List[int]] = field(default_factory=lambda: defaultdict(list))

    def features(self, src: str, w: Window) -> Dict[str, float]:
        edges = set(w.flows)
        dsts = {d for d, _p in edges}
        ports = {p for _d, p in edges}
        n_flows = sum(w.flows.values())
        by_port: Dict[int, int] = defaultdict(int)
        for (_d, p), n in w.flows.items():
            by_port[p] += n
        past = self.volume.get(src, [])
        return {
            "n_flows": n_flows, "n_dsts": len(dsts), "n_dports": len(ports), "n_conns": sum(w.conns.values()),
            "top_dport_share": max(by_port.values()) / n_flows if n_flows else 0.0,
            "wellknown_share": sum(n for p, n in by_port.items() if 0 <= p < 1024) / n_flows if n_flows else 0.0,
            "new_edges": len(edges - self.edges.get(src, set())), "new_dsts": len(dsts - self.dsts.get(src, set())),
            "new_ports": len(ports - self.ports.get(src, set())), "unknown_src": 0.0 if src in self.edges else 1.0,
            "rel_flows": n_flows / (float(np.median(past)) + 1.0) if past else float(n_flows),
            "unanswered": w.unanswered, "resets": w.resets, "drops": w.drops,
        }

    def learn(self, src: str, w: Window) -> None:
        edges = set(w.flows)
        self.edges[src] |= edges
        self.dsts[src] |= {d for d, _p in edges}
        self.ports[src] |= {p for _d, p in edges}
        self.volume[src].append(sum(w.flows.values()))


class HostBehaviourModel:
    """Two scorers trained on normal traffic only, each with half of the alarm budget (no labels):

      * an Isolation Forest on the log-scaled features: unusual COMBINATIONS (many flows to few peers, ...);
      * a right-tail score per feature (the ECOD idea): how far each value is above everything seen in training.

    The second part is needed: a feature that never varied in training (no new peers, no resets in a quiet,
    regular cluster) gives an Isolation Forest nothing to split on, so the forest ignores it; found by the unit test
    (a workload probing 12 new ports scored below the threshold). The tail score flags exactly that case.
    `score` is max(forest / its threshold, tails / their threshold): 1.0 or more is an alarm."""

    def __init__(self, budget: float = 0.005, n_estimators: int = 300, seed: int = 42):
        self.budget, self.n_estimators, self.seed = budget, n_estimators, seed
        self.forest = None
        self.forest_threshold: float = float("inf")
        self.tail_threshold: float = float("inf")
        self.sorted_train: Optional[np.ndarray] = None
        self.threshold: float = 1.0
        self.normal_q99: Dict[str, float] = {}
        self.meta: Dict[str, object] = {}

    @staticmethod
    def matrix(rows: Sequence[Dict[str, float]]) -> np.ndarray:
        return np.log1p(np.array([[max(0.0, float(r[f])) for f in FEATURES] for r in rows], dtype=float))

    def _tails(self, x: np.ndarray) -> np.ndarray:
        """Sum over features of -log P(a normal value is at least this high), from the training distribution."""
        n = self.sorted_train.shape[0]
        s = np.zeros(len(x))
        for j in range(x.shape[1]):
            above = n - np.searchsorted(self.sorted_train[:, j], x[:, j], side="left")  # training values >= x
            s += -np.log((above + 1.0) / (n + 1.0))
        return s

    def fit(self, rows: Sequence[Dict[str, float]], **meta) -> "HostBehaviourModel":
        from sklearn.ensemble import IsolationForest

        x = self.matrix(rows)
        self.forest = IsolationForest(n_estimators=self.n_estimators, random_state=self.seed).fit(x)
        self.forest_threshold = float(np.quantile(-self.forest.score_samples(x), 1 - self.budget / 2))
        self.sorted_train = np.sort(x, axis=0)
        self.tail_threshold = float(np.quantile(self._tails(x), 1 - self.budget / 2))
        self.normal_q99 = {f: float(np.quantile([r[f] for r in rows], 0.99)) for f in FEATURES}
        self.meta = {"rows": len(rows), "features": FEATURES, "budget": self.budget, **meta}
        return self

    def parts(self, rows: Sequence[Dict[str, float]]) -> Tuple[np.ndarray, np.ndarray]:
        x = self.matrix(rows)
        return -self.forest.score_samples(x) / self.forest_threshold, self._tails(x) / max(self.tail_threshold, 1e-9)

    def score(self, rows: Sequence[Dict[str, float]]) -> np.ndarray:
        forest, tails = self.parts(rows)
        return np.maximum(forest, tails)

    def explain(self, row: Dict[str, float]) -> List[str]:
        """The features outside their normal range: what a person and the investigator are shown."""
        return [f"{f}={row[f]:g} (normal <= {self.normal_q99[f]:g})" for f in FEATURES if row[f] > self.normal_q99[f]]

    def save(self, path: Path) -> None:
        import joblib

        joblib.dump({"forest": self.forest, "forest_threshold": self.forest_threshold, "tail_threshold": self.tail_threshold,
                     "sorted_train": self.sorted_train, "normal_q99": self.normal_q99, "meta": self.meta,
                     "budget": self.budget}, path)

    @classmethod
    def load(cls, path: Path) -> "HostBehaviourModel":
        import joblib

        d = joblib.load(path)
        m = cls(budget=d["budget"])
        m.forest, m.forest_threshold, m.tail_threshold = d["forest"], d["forest_threshold"], d["tail_threshold"]
        m.sorted_train, m.normal_q99, m.meta = d["sorted_train"], d["normal_q99"], d["meta"]
        return m


def windows_from_records(records: Iterable[dict], minutes: int = 1) -> Dict[int, Dict[str, Window]]:
    """Group recorded polls (tools/host_behaviour_live.py collect) into windows of `minutes`, per source workload."""
    out: Dict[int, Dict[str, Window]] = defaultdict(lambda: defaultdict(Window))
    for rec in records:
        key = int(rec["t"] // (60 * minutes))
        for src, dst, dport, n_flows, n_conns in rec.get("edges", []):
            w = out[key][src]
            w.flows[(dst, int(dport))] += int(n_flows)
            w.conns[(dst, int(dport))] += int(n_conns)
        for src, unanswered, resets in rec.get("tcp", []):
            out[key][src].unanswered += int(unanswered)
            out[key][src].resets += int(resets)
        for src, n in rec.get("drops", []):
            out[key][src].drops += int(n)
    return out


def feature_rows(windows: Dict[int, Dict[str, Window]], learn_until: Optional[int] = None,
                 history: Optional[History] = None) -> Tuple[List[dict], History]:
    """Features for every (window, workload) in time order. The history grows during the warm-up (windows before
    learn_until, causal) and is frozen after it, like the live service contract."""
    history = history or History()
    rows = []
    for key in sorted(windows):
        for src, w in sorted(windows[key].items()):
            rows.append({"window": key, "src": src, **history.features(src, w)})
            if learn_until is None or key < learn_until:
                history.learn(src, w)
    return rows, history


def read_jsonl(path: Path) -> List[dict]:
    return [json.loads(l) for l in Path(path).read_text(encoding="utf-8").splitlines() if l.strip()]
