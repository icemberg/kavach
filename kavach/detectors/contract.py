"""Learned service contract: who talks to whom, on which ports, how much.

Kubernetes services talk in a very regular way: the frontend calls cart on 8080,
cart calls redis on 6379, everybody calls DNS. This detector learns that contract
from normal traffic (no attack labels at all), then flags a source workload that

  Level A  breaks the contract: talks to a destination or port it never used
           (lateral movement, scans, beacons to new hosts); exact and explainable;
  Level B  stays on known edges but its volume leaves its own normal range:
           robust z-score (median / MAD) of distinct ports, distinct hosts and flows
           per tick, against that source's own history (floods, DNS bursts).

Research basis: NetVigil (NSDI 2024) scores flow graphs of microservices with a
model trained only on normal traffic; allow-list learning is how Cilium/Otterize
policy generators work. This is the deterministic, CPU-cheap core of both,
built for one laptop. Identities are workloads (pods change IPs), via an
optional resolver; without one, IP addresses are used.
"""
from __future__ import annotations

import json
import logging
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Callable, Sequence, Tuple, TypedDict

from kavach.detectors.base import Detector, FlowBatch
from kavach.domain.models import Domain, FlowRecord, Signal, Subject, SubjectKind
from kavach.ipranges import in_cluster_range

log = logging.getLogger(__name__)

Edge = Tuple[str, int]  # (destination identity, destination port)
EPHEMERAL = 32768


class SourceStats(TypedDict):
    """One source workload's requests in one batch."""

    ip: str
    edges: set[tuple[str, int]]
    ports: set[int]
    hosts: set[str]
    flows: int


def _looks_like_ip(identity: str) -> bool:
    return identity.replace(".", "").replace(":", "").isdigit()


def is_request(f: FlowRecord) -> bool:
    """Same rule as the flow feature pipeline: server replies are not new behaviour."""
    sp, dp = int(f.src_port), int(f.dst_port)
    reply = (0 <= sp < 1024 <= dp) or (dp >= EPHEMERAL and sp < dp)
    return not reply


class ServiceContractDetector(Detector):
    name = "service_contract"
    domain = Domain.NETWORK
    consumes = FlowBatch

    def __init__(self, repo, learn_ticks: int = 20, min_new_edges: int = 2, z_threshold: float = 6.0,
                 min_excess: int = 5, contract_path: Path | None = None,
                 resolve: Callable[[str], str | None] | None = None):
        super().__init__(repo)
        self.learn_ticks, self.min_new_edges, self.z_threshold, self.min_excess = learn_ticks, min_new_edges, z_threshold, min_excess
        self.contract_path = Path(contract_path) if contract_path else None
        self.resolve = resolve
        self.tick = 0
        self.edges: dict[str, set[Edge]] = defaultdict(set)
        self.history: dict[str, dict[str, list[int]]] = defaultdict(lambda: {"ports": [], "hosts": [], "flows": []})
        self.baseline: dict[str, dict[str, tuple[float, float]]] = {}
        self.learned = False
        # The usual poll window (seconds). The flow count grows with the window, so a longer batch (a pause between
        # polls) is scaled back to the usual window before it is compared with the baseline.
        self.window_s: float | None = None
        self._windows: list[float] = []

    # --------------------------------------------------------------- state
    def _load(self) -> None:
        if self.contract_path and self.contract_path.exists():
            raw = json.loads(self.contract_path.read_text(encoding="utf-8"))
            self.edges = defaultdict(set, {k: {(d, int(p)) for d, p in v} for k, v in raw["edges"].items()})
            self.baseline = {k: {m: tuple(x) for m, x in v.items()} for k, v in raw["baseline"].items()}
            self.window_s = raw.get("window_s")
            self.learned = True

    def save(self, path: Path | None = None) -> Path:
        path = Path(path or self.contract_path)
        path.write_text(json.dumps({
            "edges": {k: sorted([d, p] for d, p in v) for k, v in self.edges.items()},
            "baseline": {k: {m: list(x) for m, x in v.items()} for k, v in self.baseline.items()},
            "learn_ticks": self.learn_ticks, "window_s": self.usual_window()}, indent=1), encoding="utf-8")
        return path

    def identity(self, ip: str) -> str:
        if self.resolve is not None:
            try:
                w = self.resolve(ip)
                if w:
                    return w
            except Exception:
                log.debug("ignored a failed best-effort step", exc_info=True)
        return ip

    # --------------------------------------------------------------- learn
    def _per_source(self, flows: Sequence[FlowRecord]) -> dict[str, SourceStats]:
        out: dict[str, SourceStats] = {}
        for f in flows:
            if not is_request(f):
                continue
            src = self.identity(f.src_ip)
            s = out.setdefault(src, SourceStats(ip=f.src_ip, edges=set(), ports=set(), hosts=set(), flows=0))
            dst = self.identity(f.dst_ip)
            if self.resolve is not None and dst == f.dst_ip and in_cluster_range(f.dst_ip):
                # an in-cluster address nobody owns now: a pod that is gone (a rollout replaced it, the old
                # connections linger) or a Service with no backend. Not a new edge, and not "outside" (found on the
                # production-app test, 2026-12-11: a normal rollout looked like lateral movement)
                s["flows"] += max(1, int(f.packets or 1))
                continue
            if not (int(f.dst_port) == 53 and dst.startswith("kube-system/")):
                # DNS is never a NEW dependency (every pod resolves names, at any time; found live: a lookup counted
                # as a new edge). Its flows still count below, so a DNS flood is still a volume surge.
                s["edges"].add((dst, int(f.dst_port)))
            s["ports"].add(int(f.dst_port))
            s["hosts"].add(dst)
            s["flows"] += max(1, int(f.packets or 1))
        return out

    def _finish_learning(self) -> None:
        for src, h in self.history.items():
            pad = self.learn_ticks - len(h["flows"])  # ticks where the source was silent count as zero
            self.baseline[src] = {}
            for m, xs in h.items():
                xs = xs + [0] * max(0, pad)
                med = statistics.median(xs)
                mad = statistics.median([abs(x - med) for x in xs]) * 1.4826
                # counts (flows, ports, hosts per tick) vary by about sqrt(mean) even when nothing changes (Poisson):
                # a load generator's normal bursts reached z = 6.1 against a spread learned in 5 quiet minutes
                # (production-app test, 2026-12-11)
                self.baseline[src][m] = (med, max(mad, 1.0, 0.1 * med, med ** 0.5))
        self.learned = True
        if self.contract_path:
            self.save()

    def usual_window(self) -> float | None:
        if self.window_s is not None:
            return self.window_s
        return statistics.median(self._windows) if self._windows else None

    def _flow_scale(self, window: float | None) -> float:
        """1.0, or less when this batch covers clearly more time than the usual poll window."""
        usual = self.usual_window()
        if window is None or usual is None or usual < 1.0 or window <= 1.5 * usual:
            return 1.0
        return usual / window

    # -------------------------------------------------------------- detect
    def _detect(self, batch: FlowBatch) -> list[Signal]:
        self.tick += 1
        per = self._per_source(batch.flows)
        scale = self._flow_scale(batch.window_s)
        if batch.window_s is not None and batch.window_s > 0 and self.window_s is None:
            self._windows = (self._windows + [float(batch.window_s)])[-50:]
        if not self.learned:
            for src, s in per.items():
                self.edges[src] |= s["edges"]
                h = self.history[src]
                h["ports"].append(len(s["ports"]))
                h["hosts"].append(len(s["hosts"]))
                h["flows"].append(int(s["flows"]))
            if self.tick >= self.learn_ticks:
                self._finish_learning()
            return []
        out = []
        for src, s in per.items():
            known = src in self.baseline
            new_edges = sorted(s["edges"] - self.edges.get(src, set()))
            # A new edge to a host outside the cluster (the resolver cannot name it) counts double:
            # a pod that suddenly talks to an unknown outside address is a strong sign (beacon, exfiltration).
            outside = sum(1 for d, _p in new_edges if self.resolve is not None and _looks_like_ip(d))
            weighted_new = len(new_edges) + outside
            values = {"ports": len(s["ports"]), "hosts": len(s["hosts"]), "flows": round(s["flows"] * scale)}
            if known:
                z = {m: (values[m] - self.baseline[src][m][0]) / self.baseline[src][m][1] for m in values}
                excess = {m: values[m] - self.baseline[src][m][0] for m in values}
            else:  # a workload that did not exist while learning: judge only by size
                z = dict.fromkeys(values, 0.0)
                excess = dict.fromkeys(values, 0.0)
            surge = [m for m in values if z[m] >= self.z_threshold and excess[m] >= self.min_excess]
            violation = known and weighted_new >= self.min_new_edges
            big_new = not known and values["ports"] >= 10
            anomaly = violation or bool(surge) or big_new
            strength = (weighted_new if known else 0) + sum(max(0.0, z[m] - 3) / 3 for m in values)
            score = min(1.0, 1 - 0.5 ** strength) if strength > 0 else 0.0
            label = "ContractViolation" if violation or big_new else ("VolumeSurge" if surge else "WithinContract")
            out.append(Signal(self.name, Domain.NETWORK, Subject(SubjectKind.IP, s["ip"]), round(score, 4), anomaly, label,
                              {"workload": src if src != s["ip"] else "", "new_edges": [f"{d}:{p}" for d, p in new_edges[:10]],
                               "new_edge_count": len(new_edges), "new_outside": outside, "known_source": known,
                               "z": {m: round(v, 1) for m, v in z.items()}, "values": values}))
        return out
