"""Root-cause localization: many alarms, one cause.

When a shared dependency breaks, every client of it raises its own alarm
(connectivity loss). Fixing or paging N times is wrong: the cause is the
dependency. This module

  1. builds a service graph from the real forwarded traffic
     (client workload -> server workload, by port);
  2. groups connectivity-loss incidents by the workload they cannot reach,
     following chains (A cannot reach B, B cannot reach C -> root C);
  3. picks the root:
       * an incident ON the dependency itself (e.g. its pod is OOM-killed):
         fixing it fixes the symptoms, so only it is handled;
       * otherwise, when >= `min_clients` clients are affected (or a chain
         exists), ONE new root incident "DependencyUnreachable" for it.
Symptom incidents are not handled one by one; they are listed on the root.

A root is remembered for `memory_s`: a client alarm for the same dependency
that arrives a little later (found live: drops from a bad policy, reported in
the poll after the root was sent to a person) is one more symptom of the open
root, not a new page. The window is short, so a later real outage still pages.
"""
from __future__ import annotations

import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Sequence, Tuple

from kavach.domain.models import Domain, FlowRecord, Incident, Signal, Subject, SubjectKind
from kavach.ports import ClusterPort

Workload = Tuple[str, str]  # (namespace, workload name)


def workload_of_ip(cluster: ClusterPort, ip: str) -> Workload | None:
    pod = cluster.resolve_ip(ip)
    if pod is not None:
        return pod.namespace, pod.workload or pod.name
    svc = cluster.resolve_service_ip(ip)
    if svc is not None:
        ns, selector = svc
        for p in cluster.pods(ns):
            if selector and all(p.labels.get(k) == v for k, v in selector.items()):
                return ns, p.workload or p.name
    return None


class WorkloadIndex:
    """`index(ip)` -> (namespace, workload) or None, from ONE pod list per `ttl_s` seconds.

    For the detectors that name the workload of every flow (service contract, host behaviour). Measured 2026-12-11:
    a replay spent 15 of 27 s in one lookup per flow (25,666 calls), and on a live cluster each lookup was one API
    request. Safety decisions (guards, containment) keep the fresh per-IP lookup: a stale entry can at most mislabel a
    flow for one tick, never change what Kavach acts on."""

    def __init__(self, cluster: ClusterPort, ttl_s: float = 10.0, clock=time.time):
        self.cluster, self.ttl_s, self.clock = cluster, ttl_s, clock
        self._map: dict[str, Workload | None] = {}
        self._at = float("-inf")

    def __call__(self, ip: str) -> Workload | None:
        now = self.clock()
        if now - self._at > self.ttl_s:
            self._map = {p.ip: (p.namespace, p.workload or p.name) for p in self.cluster.pods() if p.ip}
            self._at = now
        if ip not in self._map:  # a Service IP or an outside address: look it up once, remember it until the rebuild
            self._map[ip] = workload_of_ip(self.cluster, ip)
        return self._map[ip]


def workload_of_subject(cluster: ClusterPort, subject: Subject, signals: Sequence[Signal] = ()) -> Workload | None:
    for s in signals:
        if s.evidence.get("workload") and subject.namespace:
            return subject.namespace, str(s.evidence["workload"])
    if subject.kind is SubjectKind.POD:
        for p in cluster.pods(subject.namespace):
            if p.name == subject.name:
                return p.namespace, p.workload or p.name
    if subject.kind is SubjectKind.WORKLOAD:
        return subject.namespace, subject.name
    if subject.kind is SubjectKind.IP:
        return workload_of_ip(cluster, subject.name)
    return None


@dataclass
class ServiceGraph:
    edges: Counter = field(default_factory=Counter)  # (client wl, server wl, port) -> forwarded flows

    @classmethod
    def from_flows(cls, cluster: ClusterPort, flows: Sequence[FlowRecord]) -> ServiceGraph:
        g = cls()
        cache: dict[str, Workload | None] = {}

        def wl(ip: str) -> Workload | None:
            if ip not in cache:
                cache[ip] = workload_of_ip(cluster, ip)
            return cache[ip]

        for f in flows:
            a, b = wl(f.src_ip), wl(f.dst_ip)
            if a and b and a != b:
                g.edges[(a, b, int(f.dst_port))] += 1
        return g

    def dependents(self, server: Workload) -> list[Workload]:
        return sorted({a for (a, b, _p) in self.edges if b == server})

    def as_rows(self) -> list[dict[str, object]]:
        return [{"client": f"{a[0]}/{a[1]}", "server": f"{b[0]}/{b[1]}", "port": p, "flows": n}
                for (a, b, p), n in self.edges.most_common()]


@dataclass(frozen=True)
class RootCause:
    root: str  # subject key of the root incident
    root_incident: str
    symptoms: tuple[str, ...]  # incident ids handled through the root
    symptom_subjects: tuple[str, ...]
    chain: tuple[str, ...]  # workloads from the first client to the root
    reason: str


class RootCauseLocalizer:
    def __init__(self, cluster: ClusterPort, min_clients: int = 2, memory_s: float = 120.0):
        self.cluster, self.min_clients, self.memory_s = cluster, min_clients, memory_s
        self._recent: dict[Workload, tuple[str, str, float]] = {}  # root -> (incident id, subject key, time)

    def _target(self, inc: Incident) -> Workload | None:
        """The workload a connectivity-loss incident cannot reach."""
        votes: Counter = Counter()
        for s in inc.signals:
            if s.is_anomaly and s.domain is Domain.CONNECTIVITY and s.label == "ConnectivityLoss":
                for ip in s.evidence.get("dst_ips", []):
                    w = workload_of_ip(self.cluster, ip)
                    if w:
                        votes[w] += 1
        return votes.most_common(1)[0][0] if votes else None

    def localize(self, incidents: list[Incident], now: float | None = None) -> tuple[list[Incident], list[RootCause]]:
        now = time.time() if now is None else now
        self._recent = {w: v for w, v in self._recent.items() if now - v[2] <= self.memory_s}
        target: dict[str, Workload] = {}  # incident id -> unreachable workload
        client: dict[str, Workload] = {}
        for inc in incidents:
            t = self._target(inc)
            c = workload_of_subject(self.cluster, inc.subject, inc.signals)
            if t and c and t != c:
                target[inc.id], client[inc.id] = t, c
        if not target:
            return incidents, []
        hop = {client[i]: target[i] for i in target}  # client workload -> what it cannot reach

        def root_of(w: Workload) -> tuple[Workload, list[Workload]]:
            path = [w]
            while path[-1] in hop and hop[path[-1]] not in path:  # follow the chain, stop on cycles
                path.append(hop[path[-1]])
            return path[-1], path

        groups: dict[Workload, list[Incident]] = defaultdict(list)
        chains: dict[Workload, list[Workload]] = {}
        for inc in incidents:
            if inc.id in target:
                r, path = root_of(target[inc.id])
                groups[r].append(inc)
                chains[r] = max(chains.get(r, []), [client[inc.id]] + path, key=len)

        by_workload = {workload_of_subject(self.cluster, i.subject, i.signals): i
                       for i in incidents if i.id not in target}
        handled, causes, suppressed = [], [], set()
        for r, symptoms in groups.items():
            root_inc = by_workload.get(r)
            chain = chains[r]
            if root_inc is None and r in self._recent:
                rid, rkey, _ = self._recent[r]  # the same cause is already open: fold, do not page again
                suppressed.update(s.id for s in symptoms)
                causes.append(RootCause(rkey, rid, tuple(s.id for s in symptoms),
                                        tuple(s.subject.key() for s in symptoms),
                                        tuple(f"{w[0]}/{w[1]}" for w in chain),
                                        f"{len(symptoms)} more client alarm(s) for {r[0]}/{r[1]}: same cause as "
                                        f"incident {rid}, which is already open"))
                continue
            if root_inc is None and len(symptoms) < self.min_clients and len(chain) <= 2:
                continue  # one client, no chain: an ordinary connectivity incident
            if root_inc is None:
                root_inc = self._synthetic_root(r, symptoms)
                handled.append(root_inc)
                reason = f"{len(symptoms)} client(s) lost connections to {r[0]}/{r[1]}: the dependency is the cause"
            else:
                reason = f"{r[0]}/{r[1]} has its own incident; {len(symptoms)} client alarm(s) are its symptoms"
            root_inc.symptoms = [s.subject.key() for s in symptoms]
            suppressed.update(s.id for s in symptoms)
            self._recent[r] = (root_inc.id, root_inc.subject.key(), now)
            causes.append(RootCause(root_inc.subject.key(), root_inc.id, tuple(s.id for s in symptoms),
                                    tuple(s.subject.key() for s in symptoms),
                                    tuple(f"{w[0]}/{w[1]}" for w in chain), reason))
        handled = [i for i in incidents if i.id not in suppressed] + handled
        return handled, causes

    def _synthetic_root(self, r: Workload, symptoms: list[Incident]) -> Incident:
        drops: Counter = Counter()
        for inc in symptoms:
            for s in inc.signals:
                if s.domain is Domain.CONNECTIVITY and s.evidence.get("dst_port") is not None:
                    drops[s.evidence["dst_port"]] += int(s.evidence.get("dropped", 1))
        ports = [p for p, _ in drops.most_common()]  # most-dropped first
        subj = Subject(SubjectKind.WORKLOAD, r[1], r[0])
        sig = Signal("root_cause_localizer", Domain.CONNECTIVITY, subj, 1.0, True, "DependencyUnreachable",
                     {"workload": r[1], "clients": [s.subject.key() for s in symptoms], "ports": ports})
        return Incident(subj, [sig])
