"""Connection health from TCP handshakes (Hubble flags): refused, unanswered, slow, and failed fan-out.

Network and connectivity problems. Policy drops were already covered
(connectivity_baseline). This adds the failures a NetworkPolicy does not cause:

  ConnectionRefused   most attempts to a port that USED to accept connections get a RST
                      (process crashed or stopped listening, wrong targetPort after a deploy)
  ConnectionTimeout   most attempts to such a port get no answer at all (pod hung, node or
                      network problem); attempts dropped by policy are not counted here
  HighLatency         the handshake time to a server is far above its own learned baseline
                      (overloaded node, CPU throttling, network delay)
  FailedConnectionFanout   ONE client fails to connect to many different (server, port) pairs in one
                      poll: scanning or brute force against services the contract already allows
  SynFlood            ONE client opens far more connections to one server port in one poll than that
                      server usually gets from ALL clients (at least `flood_min`, and `flood_factor` x
                      its usual total). Found live: a flood the server answers is not refused, not a
                      fan-out, and one new port is too little for the service contract
  DDoS                MANY clients (>= `ddos_clients`) together open far more connections to one server
                      port than its LEARNED usual load (same limit as SynFlood), while no single client
                      floods: the victim server is the subject
Flood and fan-out signals carry `role` (attacker / victim) and `target` (the victim), so a plan can
block an attacker outside the cluster at the victim.

Prediction (before the outage):
  LatencyRising       the handshake time rose in each of the last `rise_polls` polls and, at that pace,
                      crosses the server's limit within `horizon_polls` polls
  FailuresRising      the share of refused or unanswered attempts rose in each of the last polls and is
                      already >= `fail_warn`, but still under the outage level (`fail_share`)

Only ports that accepted connections before can raise the first three alarms: a port scan hits
closed ports and must not look like an outage of the scanned server.
"""
from __future__ import annotations

import statistics
from collections import defaultdict, deque
from typing import Deque, Dict, List, Set, Tuple

from kavach.detectors.base import Detector, HandshakeBatch
from kavach.domain.models import Domain, Signal, Subject, SubjectKind


class ConnectionHealthDetector(Detector):
    name = "tcp_handshake"
    domain = Domain.CONNECTIVITY
    consumes = HandshakeBatch

    def __init__(self, repo, min_attempts: int = 5, fail_share: float = 0.5, fanout: int = 10,
                 learn_polls: int = 6, min_rtt_samples: int = 3, latency_factor: float = 5.0,
                 latency_floor_ms: float = 50.0, z: float = 6.0, flood_min: int = 200, flood_factor: float = 10.0,
                 ddos_clients: int = 3, rise_polls: int = 3, horizon_polls: float = 4.0, fail_warn: float = 0.2):
        super().__init__(repo)
        self.min_attempts, self.fail_share, self.fanout = min_attempts, fail_share, fanout
        self.learn_polls, self.min_rtt_samples = learn_polls, min_rtt_samples
        self.latency_factor, self.latency_floor_ms, self.z = latency_factor, latency_floor_ms, z
        # flood_min: the busiest normal client measured on the demo shop makes 16 new connections per 15 s poll
        self.flood_min, self.flood_factor, self.ddos_clients = flood_min, flood_factor, ddos_clients
        self._load_hist: Dict[Tuple[str, int], Deque[int]] = defaultdict(lambda: deque(maxlen=60))  # attempts/poll
        self._served: Set[Tuple[str, int]] = set()  # (server, port) that accepted connections before
        self._rtt: Dict[Tuple[str, int], Deque[float]] = defaultdict(lambda: deque(maxlen=60))
        self.rise_polls, self.horizon_polls, self.fail_warn = rise_polls, horizon_polls, fail_warn
        self._recent_rtt: Dict[Tuple[str, int], Deque[float]] = defaultdict(lambda: deque(maxlen=rise_polls + 1))
        self._recent_fail: Dict[Tuple[str, int], Deque[float]] = defaultdict(lambda: deque(maxlen=rise_polls))
        # server IP -> (handshake ms now, usual ms), from the last poll: the live latency view (kavach/diagnostics.py)
        # reads it, because metrics-server has no latency at all
        self.last_latency: Dict[str, Tuple[float, float]] = {}
        # (client IP, server IP) -> median handshake ms in the last poll: node-pair view (diagnostics.node_paths)
        self.last_pairs: Dict[Tuple[str, str], float] = {}

    def latency_now(self) -> Dict[str, Tuple[float, float]]:
        return dict(self.last_latency)

    def pairs_now(self) -> Dict[Tuple[str, str], float]:
        return dict(self.last_pairs)

    def _load(self) -> None:
        pass

    def _detect(self, batch: HandshakeBatch) -> List[Signal]:
        per_server: Dict[Tuple[str, int], List[int]] = defaultdict(lambda: [0, 0, 0])
        clients: Dict[Tuple[str, int], Set[str]] = defaultdict(set)
        rtts: Dict[Tuple[str, int], List[float]] = defaultdict(list)
        failed_targets: Dict[str, Set[Tuple[str, int]]] = defaultdict(set)
        pair_rtts: Dict[Tuple[str, str], List[float]] = defaultdict(list)
        for h in batch.stats:
            pair_rtts[(h.src, h.dst)] += list(h.rtt_ms)
        self.last_pairs = {k: round(statistics.median(v), 2) for k, v in pair_rtts.items() if v}
        for h in batch.stats:
            k = (h.dst, int(h.dport))
            a = per_server[k]
            a[0] += h.syn
            a[1] += h.synack
            a[2] += h.rst
            clients[k].add(h.src)
            rtts[k] += list(h.rtt_ms)
            if h.synack == 0 and h.syn > 0:
                failed_targets[h.src].add(k)
        out: List[Signal] = []
        for (srv, port), (n, ok, refused) in per_server.items():
            k = (srv, port)
            known = k in self._served
            unanswered = max(0, n - ok - refused)
            ev = {"server": srv, "port": port, "attempts": n, "accepted": ok, "refused": refused,
                  "unanswered": unanswered, "clients": sorted(clients[k])[:5]}
            if known and n >= self.min_attempts and refused / n >= self.fail_share:
                out.append(Signal(self.name, Domain.CONNECTIVITY, Subject(SubjectKind.IP, srv), 1.0, True,
                                  "ConnectionRefused", {**ev, "meaning": "the port accepted connections before; "
                                                        "now most attempts are refused (nothing listens)"}))
            elif known and n >= self.min_attempts and unanswered / n >= self.fail_share:
                out.append(Signal(self.name, Domain.CONNECTIVITY, Subject(SubjectKind.IP, srv), 1.0, True,
                                  "ConnectionTimeout", {**ev, "meaning": "most attempts get no answer at all "
                                                        "(server hung, node or network problem)"}))
            elif known and n >= self.min_attempts:
                share = (refused + unanswered) / n
                fr = self._recent_fail[k]
                fr.append(share)
                rising = len(fr) == fr.maxlen and all(b > a for a, b in zip(fr, list(fr)[1:]))
                if rising and self.fail_warn <= share < self.fail_share:
                    out.append(Signal(self.name, Domain.CONNECTIVITY, Subject(SubjectKind.IP, srv), 0.7, True,
                                      "FailuresRising", {**ev, "failed_share": round(share, 2), "predicted": True,
                                                         "meaning": "a growing share of connections fails: an outage "
                                                                    "is likely soon"}))
            hist = self._rtt[k]
            now = rtts[k]
            if len(now) >= self.min_rtt_samples and len(hist) >= self.learn_polls:
                med_now = statistics.median(now)
                base = statistics.median(hist)
                if med_now >= self.last_latency.get(srv, (0.0, 0.0))[0]:
                    self.last_latency[srv] = (round(med_now, 2), round(base, 2))
                mad = statistics.median([abs(x - base) for x in hist])
                limit = max(self.latency_floor_ms, base * self.latency_factor, base + self.z * mad)
                if med_now >= limit:
                    out.append(Signal(self.name, Domain.CONNECTIVITY, Subject(SubjectKind.IP, srv), 1.0, True,
                                      "HighLatency", {**ev, "handshake_ms": round(med_now, 1),
                                                      "usual_ms": round(base, 2), "limit_ms": round(limit, 1),
                                                      "meaning": "connections to this server are much slower than usual"}))
                    continue  # do not learn the slow period as normal
                rr = self._recent_rtt[k]
                rr.append(med_now)
                if len(rr) == rr.maxlen and all(b > a for a, b in zip(rr, list(rr)[1:])):
                    pace = (rr[-1] - rr[0]) / (len(rr) - 1)
                    polls = (limit - med_now) / pace if pace > 0 else float("inf")
                    if polls <= self.horizon_polls:
                        out.append(Signal(self.name, Domain.CONNECTIVITY, Subject(SubjectKind.IP, srv), 0.7, True,
                                          "LatencyRising", {**ev, "handshake_ms": round(med_now, 1),
                                                            "usual_ms": round(base, 2), "limit_ms": round(limit, 1),
                                                            "polls_to_limit": round(polls, 1), "predicted": True,
                                                            "meaning": "connections get slower every poll: they will "
                                                                       "be too slow soon"}))
                        continue  # a rising period is not learned as normal
            if len(now) >= self.min_rtt_samples:
                hist.append(statistics.median(now))
            if ok:
                self._served.add(k)
        out += self._floods(batch)
        for src, targets in failed_targets.items():
            if len(targets) >= self.fanout:
                hosts: Dict[str, int] = defaultdict(int)
                for d, _p in targets:
                    hosts[d] += 1
                out.append(Signal(self.name, Domain.NETWORK, Subject(SubjectKind.IP, src), 1.0, True,
                                  "FailedConnectionFanout",
                                  {"failed_targets": len(targets), "examples": [f"{d}:{p}" for d, p in sorted(targets)[:8]],
                                   "role": "attacker", "target": max(hosts, key=lambda h: (hosts[h], h)),
                                   "meaning": "one client failed to connect to many different servers/ports "
                                              "(scanning or brute force)"}))
        return out

    def _floods(self, batch: HandshakeBatch) -> List[Signal]:
        per_client: Dict[Tuple[str, str, int], int] = defaultdict(int)
        for h in batch.stats:
            per_client[(h.src, h.dst, int(h.dport))] += h.syn
        totals: Dict[Tuple[str, int], int] = defaultdict(int)
        clients: Dict[Tuple[str, int], Set[str]] = defaultdict(set)
        flooded: Set[Tuple[str, int]] = set()
        limits: Dict[Tuple[str, int], Tuple[float, float, bool]] = {}
        out: List[Signal] = []
        for (src, srv, port), n in per_client.items():
            k = (srv, port)
            if k not in limits:
                hist = self._load_hist[k]
                usual = statistics.median(hist) if len(hist) >= self.learn_polls else 0.0
                limits[k] = (usual, max(self.flood_min, self.flood_factor * usual), len(hist) >= self.learn_polls)
            usual, limit, _known = limits[k]
            if n >= limit:
                flooded.add(k)
                out.append(Signal(self.name, Domain.NETWORK, Subject(SubjectKind.IP, src), 1.0, True, "SynFlood", {
                    "server": srv, "port": port, "target": srv, "role": "attacker", "attempts": n,
                    "usual_per_poll_all_clients": round(usual, 1), "limit": round(limit, 1),
                    "meaning": "one client opens far more connections to this server than all clients usually do "
                               "(SYN flood or connection exhaustion)"}))
            else:
                totals[k] += n
                clients[k].add(src)
        for k, n in totals.items():
            usual, limit, known = limits[k]
            # many clients at once are normal for a busy server: only a LEARNED normal load can say "flood"
            if known and k not in flooded and n >= limit and len(clients[k]) >= self.ddos_clients:
                flooded.add(k)
                out.append(Signal(self.name, Domain.NETWORK, Subject(SubjectKind.IP, k[0]), 1.0, True, "DDoS", {
                    "server": k[0], "port": k[1], "target": k[0], "role": "victim", "attempts": n,
                    "sources": len(clients[k]), "top_sources": sorted(clients[k], key=lambda c: -per_client[(c, k[0], k[1])])[:5],
                    "usual_per_poll_all_clients": round(usual, 1), "limit": round(limit, 1),
                    "meaning": "many clients together open far more connections to this server than usual "
                               "(distributed flood)"}))
            if k not in flooded:  # a flood is never learned as normal load
                self._load_hist[k].append(n)
        return out
