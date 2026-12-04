"""Packet floods from the kernel's per-pod packet counters.

Hubble cannot count a flood that uses one long flow: Cilium aggregates monitor events per connection
(measured 2026-12-03: a ping flood of 408,127 packets in 6 s gave 4 Hubble events). The kernel counts
every packet on each pod's host-side interface, so this detector reads those counters (see
HubbleFlowSource.last_packets) and compares each pod's packet rate with its OWN learned rate.

  PacketFlood (role attacker)  the pod SENDS at flood rate (at least half of what it receives), and it
                               started the flows to the pod that receives them (Hubble), or its traffic
                               is one-way
  PacketFlood (role victim)    the pod receives far more than usual from outside the cluster or from
                               many senders, and no pod in the cluster explains it
  PacketFlood (role unknown)   both ends surge and Hubble did not say who started: a person decides

A surge needs at least `floor_pps` packets per second AND `factor` x the pod's usual rate (measured:
normal pods about 10 packets/s, a ping flood 70,000). While a pod's rate is still being learned, only
`new_pod_factor` x the floor counts. A flood is never learned as normal.
"""
from __future__ import annotations

import statistics
from collections import defaultdict, deque
from typing import Deque, Dict, List, Set, Tuple

from kavach.detectors.base import Detector, PacketBatch
from kavach.domain.models import Domain, PacketSample, Signal, Subject, SubjectKind


class PacketRateDetector(Detector):
    name = "packet_rate"
    domain = Domain.NETWORK
    consumes = PacketBatch

    def __init__(self, repo, floor_pps: float = 2000.0, factor: float = 20.0, learn_polls: int = 6,
                 one_way: float = 10.0, new_pod_factor: float = 10.0):
        super().__init__(repo)
        self.floor_pps, self.factor, self.learn_polls, self.one_way = floor_pps, factor, learn_polls, one_way
        # A pod without a learned rate is learned first; it alarms only far above the floor (a busy new
        # server must not be flagged, and must not stay flagged because it was never learned).
        self.new_pod_floor = floor_pps * new_pod_factor
        self._last: Dict[str, PacketSample] = {}
        self._hist: Dict[str, Deque[float]] = defaultdict(lambda: deque(maxlen=60))

    def _load(self) -> None:
        pass

    def _rates(self, batch: PacketBatch) -> Dict[str, Tuple[float, float, PacketSample]]:
        rates = {}
        for smp in batch.samples:
            prev = self._last.get(smp.ip)
            self._last[smp.ip] = smp
            if prev is None:
                continue
            dt = smp.timestamp - prev.timestamp
            ds, dr = smp.sent_packets - prev.sent_packets, smp.recv_packets - prev.recv_packets
            if dt <= 0 or ds < 0 or dr < 0:  # counters went down: a new interface (pod restarted)
                continue
            rates[smp.ip] = (ds / dt, dr / dt, smp)
        return rates

    def _detect(self, batch: PacketBatch) -> List[Signal]:
        surging: Dict[str, Tuple[float, float, PacketSample, float, float]] = {}
        for ip, (rs, rr, smp) in self._rates(batch).items():
            hist = self._hist[ip]
            peak = max(rs, rr)
            if len(hist) < self.learn_polls:  # still learning this pod
                limit, usual = self.new_pod_floor, 0.0
                if peak >= limit:
                    surging[ip] = (rs, rr, smp, usual, limit)
                else:
                    hist.append(peak)
                continue
            usual = statistics.median(hist)
            limit = max(self.floor_pps, self.factor * usual)
            if peak >= limit:
                surging[ip] = (rs, rr, smp, usual, limit)
            else:
                hist.append(peak)  # learn only from normal polls
        if not surging:
            return []
        started: Dict[str, Set[Tuple[str, str]]] = defaultdict(set)
        into: Dict[str, Set[str]] = defaultdict(set)
        for src, dst, proto in batch.initiators:
            started[src].add((dst, proto))
            into[dst].add(src)

        out: List[Signal] = []
        attackers: Set[str] = set()
        answered: Set[str] = set()  # pods that only answer an attacker in the cluster
        for ip, (rs, rr, smp, usual, limit) in surging.items():
            # The sender of a flood sends at flood rate itself: an attacked pod that only answers (echo
            # replies are not flows it starts; ICMP errors are, but the kernel rate-limits them) is no attacker.
            sends_flood = rs >= limit and rs >= 0.5 * rr
            peers = sorted({d for d, _p in started[ip] if d in surging and d != ip}) if sends_flood else []
            one_way = rs >= limit and rs >= self.one_way * max(rr, 1.0)
            if not (peers or one_way):
                continue
            target = peers[0] if peers else max((x for x in surging if x != ip), key=lambda x: surging[x][1], default="")
            attackers.add(ip)
            answered.update(peers or ([target] if target else []))
            out.append(self._signal(smp, "attacker", target, rs, rr, usual, limit,
                                    protocols=sorted({p for d, p in started[ip] if not peers or d in peers})))
        for ip, (rs, rr, smp, usual, limit) in surging.items():
            if ip in attackers or ip in answered or into[ip] & attackers:
                continue
            receiving = rr >= limit and (rr >= self.one_way * max(rs, 1.0) or into[ip])
            role = "victim" if receiving else "unknown"
            out.append(self._signal(smp, role, ip if role == "victim" else "", rs, rr, usual, limit,
                                    sources=sorted(into[ip])[:5]))
        return out

    def _signal(self, smp: PacketSample, role: str, target: str, rs: float, rr: float, usual: float, limit: float,
                **extra) -> Signal:
        meaning = {"attacker": "this pod sends a flood of packets far above its usual rate",
                   "victim": "this pod receives a flood of packets far above its usual rate",
                   "unknown": "a flood of packets far above the usual rate, sender not known"}[role]
        ev = {"role": role, "pod": f"{smp.namespace}/{smp.pod}", "sent_pps": round(rs), "recv_pps": round(rr),
              "usual_pps": round(usual, 1), "limit_pps": round(limit), "meaning": meaning, **extra}
        if target:
            ev["target"] = target
        return Signal(self.name, Domain.NETWORK, Subject(SubjectKind.IP, smp.ip), 1.0, True, "PacketFlood", ev)
