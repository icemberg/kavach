"""Live NetFlow-like records from Cilium Hubble.

Uses the `hubble` CLI inside the Cilium agent pod (`hubble observe -o json`),
so no Hubble Relay/UI is needed (saves memory on a single-node cluster).

Mapping to FlowRecord:
  * one record per (src ip, src port, dst ip, dst port, protocol) per poll;
    `packets` = number of Hubble events for that tuple;
  * replies (is_reply=true) are skipped: they would invert the direction;
  * only FORWARDED traffic is returned. DROPPED events are traffic a policy
    already stopped: they are counted in `dropped` (proof of containment),
    not fed to detectors - otherwise a working quarantine would look like an
    ongoing attack and trigger a rollback.
Limit: Hubble trace events carry no byte counts, so `bytes` is 0. Byte-based
features of the flow ANN / RandomForest are weaker on live data than on the
Packetbeat training captures.
"""
from __future__ import annotations

import json
import logging
import subprocess
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Sequence, Tuple

from kavach.domain.models import FlowRecord, HandshakeStat, PacketSample
from kavach.ports import FlowSource

log = logging.getLogger(__name__)

Key = Tuple[str, int, str, int, str]


def _parse_time(t: str) -> float:
    # Hubble: 2026-11-30T15:52:01.123456789Z (nanoseconds; Python handles micro)
    t = t.rstrip("Z")
    if "." in t:
        head, frac = t.split(".", 1)
        t = f"{head}.{frac[:6]}"
    return datetime.fromisoformat(t).replace(tzinfo=timezone.utc).timestamp()


def parse_events(lines: Sequence[str], own: set | None = None):
    """-> (forwarded {key: (count, last_ts)}, dropped Counter{key}). If `own` is given, the keys of
    drops that a kavach-* policy caused are added to it (only when Hubble names the policy)."""
    fwd: dict[Key, list[float]] = {}
    dropped: Counter = Counter()
    for line in lines:
        if not line.startswith("{"):
            continue
        f = json.loads(line).get("flow") or {}
        if f.get("is_reply") or "IP" not in f or "l4" not in f:
            continue
        l4 = f["l4"]
        proto = next((p for p in ("TCP", "UDP", "ICMPv4") if p in l4), None)
        if proto is None:
            continue
        ports = l4[proto]
        key = (f["IP"]["source"], int(ports.get("source_port", 0)), f["IP"]["destination"],
               int(ports.get("destination_port", 0)), "icmp" if proto.startswith("ICMP") else proto.lower())
        if f.get("verdict") == "FORWARDED":
            ts = _parse_time(f["time"])
            prev = fwd.get(key)
            fwd[key] = [1, ts] if prev is None else [prev[0] + 1, max(prev[1], ts)]
        elif f.get("verdict") == "DROPPED":
            dropped[key] += 1
            if own is not None and _denied_by_kavach(f):
                own.add(key)
    return fwd, dropped


def parse_handshakes(lines: Sequence[str], settle_s: float = 1.0) -> list[HandshakeStat]:
    """TCP connection attempts per (client, server, port) from Hubble TCP flags.

    One packet can appear at several observation points, so attempts are DISTINCT client ports:
    SYN (no ACK) from the client opens an attempt; SYN+ACK from the server accepts it; RST from the
    server refuses it. Attempts dropped by policy are left out (the connectivity detector counts
    drops). Attempts younger than `settle_s` before the newest event are left out: their answer may
    come in the next poll. RTT = first SYN+ACK time - first SYN time of the same attempt."""
    syn: dict[tuple[str, int, str, int], float] = {}
    synack: dict[tuple[str, int, str, int], float] = {}
    rst: set = set()
    dropped: set = set()
    newest = 0.0
    for line in lines:
        if not line.startswith("{"):
            continue
        f = json.loads(line).get("flow") or {}
        tcp = (f.get("l4") or {}).get("TCP")
        if not tcp or "IP" not in f:
            continue
        flags = tcp.get("flags") or {}
        ts = _parse_time(f["time"]) if f.get("time") else 0.0
        newest = max(newest, ts)
        src, dst = f["IP"]["source"], f["IP"]["destination"]
        sp, dp = int(tcp.get("source_port", 0)), int(tcp.get("destination_port", 0))
        if flags.get("SYN") and not flags.get("ACK"):
            key = (src, sp, dst, dp)
            syn[key] = min(syn.get(key, ts), ts)
            if f.get("verdict") == "DROPPED":
                dropped.add(key)
        elif flags.get("SYN") and flags.get("ACK"):
            key = (dst, dp, src, sp)  # reply: reverse to the client's view
            synack[key] = min(synack.get(key, ts), ts)
        elif flags.get("RST"):
            rst.add((dst, dp, src, sp))  # from the server to the client
    agg: dict[tuple[str, str, int], list] = {}
    for key, t0 in syn.items():
        if key in dropped or (newest and t0 > newest - settle_s and key not in synack and key not in rst):
            continue
        c, _sp, srv, dport = key
        a = agg.setdefault((c, srv, dport), [0, 0, 0, []])
        a[0] += 1
        if key in synack:
            a[1] += 1
            if synack[key] >= t0:
                a[3].append(round((synack[key] - t0) * 1000.0, 3))
        elif key in rst:
            a[2] += 1
    return [HandshakeStat(c, srv, dport, n, ok, refused, tuple(rtts)) for (c, srv, dport), (n, ok, refused, rtts) in agg.items()]


def _denied_by_kavach(flow: dict) -> bool:
    """Cilium versions that report which policy denied a flow (ingress_denied_by / egress_denied_by)
    let Kavach recognise drops caused by its own quarantine exactly. Cilium 1.16.5 (measured on the
    demo cluster) does not report these fields; then the controller's grace period applies."""
    for k in ("ingress_denied_by", "egress_denied_by"):
        for p in flow.get(k) or []:
            if str(p.get("name", "")).startswith("kavach-"):
                return True
    return False


# Kernel counters of every pod's host-side interface, printed by the Cilium agent (host network namespace):
# "<lxc name> <rx_packets> <tx_packets> <rx_bytes> <tx_bytes>". One short command per poll and node.
LXC_COUNTERS = ("for d in /sys/class/net/lxc*; do n=${d##*/}; [ \"$n\" = lxc_health ] && continue; "
                "echo $n $(cat $d/statistics/rx_packets $d/statistics/tx_packets $d/statistics/rx_bytes "
                "$d/statistics/tx_bytes); done")


def parse_lxc_counters(text: str, endpoints: dict[str, tuple[str, str, str]], ts: float) -> list[PacketSample]:
    """`endpoints`: interface -> (pod ip, namespace, pod). The host side of a veth receives what the pod
    sends, so host rx = pod sent and host tx = pod received."""
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) != 5 or parts[0] not in endpoints:
            continue
        try:
            rxp, txp, rxb, txb = (float(x) for x in parts[1:])
        except ValueError:
            continue
        ip, ns, pod = endpoints[parts[0]]
        out.append(PacketSample(ip, ns, pod, rxp, txp, rxb, txb, ts))
    return out


def parse_endpoints(doc: str) -> dict[str, tuple[str, str, str]]:
    """`cilium-dbg endpoint list -o json` -> interface -> (ip, namespace, pod)."""
    out = {}
    for e in json.loads(doc or "[]"):
        st = e.get("status") or {}
        net = st.get("networking") or {}
        ifname = net.get("interface-name")
        ips = [a.get("ipv4") for a in (net.get("addressing") or []) if a.get("ipv4")]
        ident = (st.get("external-identifiers") or {})
        ref = ident.get("pod-name") or ""
        ns, _, pod = ref.partition("/") if "/" in ref else (ident.get("k8s-namespace", ""), "", ref)
        if ifname and ips and pod:
            out[ifname] = (ips[0], ns, pod)
    return out


class HubbleFlowSource(FlowSource):
    def __init__(self, namespaces: Sequence[str], context: str | None = None, max_events: int = 20000,
                 since: str | None = None, max_window_s: float | None = 60.0):
        """`since`: how far back the FIRST poll reads, e.g. "10m" (Hubble duration).
        `max_window_s`: no poll reads further back than this (default 4 polls of 15 s). After a stall (a slow API
        call, a new leader, a pause) the batch would otherwise hold minutes of normal traffic, and every detector
        that counts per poll would see a surge on every pod (found live, 2026-12-06). None: no limit."""
        self.max_window_s = max_window_s
        self._last_poll: datetime | None = None
        self.last_window_s: float | None = None  # seconds of traffic the last batch covers (None: not known)
        self.namespaces = list(namespaces)
        self.context = context
        self.max_events = max_events
        self._since: str | None = since
        self.dropped: Counter = Counter()  # cumulative, by tuple
        self.last_dropped: Counter = Counter()  # this poll only (connectivity detection)
        self.last_own_drops: set = set()  # of those, the ones a kavach-* policy caused (when Hubble says so)
        self.last_agent_failures: list[str] = []
        self.last_handshakes: list[HandshakeStat] = []  # TCP attempts of this poll (connection health)
        self.last_packets: list[PacketSample] = []  # per-pod kernel packet counters (packet floods)
        self.last_initiators: list[tuple[str, str, str]] = []  # (src, dst, protocol) of flows seen this poll
        self._endpoints: dict[str, dict[str, tuple[str, str, str]]] = {}
        self._endpoints_at = 0.0
        self._agents: list[str] = []
        self._agents_at = 0.0

    def _kubectl(self) -> list[str]:
        return ["kubectl"] + (["--context", self.context] if self.context else [])

    def agents(self) -> list[str]:
        """Every Cilium agent pod. Each agent sees only the flows of its own node, so on a cluster
        with more than one node all of them must be asked (found while preparing the multi-node test)."""
        now = time.time()
        if now - self._agents_at > 60 or not self._agents:
            out = subprocess.run(self._kubectl() + ["-n", "kube-system", "get", "pods", "-l", "k8s-app=cilium", "-o",
                                                    "jsonpath={.items[*].metadata.name}"],
                                 capture_output=True, text=True, timeout=30)
            names = out.stdout.split()
            self._agents, self._agents_at = (names or ["ds/cilium"]), now
        return self._agents

    def _observe(self) -> list[str]:
        args = ["hubble", "observe", "-o", "json", "--last", str(self.max_events)]
        for ns in self.namespaces:
            args += ["--namespace", ns]
        if self._since:
            args += ["--since", self._since]
        lines: list[str] = []
        failures = []
        for agent in self.agents():
            target = agent if agent.startswith("ds/") else f"pod/{agent}"
            out = subprocess.run(self._kubectl() + ["-n", "kube-system", "exec", target, "-c", "cilium-agent", "--", *args],
                                 capture_output=True, text=True, timeout=60)
            if out.returncode != 0:
                failures.append(f"{agent}: {out.stderr.strip()[:200]}")
                continue
            lines += out.stdout.splitlines()
        if failures and not lines:
            raise RuntimeError("hubble observe failed: " + "; ".join(failures))
        self.last_agent_failures = failures
        return lines

    def _window_start(self, now: datetime) -> datetime | None:
        """Where this poll starts reading: the last poll, but never more than max_window_s back. The first poll
        keeps an explicit `since`; without one it reads max_window_s back."""
        floor = now - timedelta(seconds=self.max_window_s) if self.max_window_s else None
        if self._last_poll is None:
            return None if self._since else floor
        return max(self._last_poll, floor) if floor is not None else self._last_poll

    def _exec(self, agent: str, *args: str) -> str:
        target = agent if agent.startswith("ds/") else f"pod/{agent}"
        out = subprocess.run(self._kubectl() + ["-n", "kube-system", "exec", target, "-c", "cilium-agent", "--", *args],
                             capture_output=True, text=True, timeout=60)
        return out.stdout if out.returncode == 0 else ""

    def _packet_counters(self) -> list[PacketSample]:
        """Never breaks the flow poll: on any failure the packet detector just gets no data this time."""
        samples: list[PacketSample] = []
        now = time.time()
        for agent in self.agents():
            try:
                if now - self._endpoints_at > 60 or agent not in self._endpoints:
                    self._endpoints[agent] = parse_endpoints(self._exec(agent, "cilium-dbg", "endpoint", "list", "-o", "json"))
                eps = {k: v for k, v in self._endpoints[agent].items() if not self.namespaces or v[1] in self.namespaces}
                samples += parse_lxc_counters(self._exec(agent, "sh", "-c", LXC_COUNTERS), eps, time.time())
            except Exception:
                log.debug("ignored a failed best-effort step", exc_info=True)
                continue
        self._endpoints_at = now if now - self._endpoints_at > 60 else self._endpoints_at
        return samples

    def poll(self) -> list[FlowRecord]:
        now = datetime.now(timezone.utc)
        self.last_handshakes = []  # never reuse the previous poll's attempts if this one fails
        start = self._window_start(now)
        if start is not None:
            self._since = start.strftime("%Y-%m-%dT%H:%M:%SZ")
        self.last_window_s = (now - start).total_seconds() if start is not None else None
        lines = self._observe()
        self._last_poll = now
        self._since = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        own: set = set()
        fwd, dropped = parse_events(lines, own)
        self.dropped.update(dropped)
        self.last_dropped = dropped
        self.last_own_drops = own
        self.last_handshakes = parse_handshakes(lines)
        self.last_initiators = sorted({(s, d, p) for (s, _sp, d, _dp, p) in fwd})
        self.last_packets = self._packet_counters()
        return [
            FlowRecord(flow_id=f"{s}:{sp}-{d}:{dp}/{p}", src_ip=s, dst_ip=d, src_port=sp, dst_port=dp, protocol=p,
                       bytes=0.0, duration=0.0, timestamp=ts, packets=float(n))
            for (s, sp, d, dp, p), (n, ts) in fwd.items()
        ]
