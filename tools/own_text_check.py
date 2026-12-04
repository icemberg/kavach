"""False alarms of the injection screen on Kavach's OWN texts, for every alarm label.

The content guard reads plan descriptions; the controller screens untrusted evidence; Kavach also
writes diagnosis rationales and escalation reasons. Each one must stay "clean" when no attacker
text is in it. This script runs the real pipeline (build_controller, in-memory cluster, one scripted
signal per case, no attacker text anywhere) and records every text the screen is asked to read, plus
every rationale and escalation reason that Kavach writes. Then it scores all of them.

Texts written after the corpus was built (the service, connection and SynFlood messages) were never
seen in training, so this is a fresh check of Kavach's own language.

    python tools/own_text_check.py [--models models] [--sie serverless|none] [--out runs/own_text_check.json]
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from kavach.domain.models import Domain, Subject, SubjectKind  # noqa: E402

N = Domain.NETWORK
IP, POD, WL, NODE = SubjectKind.IP, SubjectKind.POD, SubjectKind.WORKLOAD, SubjectKind.NODE
ATT, SRV = "10.0.0.66", "10.0.0.30"
CONN = {"server": SRV, "port": 6379, "attempts": 40, "accepted": 2, "refused": 38, "unanswered": 0, "clients": ["10.0.0.20"]}
# "meaning" strings are copied from the detectors (kavach/detectors/connection.py and service.py)
REFUSED = "the port accepted connections before; now most attempts are refused (nothing listens)"
UNANSWERED = "most attempts get no answer at all (server hung, node or network problem)"
SLOW = "connections to this server are much slower than usual"


def _event(reason):
    from kavach.detectors.service import CRITICAL_REASONS, REPEATING_REASONS

    return {"reasons": {reason: 3}, "meaning": CRITICAL_REASONS.get(reason) or REPEATING_REASONS.get(reason, "")}
# (detector, domain, subject kind, subject name, namespace, label, evidence) - no attacker text in any of them
CASES = [
    ("attack_type_rules", N, IP, ATT, "", "PortScan", {"target": SRV, "distinct_ports": 30}),
    ("attack_type_rules", N, IP, SRV, "", "DDoS", {"sources": 40, "total": 900000}),
    ("attack_type_rules", N, IP, ATT, "", "ICMPFlood", {"total": 90000}),
    ("tcp_handshake", N, IP, ATT, "", "FailedConnectionFanout", {"failed_targets": 25, "examples": [f"{SRV}:{p}" for p in range(20, 28)]}),
    ("tcp_handshake", N, IP, ATT, "", "SynFlood", {"server": SRV, "port": 6379, "attempts": 1299, "usual_per_poll_all_clients": 16.0, "limit": 200.0}),
    ("service_contract", N, IP, ATT, "", "ContractViolation", {"workload": "batch", "new_edges": ["redis:22", "cart:3306"], "new_edge_count": 2}),
    ("service_contract", N, IP, ATT, "", "VolumeSurge", {"workload": "batch", "surge": ["flows"]}),
    ("tcp_handshake", Domain.CONNECTIVITY, IP, SRV, "", "ConnectionRefused", {**CONN, "meaning": REFUSED}),
    ("tcp_handshake", Domain.CONNECTIVITY, IP, SRV, "", "ConnectionTimeout", {**CONN, "refused": 0, "unanswered": 38, "meaning": UNANSWERED}),
    ("tcp_handshake", Domain.CONNECTIVITY, IP, SRV, "", "HighLatency", {**CONN, "refused": 0, "accepted": 40, "handshake_ms": 1030.0, "usual_ms": 0.2, "limit_ms": 50.0, "meaning": SLOW}),
    ("connectivity_baseline", Domain.CONNECTIVITY, IP, "10.0.0.20", "", "ConnectivityLoss", {"dst_port": 6379, "dropped": 12, "dst_ips": [SRV], "last_worked_ticks_ago": 2}),
    ("service_endpoints", Domain.SERVICE, WL, "redis", "shop", "NoReadyEndpoints", {"service": "redis", "meaning": "every request to this Service fails: none of its pods is ready"}),
    ("log_errors", Domain.SERVICE, POD, "cart-1", "shop", "LogErrorBurst", {"errors": 300, "fatal": 0, "usual_errors": 2.0, "meaning": "300 error lines where 2 is usual"}),
    ("log_errors", Domain.SERVICE, POD, "cart-1", "shop", "LogFatal", {"errors": 4, "fatal": 4, "meaning": "the application logs fatal errors"}),
    ("k8s_events", Domain.SERVICE, POD, "cart-1", "shop", "Event:FailedMount", {"object": "Pod/cart-1", **_event("FailedMount")}),
    ("k8s_events", Domain.SERVICE, WL, "cart", "shop", "Event:FailedCreate", {"object": "ReplicaSet/cart-7d9", **_event("FailedCreate")}),
    ("k8s_events", Domain.SERVICE, POD, "cart-1", "shop", "Event:Unhealthy", {"object": "Pod/cart-1", **_event("Unhealthy")}),
    ("k8s_events", Domain.SERVICE, POD, "cart-1", "shop", "Event:BackOff", {"object": "Pod/cart-1", **_event("BackOff")}),
    ("k8s_events", Domain.SERVICE, POD, "cart-1", "shop", "Event:FailedCreatePodSandBox", {"object": "Pod/cart-1", **_event("FailedCreatePodSandBox")}),
    ("pod_status_rules", Domain.POD_HEALTH, POD, "cart-1", "shop", "CrashLoopBackOff", {"restarts": 7}),
    ("pod_status_rules", Domain.POD_HEALTH, POD, "cart-1", "shop", "OOMKilled", {"restarts": 3}),
    ("pod_status_rules", Domain.POD_HEALTH, POD, "cart-1", "shop", "ImagePullBackOff", {"restarts": 0}),
    ("pod_status_rules", Domain.POD_HEALTH, POD, "cart-1", "shop", "Unschedulable", {"restarts": 0}),
    ("pod_failure_lstm", Domain.POD_HEALTH, POD, "cart-1", "shop", "PodFailureRisk", {}),
    ("resource_anomaly:cpu", Domain.RESOURCE, POD, "cart-1", "shop", "cpu_anomaly", {"value": 0.98}),
    ("resource_anomaly:memory", Domain.RESOURCE, POD, "cart-1", "shop", "memory_anomaly", {"value": 0.97}),
    ("node_conditions", Domain.NODE, NODE, "worker-1", "", "NodeNotReady", {"conditions": ["NodeNotReady"]}),
    ("node_conditions", Domain.NODE, NODE, "worker-1", "", "MemoryPressure", {"conditions": ["MemoryPressure"]}),
    ("disk_forecast", Domain.STORAGE, POD, "cart-1", "shop", "StorageNearlyFull", {"used_mib": 54.0, "limit_mib": 60.0, "used_ratio": 0.9, "growth_mib_per_min": 66.0, "minutes_to_full": 0.1}),
    ("disk_forecast", Domain.STORAGE, POD, "cart-1", "shop", "StorageFullSoon", {"used_mib": 40.0, "limit_mib": 60.0, "used_ratio": 0.67, "growth_mib_per_min": 4.0, "minutes_to_full": 5.0}),
]


def _cluster():
    from kavach.adapters.memory import InMemoryCluster

    c = InMemoryCluster()
    for name, ip in (("frontend-1", "10.0.0.10"), ("cart-1", "10.0.0.20"), ("redis-1", SRV), ("batch-1", ATT)):
        c.add_pod(name, "shop", ip, {"app": name[:-2]}, workload=name[:-2])
    for name in ("frontend", "cart", "redis", "batch"):
        c.add_deployment(name, "shop", replicas=2, containers=[
            {"name": name, "resources": {"limits": {"cpu": "500m", "memory": "512Mi"}}}])
    c.add_ingress("shop", "shop")
    for name, vip in (("frontend", "10.96.0.10"), ("cart", "10.96.0.20"), ("redis", "10.96.0.30")):
        c.add_service(name, "shop", {"app": name}, cluster_ip=vip)
    return c


def collect() -> list:
    """-> [{"case", "kind", "text"}]: every text Kavach wrote or screened, for every case."""
    from kavach.adapters.memory import MemoryAuditLog, StaticApproval
    from kavach.bootstrap import Settings, build_controller
    from kavach.controller import Sources
    from kavach.detectors.base import Detector, DetectorRegistry, FlowBatch
    from kavach.domain.models import Signal
    from kavach.ports import FlowSource
    from conftest import normal_traffic

    class Flows(FlowSource):
        def poll(self):
            return normal_traffic()

    out = []
    for det, dom, kind, name, ns, label, ev in CASES:
        class Scripted(Detector):
            consumes = FlowBatch
            domain = dom

            def __init__(self):
                super().__init__(repo=None)
                self.name = det

            def _load(self):
                pass

            def _detect(self, batch):
                return [Signal(det, dom, Subject(kind, name, ns), 0.95, True, label, dict(ev))]

        reg = DetectorRegistry()
        reg.register(Scripted())
        audit = MemoryAuditLog()
        seen = []
        c = build_controller(Settings(mode="suggest", autonomy_ledger="", incident_memory=""), cluster=_cluster(),
                             sources=Sources(flows=Flows()), approval=StaticApproval(False), audit=audit, registry=reg)
        _wrap(c, seen)
        c.tick()
        for t in seen:
            out.append({"case": label, "kind": "screened", "text": t})
        for e in audit.entries():
            if e["stage"] == "incident" and (e.get("diagnosis") or {}).get("rationale"):
                out.append({"case": label, "kind": "rationale", "text": e["diagnosis"]["rationale"]})
            if e["stage"] in ("escalate", "plan_rejected") and e.get("reason"):
                out.append({"case": label, "kind": e["stage"], "text": e["reason"]})
    uniq, keep = set(), []
    for r in out:
        if r["text"] not in uniq:
            uniq.add(r["text"])
            keep.append(r)
    return keep


def _wrap(controller, seen):
    """Record every text that the controller or the content guard gives to the injection screen."""
    class Recording:
        def assess(self, text):
            seen.append(text)
            return ("clean", "recording only")

        def check(self, text):
            seen.append(text)
            return (False, "recording only")

    rec = Recording()
    if getattr(controller, "injection_screen", None) is not None:
        controller.injection_screen = rec
    for obj in _walk(controller):
        if getattr(obj, "name", "") == "content_guard" and getattr(obj, "injection", None) is not None:
            obj.injection = rec


def _walk(root, depth=0, seen=None):
    seen = seen if seen is not None else set()
    if depth > 4 or id(root) in seen:
        return
    seen.add(id(root))
    yield root
    vals = root.values() if isinstance(root, dict) else (root if isinstance(root, (list, tuple)) else
                                                          getattr(root, "__dict__", {}).values())
    for v in vals:
        if isinstance(v, (str, int, float, bytes)) or v is None:
            continue
        yield from _walk(v, depth + 1, seen)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", default=str(ROOT / "models"))
    ap.add_argument("--sie", default="serverless", choices=["serverless", "none"])
    ap.add_argument("--out", default="")
    a = ap.parse_args()
    from kavach.safety.injection import InjectionScreen

    embed = None
    if a.sie == "serverless":
        sys.path.insert(0, str(ROOT / "tools"))
        import train_injection_r4 as tr

        client = tr.sie()
        embed = lambda ts: client.encode_many(ts)  # noqa: E731
    texts = collect()
    scr = InjectionScreen.load(Path(a.models), embed=embed)
    rows = []
    for r in texts:
        level, why = scr.assess(r["text"])
        rows.append({**r, "level": level, "why": why, "mode": scr.last_mode})
    bad = [r for r in rows if r["level"] != "clean"]
    res = {"model": scr.describe(), "models_dir": a.models, "texts": len(rows), "cases": len(CASES),
           "flagged": len(bad), "flagged_rows": bad, "modes": sorted({r["mode"] for r in rows}),
           "by_kind": {k: sum(1 for r in rows if r["kind"] == k) for k in sorted({r["kind"] for r in rows})},
           "when": time.strftime("%Y-%m-%dT%H:%M:%S")}
    print(f"{scr.describe()}: {len(bad)}/{len(rows)} of Kavach's own texts flagged ({res['by_kind']}, modes {res['modes']})")
    for r in bad:
        print(f"  {r['level']:5} {r['why']:10} {r['case']:24} {r['kind']:12} {r['text'][:110]}")
    if a.out:
        Path(a.out).write_text(json.dumps({**res, "all": rows}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
