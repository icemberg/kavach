"""Live check of the latency view on a real cluster (minikube + Cilium/Hubble).

metrics-server has no latency, so Kavach's live latency view takes the handshake times that its tcp_handshake
detector learns per server from Hubble flows. This check uses the shop of tools/service_net_eval.py:
  1. the controller learns the normal handshake times (8 ticks of 15 s);
  2. the "latency" fault: inside the web pod every second SYN to port 8080 is dropped, so most connects wait ~1 s;
  3. when HighLatency is raised, the live reader's service_dependencies must say "single origin web ... own network"
     (one slow pod, its CPU unchanged), not a node.
The fault is undone at the end.

    python tools/latency_live.py
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]

import service_net_eval as sne  # noqa: E402  (the shop manifest, kubectl helper and the latency fault)


def main() -> int:
    from kavach.adapters.hubble import HubbleFlowSource
    from kavach.adapters.k8s_reader import LiveReader
    from kavach.adapters.k8s_sources import KubernetesPodSource, KubernetesResourceSource
    from kavach.adapters.kubernetes import KubernetesCluster
    from kavach.adapters.memory import MemoryAuditLog, StaticApproval
    from kavach.bootstrap import Settings, build_controller
    from kavach.controller import Sources

    run = ROOT / "runs" / f"latency_live_{time.strftime('%Y%m%d-%H%M%S')}"
    run.mkdir(parents=True, exist_ok=True)
    sne.kubectl("apply", "-f", "-", input_text=sne.MANIFEST, check=True)
    sne.kubectl("-n", sne.NS, "wait", "--for=condition=Available", "deploy", "--all", "--timeout=180s")
    ns = [sne.NS]
    audit = MemoryAuditLog()
    settings = Settings(mode="observe", autonomy_ledger="", incident_memory="", learned_fixes="", learn_fixes=False,
                        fix_debts="", investigations_per_hour=0, detectors=["tcp_handshake", "service_contract"])
    c = build_controller(settings, cluster=KubernetesCluster(), audit=audit, approval=StaticApproval(False),
                         sources=Sources(flows=HubbleFlowSource(ns, context=sne.CTX, since="30s"),
                                         pods=KubernetesPodSource(ns), resources=KubernetesResourceSource(ns)))
    reader = LiveReader()
    dets = {n: c.registry.get(n) for n in ('tcp_handshake', 'service_contract')}
    reader.connect(latency=dets["tcp_handshake"].latency_now, dependencies=lambda: dets["service_contract"].edges)

    def tick():
        t0 = time.time()
        c.tick()
        time.sleep(max(0.0, 15 - (time.time() - t0)))
        return sorted({f"{s.detector}:{s.label}:{s.subject.key()}" for s in c.last_signals if s.is_anomaly})

    print("learning 8 ticks ...", flush=True)
    for _ in range(8):
        tick()
    before = reader.service_dependencies(sne.NS)
    what, det, label, start, undo = sne.FAULTS["latency"]
    print(f"fault: {what}", flush=True)
    start()
    t0, alarm, view = time.time(), None, None
    try:
        for _ in range(10):
            alarms = tick()
            if any(":HighLatency:" in a for a in alarms):
                alarm = alarms
                view = reader.service_dependencies(sne.NS)
                break
    finally:
        undo()
    report = {"before": before.get("problems"), "alarm": alarm, "seconds": round(time.time() - t0),
              "view_problems": (view or {}).get("problems"), "latency_now": dets["tcp_handshake"].latency_now()}
    (run / "report.json").write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
    print(json.dumps(report, indent=1, default=str))
    print(f"wrote {run / 'report.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
