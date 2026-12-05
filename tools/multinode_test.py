"""Multi-node behaviour of Kavach on a two-node minikube cluster (profile kavach-mn).

Checks (each PASS/FAIL, written to runs/multinode_<ts>.json):
  A  flows from pods on BOTH nodes reach Kavach (each Cilium agent sees only its own node)
  B  cordon the worker: Kavach notices the node change and does not act on its own
  C  drain the worker: pods move to the other node; no false pod-failure incident for them
  D  stop the worker's kubelet: NodeNotReady is detected and sent to a person, not "fixed"
The agent runs in suggest mode (it plans, but nothing is changed), with the detectors that
need no large model (node, pod status, connectivity, service contract), to fit in memory.

    minikube node add -p kavach          # a second node for the existing demo cluster
    python tools/multinode_test.py       # --profile / --worker to change
    minikube node delete m02 -p kavach   # back to one node
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kavach.adapters.hubble import HubbleFlowSource  # noqa: E402
from kavach.adapters.k8s_sources import KubernetesNodeSource, KubernetesPodSource  # noqa: E402
from kavach.adapters.kubernetes import KubernetesCluster  # noqa: E402
from kavach.adapters.memory import JsonlAuditLog, StaticApproval  # noqa: E402
from kavach.bootstrap import Settings, build_controller  # noqa: E402
from kavach.controller import Sources  # noqa: E402

import argparse  # noqa: E402

_ap = argparse.ArgumentParser()
_ap.add_argument("--profile", default="kavach")
_ap.add_argument("--worker", default="m02", help="minikube node name of the worker (minikube node list)")
_ap.add_argument("--only-d", action="store_true", help="run only check D (node NotReady), with the node watcher only")
_ap.add_argument("--cordon-live", action="store_true",
                 help="check E: enforce mode, the test approves (as a person would): NotReady worker -> cordon_node "
                      "applied, new pods avoid it, the recorded undo (uncordon) restores it")
_args, _ = _ap.parse_known_args()
PROFILE, CTX, NS, TICK = _args.profile, _args.profile, "shop", 15.0
WORKER = f"{PROFILE}-{_args.worker}"  # Kubernetes node name
results = []


def sh(*cmd, timeout=300):
    out = subprocess.run(list(cmd), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    return (out.stdout + out.stderr).strip()


def kubectl(*args, timeout=300):
    return sh("kubectl", "--context", CTX, *args, timeout=timeout)


def check(name, ok, detail=""):
    results.append({"check": name, "pass": bool(ok), "detail": detail})
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}", flush=True)


def pods_by_node():
    doc = json.loads(kubectl("-n", NS, "get", "pods", "-o", "json"))
    return {p["metadata"]["name"]: (p["spec"].get("nodeName"), p["status"].get("podIP"), p["status"].get("phase"))
            for p in doc["items"]}


def main() -> int:
    if sh("kubectl", "config", "current-context") != CTX:
        print(f"refusing: kubectl's current context must be {CTX} (the agent's client follows it)")
        return 2
    run_dir = ROOT / "runs" / ("multinode-" + time.strftime("%Y%m%d-%H%M%S"))
    audit = JsonlAuditLog(run_dir / "audit.jsonl")
    flows = HubbleFlowSource([NS], context=CTX)
    dets = ["node_conditions"] if _args.only_d else ["node_conditions", "pod_status_rules", "connectivity_baseline",
                                                      "service_contract"]
    settings = Settings(mode="suggest", detectors=dets, incident_memory="", autonomy_ledger="")
    sources = Sources(nodes=KubernetesNodeSource()) if _args.only_d else         Sources(flows=flows, pods=KubernetesPodSource([NS]), nodes=KubernetesNodeSource())
    c = build_controller(settings, cluster=KubernetesCluster(), audit=audit, approval=StaticApproval(False), sources=sources)

    def ticks(n, label):
        reports = []
        for i in range(n):
            t0 = time.time()
            r = c.tick()
            reports.append(r)
            bits = {k: len(v) for k, v in r.__dict__.items() if isinstance(v, list) and v}
            print(f"  [{label} t{i}] {bits or 'quiet'}", flush=True)
            time.sleep(max(0.0, TICK - (time.time() - t0)))
        return reports

    def incidents_since(ts, prefix=""):
        return [e for e in audit.entries() if e["stage"] == "incident" and e["ts"] >= ts and e["subject"].startswith(prefix)]

    if _args.only_d:
        return check_d(c, audit, incidents_since, run_dir)
    if _args.cordon_live:
        return check_e(run_dir)

    # ---- A: both nodes visible
    layout = pods_by_node()
    nodes_with_pods = sorted({n for n, _ip, _ph in layout.values() if n})
    ip_node = {ip: n for n, ip, _ph in layout.values() if ip}
    ticks(4, "warm-up")
    seen_nodes = set()
    for _ in range(3):
        for f in flows.poll():
            if f.src_ip in ip_node:
                seen_nodes.add(ip_node[f.src_ip])
        time.sleep(5)
    check("A flows from pods on every node reach Kavach", len(nodes_with_pods) >= 2 and seen_nodes >= set(nodes_with_pods),
          f"pods on {nodes_with_pods}, flows seen from {sorted(seen_nodes)}, agents {flows.agents()}")

    # ---- B: cordon
    t = time.time()
    kubectl("cordon", WORKER)
    ticks(4, "cordon")
    acted = [e for e in audit.entries() if e["stage"] == "execute" and e["ts"] >= t and not e.get("dry_run")]
    check("B a cordoned node is not 'fixed' by the agent", not acted, f"{len(incidents_since(t))} incident(s), no change")

    # ---- C: drain
    moved = [p for p, (n, _ip, _ph) in layout.items() if n == WORKER]
    t = time.time()
    kubectl("drain", WORKER, "--ignore-daemonsets", "--delete-emptydir-data", "--force", "--timeout=180s", timeout=240)
    ticks(8, "drain")
    after = pods_by_node()
    on_worker = [p for p, (n, _ip, ph) in after.items() if n == WORKER and ph == "Running"]
    false_pod = [e["subject"] for e in incidents_since(t, "pod:") if e.get("diagnosis", {}).get("category") == "pod_failure"]
    apps = lambda pods: {p.rsplit("-", 2)[0] for p, (_n, _ip, ph) in pods.items() if ph == "Running"}  # noqa: E731
    lost = apps(layout) - apps(after)  # an app that had a running pod before the drain and has none now
    check("C drained pods are rescheduled on the other node", not on_worker and not lost,
          f"moved {len(moved)} pod(s); running on the worker now: {on_worker}; apps without a running pod: {sorted(lost)}")
    check("C a drain is not reported as pod failures", not false_pod, f"pod-failure incidents: {false_pod}")
    kubectl("uncordon", WORKER)

    return check_d(c, audit, incidents_since, run_dir)


def check_d(c, audit, incidents_since, run_dir) -> int:
    # ---- D: worker NotReady
    t = time.time()
    sh("minikube", "-p", PROFILE, "ssh", "-n", _args.worker, "--", "sudo", "systemctl", "stop", "kubelet", timeout=120)
    detected_at = None
    for i in range(16):
        t0 = time.time()
        c.tick()
        node_inc = incidents_since(t, f"node:")
        if node_inc and detected_at is None:
            detected_at = round(time.time() - t)
        if detected_at is not None:
            break
        time.sleep(max(0.0, TICK - (time.time() - t0)))
    esc = [e for e in audit.entries() if e["stage"] == "escalate" and e["ts"] >= t and e["subject"].startswith("node:")]
    sh("minikube", "-p", PROFILE, "ssh", "-n", _args.worker, "--", "sudo", "systemctl", "start", "kubelet", timeout=120)
    check("D a NotReady worker is detected", detected_at is not None, f"after {detected_at} s")
    check("D a NotReady worker is sent to a person", bool(esc), esc[0]["reason"][:140] if esc else "no escalation")

    out = ROOT / "runs" / f"multinode_{time.strftime('%Y%m%d-%H%M%S')}.json"
    out.write_text(json.dumps({"results": results, "audit": str(run_dir)}, indent=1))
    passed = sum(r["pass"] for r in results)
    print(f"\n{passed}/{len(results)} multi-node checks passed; wrote {out}")
    return 0 if passed == len(results) else 1


def check_e(run_dir) -> int:
    """E: the cordon_node fix, live. Enforce mode; StaticApproval(True) stands in for the person who approves."""
    audit = JsonlAuditLog(run_dir / "audit.jsonl")
    settings = Settings(mode="enforce", detectors=["node_conditions"], incident_memory="", autonomy_ledger="")
    c = build_controller(settings, cluster=KubernetesCluster(), audit=audit, approval=StaticApproval(True),
                         sources=Sources(nodes=KubernetesNodeSource()))
    unschedulable = lambda: kubectl("get", "node", WORKER, "-o", "jsonpath={.spec.unschedulable}") == "true"  # noqa: E731
    if unschedulable():
        kubectl("uncordon", WORKER)
    t = time.time()
    sh("minikube", "-p", PROFILE, "ssh", "-n", _args.worker, "--", "sudo", "systemctl", "stop", "kubelet", timeout=120)
    executed, planned_at = None, None
    try:
        for i in range(20):
            t0 = time.time()
            c.tick()
            ex = [e for e in audit.entries() if e["stage"] == "execute" and e["ts"] >= t and e.get("remedy") == "cordon_node"]
            if ex:
                executed, planned_at = ex[0], round(time.time() - t)
                break
            time.sleep(max(0.0, TICK - (time.time() - t0)))
        check("E NotReady worker -> cordon_node planned, approved and applied", bool(executed) and not executed.get("dry_run"),
              f"after {planned_at} s" if executed else "no cordon_node executed")
        check("E the worker is unschedulable after the fix", unschedulable())
        kubectl("-n", NS, "create", "deployment", "kv-cordon-probe", "--image=busybox:1.36", "--replicas=2", "--",
                "sleep", "600")
        kubectl("-n", NS, "rollout", "status", "deploy/kv-cordon-probe", "--timeout=120s", timeout=150)
        placed = sh("kubectl", "--context", CTX, "-n", NS, "get", "pods", "-l", "app=kv-cordon-probe", "-o",
                    "jsonpath={range .items[*]}{.spec.nodeName}{' '}{end}").split()
        check("E new pods go to the healthy node, not the cordoned one", placed and WORKER not in placed, f"placed on {placed}")
        undo = (executed or {}).get("undo") or []
        check("E the audit log records how to undo it", any("uncordon" in str(u) or "unschedulable" in str(u) for u in undo),
              str(undo)[:160])
    finally:
        sh("minikube", "-p", PROFILE, "ssh", "-n", _args.worker, "--", "sudo", "systemctl", "start", "kubelet", timeout=120)
        kubectl("-n", NS, "delete", "deployment", "kv-cordon-probe", "--ignore-not-found")
        if unschedulable():
            kubectl("uncordon", WORKER)  # the recorded undo
    check("E after the undo the worker takes pods again", not unschedulable())
    out = ROOT / "runs" / f"multinode_cordon_{time.strftime('%Y%m%d-%H%M%S')}.json"
    out.write_text(json.dumps({"results": results, "audit": str(run_dir)}, indent=1))
    passed = sum(r["pass"] for r in results)
    print(f"\n{passed}/{len(results)} cordon checks passed; wrote {out}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
