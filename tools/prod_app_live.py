"""Kavach on a production-grade open-source application: Google's Online Boutique (11 services) on a Cilium cluster,
faults injected with kubectl and Chaos Mesh, Kavach run through its real CLI (`python -m kavach live`).

The driver does not import the controller: it starts the product the way an operator does, injects one fault at a
time, watches the audit log Kavach writes, checks the shop's health from inside the cluster, and puts the fault back
when Kavach did not fix it. Every result comes from the audit log and from the cluster, not from the driver's hopes.

    python tools/prod_app_live.py --context kavach-prod --namespace boutique [--only bad_rollout,selector_typo]

Needs: the shop deployed (data/external/online_boutique/kubernetes-manifests.yaml, v0.10.3), Chaos Mesh for the
stress and pod-kill faults, SIE_API_KEY for the investigator. `--approve` stands in for the person who approves.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNS = ROOT / "runs"
SHOP_DEPLOYMENTS = ("adservice", "cartservice", "checkoutservice", "currencyservice", "emailservice", "frontend",
                    "paymentservice", "productcatalogservice", "recommendationservice", "shippingservice", "redis-cart")
DONE = ("verify_eventual", "rollback", "escalate", "plan_rejected")


def kubectl(ctx: str, *args: str, input_text: str | None = None, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(["kubectl", "--context", ctx, *args], input=input_text, capture_output=True, text=True,
                          timeout=timeout)


def chaos(kind: str, name: str, ns: str, spec: str) -> str:
    return (f"apiVersion: chaos-mesh.org/v1alpha1\nkind: {kind}\nmetadata:\n  name: {name}\n  namespace: {ns}\n"
            f"spec:\n{spec}")


def faults(ns: str, ctx: str = "") -> list[dict]:
    """Each fault: how to inject it, how to put it back, and what a good agent does."""
    pc = "productcatalogservice"
    node = f"{ctx}-m03"  # a worker of a multi-node minikube profile (only used with --only node_down)
    return [
        {"name": "node_down", "target": node, "expect": "NodeNotReady; the node cordoned (other nodes are ready), verified",
         "shell": [["minikube", "node", "stop", "m03", "-p", ctx]],
         "unshell": [["minikube", "node", "start", "m03", "-p", ctx], ["kubectl", "--context", ctx, "uncordon", node]],
         "revert": [], "wait_s": 480},
        {"name": "bad_rollout", "target": "productcatalogservice", "expect": "the change is named; rollout_undo, verified",
         "inject": [["set", "image", f"deploy/{pc}", f"server=us-central1-docker.pkg.dev/google-samples/"
                     f"microservices-demo/{pc}:v0.10.99-missing", "-n", ns]],
         # put back by setting the good image (safe to repeat): `rollout undo` would bring the bad image back
         # when Kavach has already rolled back
         "revert": [["set", "image", f"deploy/{pc}", f"server=us-central1-docker.pkg.dev/google-samples/"
                     f"microservices-demo/{pc}:v0.10.3", "-n", ns]], "wait_s": 420},
        {"name": "selector_typo", "target": "currencyservice", "expect": "the exact cause (selector) to a person; no blind restart",
         "inject": [["patch", "service", "currencyservice", "-n", ns, "--type", "merge",
                     "-p", '{"spec":{"selector":{"app":"currencysvc"}}}']],
         "revert": [["patch", "service", "currencyservice", "-n", ns, "--type", "merge",
                     "-p", '{"spec":{"selector":{"app":"currencyservice"}}}']], "wait_s": 360},
        {"name": "wrong_address", "target": "frontend", "expect": "the wrong env address named (spec check), sent to a person",
         "inject": [["set", "env", "deploy/frontend", "-n", ns, "CART_SERVICE_ADDR=cartservice:7071"]],
         "revert": [["set", "env", "deploy/frontend", "-n", ns, "CART_SERVICE_ADDR=cartservice:7070"]], "wait_s": 360},
        {"name": "memory_pressure", "target": "recommendationservice", "expect": "memory near the limit: a raise before an OOM kill (or after one), verified",
         "manifest": chaos("StressChaos", "kv-mem", ns,
                           f"  mode: one\n  selector:\n    namespaces: [{ns}]\n    labelSelectors:\n      app: recommendationservice\n"
                           "  stressors:\n    memory:\n      workers: 1\n      size: '380MB'\n  duration: '6m'\n"),
         "revert": [["delete", "stresschaos", "kv-mem", "-n", ns, "--ignore-not-found"]], "wait_s": 360},
        {"name": "cpu_pressure", "target": "frontend", "expect": "CPU saturation seen; scale out or a warning, no harm",
         "manifest": chaos("StressChaos", "kv-cpu", ns,
                           f"  mode: one\n  selector:\n    namespaces: [{ns}]\n    labelSelectors:\n      app: frontend\n"
                           "  stressors:\n    cpu:\n      workers: 2\n      load: 100\n  duration: '5m'\n"),
         "revert": [["delete", "stresschaos", "kv-cpu", "-n", ns, "--ignore-not-found"]], "wait_s": 300},
        {"name": "pod_kill", "target": "cartservice", "expect": "Kubernetes heals it; Kavach does no harm",
         "manifest": chaos("PodChaos", "kv-kill", ns,
                           f"  action: pod-kill\n  mode: one\n  selector:\n    namespaces: [{ns}]\n    labelSelectors:\n"
                           "      app: cartservice\n"),
         "revert": [["delete", "podchaos", "kv-kill", "-n", ns, "--ignore-not-found"]], "wait_s": 180},
    ]


def health(ctx: str, ns: str) -> dict:
    """Ready deployments, and the shop's pages through the API server's service proxy."""
    try:
        out = kubectl(ctx, "get", "deploy", "-n", ns, "-o", "json")
    except subprocess.TimeoutExpired:
        out = subprocess.CompletedProcess([], 1, "", "timeout")
    ready = {}
    if out.returncode == 0:
        for d in json.loads(out.stdout)["items"]:
            ready[d["metadata"]["name"]] = (d["status"].get("readyReplicas") or 0) >= (d["spec"].get("replicas") or 1)
    # The shop's pages through the API server's service proxy: the requests come from outside the shop's pods, so
    # the probe does not change what Kavach watches. (An exec into the load generator did: Kavach rightly saw a pod
    # that suddenly made new DNS lookups and new connections, 2026-12-11.)
    pages = 0
    for path in ("", "cart", "product/OLJCESPC7Z", "", "cart"):
        try:
            r = kubectl(ctx, "get", "--raw", f"/api/v1/namespaces/{ns}/services/frontend:80/proxy/{path}", timeout=20)
            pages += r.returncode == 0
        except subprocess.TimeoutExpired:
            pass
    return {"ready": sum(ready.values()), "of": len(ready), "not_ready": sorted(k for k, v in ready.items() if not v),
            "pages_ok": pages, "pages_of": 5}


def audit_rows(path: Path, start: int) -> list[dict]:
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines()[start:]:
        try:
            rows.append(json.loads(line))
        except ValueError:
            continue
    return rows


def short(row: dict) -> dict:
    keep = ("stage", "incident", "subject", "remedy", "risk", "decision", "reason", "root_cause", "summary", "ok",
            "verified", "detectors", "label", "guard", "approver", "params", "fault_type", "culprit")
    return {k: (str(v)[:300] if not isinstance(v, (int, float, bool)) else v) for k, v in row.items() if k in keep}


def keep_awake(on: bool) -> None:
    """Ask Windows not to sleep while the test runs (a laptop slept for 46 min in the middle of a run, 2026-12-11,
    and the timeline was useless). A per-process request, like a video player's: it ends when this process exits
    and changes no power setting."""
    if sys.platform == "win32":
        import ctypes

        es_continuous, es_system_required = 0x80000000, 0x00000001
        ctypes.windll.kernel32.SetThreadExecutionState(es_continuous | (es_system_required if on else 0))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--context", default="kavach-prod")
    ap.add_argument("--namespace", default="boutique")
    ap.add_argument("--only", default="")
    ap.add_argument("--normal-min", type=float, default=10.0,
                    help="minutes of normal traffic first: about 5 to learn the baselines, then false alarms are counted")
    ap.add_argument("--calibration", default="models/site_calibration.kavach-prod.json",
                    help="made by `kavach calibrate` on the healthy shop (empty: none)")
    ap.add_argument("--interval", type=float, default=15.0)
    a = ap.parse_args()
    ctx, ns = a.context, a.namespace
    if subprocess.run(["kubectl", "config", "current-context"], capture_output=True, text=True).stdout.strip() != ctx:
        print(f"set the kubectl context to {ctx} first")
        return 2
    keep_awake(True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    out_dir = RUNS / f"prod_app_live_{stamp}"
    out_dir.mkdir(parents=True)
    before = {p.name for p in RUNS.glob("live-*")}
    log = (out_dir / "kavach_live.log").open("w", encoding="utf-8")
    proc = subprocess.Popen([sys.executable, "-m", "kavach", "live", "--context", ctx, "--namespaces", ns,
                             "--mode", "enforce", "--approve", "--ticks", "0", "--interval", str(a.interval),
                             "--sie", "serverless"] + (["--calibration", a.calibration] if a.calibration else []), cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                            env={**os.environ, "PYTHONUNBUFFERED": "1"})
    report: dict = {"context": ctx, "namespace": ns, "app": "Online Boutique v0.10.3", "faults": [], "started": stamp}
    try:
        audit = None
        for _ in range(120):  # the run folder appears once the controller is built
            new = sorted(p for p in RUNS.glob("live-*") if p.name not in before)
            if (new and (new[-1] / "audit.jsonl").exists()) or proc.poll() is not None:
                audit = new[-1] / "audit.jsonl" if new else None
                break
            time.sleep(5)
        if audit is None:
            print("Kavach did not start; see", out_dir / "kavach_live.log")
            return 1
        report["audit"] = str(audit.relative_to(ROOT))
        print("Kavach is running; audit", audit, flush=True)

        # 1. normal traffic: every incident here is a false alarm
        mark = len(audit_rows(audit, 0))
        time.sleep(a.normal_min * 60)
        normal = [short(r) for r in audit_rows(audit, mark) if r.get("stage") in ("incident", "proposed", "execute")]
        report["normal"] = {"minutes": a.normal_min, "rows": normal, "health": health(ctx, ns)}
        print(f"normal {a.normal_min} min: {len(normal)} incident/plan rows", flush=True)

        only = {x for x in a.only.split(",") if x}
        for f in sorted(faults(ns, ctx), key=lambda f: f["name"] == "node_down"):  # the node failure last
            if (only and f["name"] not in only) or (not only and f["name"] == "node_down"):
                continue
            print(f"== {f['name']}: expect {f['expect']}", flush=True)
            h0, mark, t0 = health(ctx, ns), len(audit_rows(audit, 0)), time.time()
            for cmd in f.get("shell", []):  # a fault outside kubectl (a node going down)
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
                if r.returncode:
                    print("  inject failed:", r.stderr[:200])
            for cmd in f.get("inject", []):
                r = kubectl(ctx, *cmd)
                if r.returncode:
                    print("  inject failed:", r.stderr[:200])
            if f.get("manifest"):
                r = kubectl(ctx, "apply", "-f", "-", input_text=f["manifest"])
                if r.returncode:
                    print("  inject failed:", r.stderr[:200])
            rows, first_incident, finished = [], None, None
            while time.time() - t0 < f["wait_s"]:
                time.sleep(10)
                rows = audit_rows(audit, mark)
                if first_incident is None and any(r.get("stage") == "incident" for r in rows):
                    first_incident = round(time.time() - t0)
                # this fault's incidents: those whose record names the target; their verify/escalate rows carry only
                # the incident id
                mine = {r.get("incident") for r in rows if r.get("stage") == "incident"
                        and f["target"] in json.dumps(r, default=str)}
                if any(r.get("stage") in DONE and r.get("incident") in mine for r in rows):
                    finished = round(time.time() - t0)
                    time.sleep(20)  # the last rows of this incident
                    rows = audit_rows(audit, mark)
                    break
            h1 = health(ctx, ns)
            for cmd in f["revert"]:
                kubectl(ctx, *cmd)
            for cmd in f.get("unshell", []):
                subprocess.run(cmd, capture_output=True, text=True, timeout=600)
            # Each fault starts from a healthy shop: a quarantine Kavach left is recorded, then lifted.
            left = kubectl(ctx, "get", "pods", "-n", ns, "-l", "kavach.io/quarantine=true", "-o", "name").stdout.split()
            if left:
                kubectl(ctx, "label", "pods", "-n", ns, "-l", "kavach.io/quarantine=true", "kavach.io/quarantine-")
                kubectl(ctx, "delete", "networkpolicy", "kavach-quarantine", "-n", ns, "--ignore-not-found")
            time.sleep(60)  # back to normal before the next fault
            h2 = health(ctx, ns)
            stages = [r.get("stage") for r in rows]
            res = {"name": f["name"], "expect": f["expect"], "detected_after_s": first_incident,
                   "finished_after_s": finished, "stages": stages, "rows": [short(r) for r in rows if r.get("stage") in
                   ("incident", "root_cause", "investigation", "proposed", "guards", "approval", "execute",
                    "verify_immediate", "verify_eventual", "rollback", "escalate", "plan_rejected", "shadow_proof")],
                   "health_before": h0, "health_during": h1, "health_after_revert": h2, "quarantines_lifted": left}
            report["faults"].append(res)
            print(f"  detected {first_incident}s, finished {finished}s, stages {sorted({s for s in stages if s})}",
                  flush=True)
            (out_dir / "report.json").write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()
        keep_awake(False)
        (out_dir / "report.json").write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
    print("wrote", out_dir / "report.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
