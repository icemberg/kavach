"""Live check of G (temporary fixes as debt) on minikube, through the real controller.

  1. 'migrator' needs about 80 MiB for one second at start (a one-off data migration, set in a ConfigMap) and has a
     64Mi limit: Kubernetes kills it again and again (OOMKilled).
  2. Kavach raises the memory limit (set_resource_limits, factor 2), verifies the fix, and records it as fix debt.
  3. The migration is done: the ConfigMap now says 0 MiB. The pod idles at a small share of the old limit.
  4. At the review (here after 2 minutes, normally 24 hours) Kavach compares the peak use since the fix with the OLD
     limit, proposes a revert, a person approves (here the test harness), and the revert is verified like any fix.

    python tools/fix_debt_live.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
CTX, NS = "kavach", "kv-debt"
PY_IMAGE = "kavach:0.6"  # already on the node: no download
PROGRAM = ("import os, time; n = int(os.environ.get('SPIKE_MB', '0')); b = b'a' * (n * 1048576); time.sleep(1); "
           "del b; keep = b'a' * (8 * 1048576); time.sleep(36000)")
MANIFEST = f"""apiVersion: v1
kind: Namespace
metadata: {{name: {NS}}}
---
apiVersion: v1
kind: ConfigMap
metadata: {{name: migration, namespace: {NS}}}
data: {{spike_mb: "80"}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {{name: migrator, namespace: {NS}}}
spec:
  replicas: 1
  selector: {{matchLabels: {{app: migrator}}}}
  template:
    metadata: {{labels: {{app: migrator}}}}
    spec:
      containers:
      - name: app
        image: {PY_IMAGE}
        imagePullPolicy: IfNotPresent
        command: ["python", "-c", {json.dumps(PROGRAM)}]
        env: [{{name: SPIKE_MB, valueFrom: {{configMapKeyRef: {{name: migration, key: spike_mb}}}}}}]
        resources: {{requests: {{memory: 32Mi}}, limits: {{memory: 64Mi}}}}
"""
STAGES = ("incident", "proposed", "guards", "approval", "execute", "verify_immediate", "verify_eventual", "rollback",
          "escalate", "plan_rejected", "fix_debt", "fix_debt_review")


def kubectl(*args, input_text=None, timeout=180):
    return subprocess.run(["kubectl", "--context", CTX, *args], input=input_text, capture_output=True, text=True,
                          timeout=timeout)


def limit() -> str:
    return kubectl("-n", NS, "get", "deploy", "migrator", "-o",
                   "jsonpath={.spec.template.spec.containers[0].resources.limits.memory}").stdout.strip()


def main() -> int:
    from kavach.adapters.k8s_sources import KubernetesEventSource, KubernetesPodSource, KubernetesResourceSource
    from kavach.adapters.kubernetes import KubernetesCluster
    from kavach.adapters.memory import MemoryAuditLog, StaticApproval
    from kavach.bootstrap import Settings, build_controller
    from kavach.controller import Sources

    run = ROOT / "runs" / f"fix_debt_live_{time.strftime('%Y%m%d-%H%M%S')}"
    run.mkdir(parents=True, exist_ok=True)
    kubectl("delete", "namespace", NS, "--wait=true", "--ignore-not-found")
    kubectl("apply", "-f", "-", input_text=MANIFEST)
    audit = MemoryAuditLog()
    approval = StaticApproval(True, who="test harness, in place of the person")
    settings = Settings(mode="enforce", approval_mode="strict", autonomy_ledger="", incident_memory="",
                        detectors=["k8s_events", "pod_status_rules"], learned_fixes="", learn_fixes=False,
                        fix_debt_review_hours=2 / 60, fix_debts=str(run / "fix_debts.json"),
                        verify_quiet_ticks=2, verify_deadline_ticks=10, investigations_per_hour=0)
    c = build_controller(settings, cluster=KubernetesCluster(), audit=audit, approval=approval,
                         sources=Sources(pods=KubernetesPodSource([NS]), events=KubernetesEventSource([NS]),
                                         resources=KubernetesResourceSource([NS])))
    t0, log, limits = time.time(), [], [("start", limit())]
    migration_done = False
    for _ in range(70):
        n = len(audit.entries())
        c.tick()
        for e in audit.entries()[n:]:
            if e["stage"] in STAGES:
                row = {"t": round(time.time() - t0), "stage": e["stage"]}
                for k in ("subject", "remedy", "reason", "passed", "approved", "debt", "what", "plan", "changes"):
                    if k in e:
                        row[k] = e[k]
                log.append(row)
                print(json.dumps(row, default=str)[:260], flush=True)
        debts = c.debts.report() if c.debts else []
        if debts and not migration_done:
            kubectl("-n", NS, "patch", "configmap", "migration", "--type=merge", "-p", '{"data":{"spike_mb":"0"}}')
            migration_done = True
            limits.append(("fix verified, debt recorded; migration done", limit()))
            print(f"--- debt recorded: {debts[0]['what']}; the migration is done (spike 0 MiB)", flush=True)
        if any(d["state"] in ("reverted", "needed") for d in debts):
            break
        time.sleep(10)
    limits.append(("end", limit()))
    report = {"limits": limits, "debts": c.debts.report() if c.debts else [], "approvals_asked": approval.asked,
              "pods": kubectl("-n", NS, "get", "pods", "--no-headers").stdout.strip(), "log": log,
              "seconds": round(time.time() - t0)}
    (run / "report.json").write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("limits", "debts", "pods", "seconds")}, indent=1, default=str))
    print(f"wrote {run / 'report.json'}")
    kubectl("delete", "namespace", NS, "--wait=false")
    return 0


if __name__ == "__main__":
    sys.exit(main())
