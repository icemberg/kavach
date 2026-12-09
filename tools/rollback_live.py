"""Live check: a bad rollout is named as the change that caused the incident, and the rollback is proven in a copy
before a person approves it (kavach/changes.py, kavach/shadow.py, controller with `shadow_proof: true`).

  1. web runs nginx:1.27-alpine (on the node already: no download).
  2. Someone sets an image tag that does not exist: the new pod cannot pull it (ErrImagePull).
  3. recent_changes must name the new revision and the image change; the controller plans rollout_undo, proves it
     in a copy (control: the bad template fails; candidate: the previous template runs), a person approves (here the
     test harness), the undo is applied and verified.

    python tools/rollback_live.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
CTX, NS = "kavach", "kv-rollback"
GOOD, BAD = "nginx:1.27-alpine", "nginx:1.27-alpine-kavach-no-such-tag"
STAGES = ("incident", "shadow_proof", "guards", "approval", "execute", "verify_immediate", "verify_eventual", "rollback",
          "escalate", "plan_rejected")
MANIFEST = f"""apiVersion: v1
kind: Namespace
metadata: {{name: {NS}}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {{name: web, namespace: {NS}}}
spec:
  replicas: 1
  selector: {{matchLabels: {{app: web}}}}
  template:
    metadata: {{labels: {{app: web}}}}
    spec:
      containers:
      - name: web
        image: {GOOD}
        imagePullPolicy: IfNotPresent
        ports: [{{containerPort: 80}}]
        readinessProbe: {{httpGet: {{path: /, port: 80}}, periodSeconds: 3}}
"""


def kubectl(*args, input_text=None, timeout=180):
    return subprocess.run(["kubectl", "--context", CTX, *args], input=input_text, capture_output=True, text=True,
                          timeout=timeout)


def main() -> int:
    from kavach.adapters.k8s_reader import LiveReader
    from kavach.adapters.k8s_sources import KubernetesEventSource, KubernetesPodSource
    from kavach.adapters.kubernetes import KubernetesCluster
    from kavach.adapters.memory import MemoryAuditLog, StaticApproval
    from kavach.bootstrap import Settings, build_controller
    from kavach.controller import Sources

    run = ROOT / "runs" / f"rollback_live_{time.strftime('%Y%m%d-%H%M%S')}"
    run.mkdir(parents=True, exist_ok=True)
    kubectl("delete", "namespace", NS, "--wait=true", "--ignore-not-found")
    kubectl("apply", "-f", "-", input_text=MANIFEST)
    kubectl("-n", NS, "rollout", "status", "deploy/web", "--timeout=120s")
    time.sleep(3)
    kubectl("-n", NS, "set", "image", "deploy/web", f"web={BAD}")
    t0 = time.time()
    time.sleep(20)
    reader = LiveReader()
    changes = reader.recent_changes(NS, 30)
    specs = reader.check_workload_specs(NS)
    print(json.dumps(changes["problems"], indent=1), flush=True)
    audit = MemoryAuditLog()
    approval = StaticApproval(True, who="test harness, in place of the person")
    settings = Settings(mode="enforce", approval_mode="strict", autonomy_ledger="", incident_memory="",
                        detectors=["k8s_events", "pod_status_rules"], learned_fixes="", learn_fixes=False, fix_debts="",
                        fix_debt_review_hours=0, investigations_per_hour=0, shadow_proof=True, shadow_wait_s=60,
                        verify_quiet_ticks=2, verify_deadline_ticks=10)
    c = build_controller(settings, cluster=KubernetesCluster(), audit=audit, approval=approval,
                         sources=Sources(pods=KubernetesPodSource([NS]), events=KubernetesEventSource([NS])))
    c.escalation_cooldown_s = 0
    log = []
    for _ in range(24):
        n = len(audit.entries())
        c.tick()
        for e in audit.entries()[n:]:
            if e["stage"] in STAGES:
                row = {"t": round(time.time() - t0), "stage": e["stage"]}
                for k in ("subject", "remedy", "verdict", "reason", "passed", "approved", "deployment"):
                    if k in e:
                        row[k] = e[k]
                log.append(row)
                print(json.dumps(row, default=str)[:240], flush=True)
        if any(r["stage"] in ("verify_eventual", "rollback") for r in log):
            break
        time.sleep(10)
    image = kubectl("-n", NS, "get", "deploy", "web", "-o", "jsonpath={.spec.template.spec.containers[0].image}").stdout
    report = {"image_at_end": image, "changes": changes, "spec_check": specs, "log": log,
              "proofs": [r for r in log if r["stage"] == "shadow_proof"], "seconds": round(time.time() - t0)}
    (run / "report.json").write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
    print(json.dumps({"image_at_end": image, "first_change": (changes["changes"] or [{}])[0],
                      "proofs": [(p.get("remedy"), p.get("verdict")) for p in report["proofs"]],
                      "verified": [r["passed"] for r in log if r["stage"] == "verify_eventual"]}, indent=1, default=str))
    print(f"wrote {run / 'report.json'}")
    kubectl("delete", "namespace", NS, "--wait=false")
    return 0


if __name__ == "__main__":
    sys.exit(main())
