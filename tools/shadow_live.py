"""Live check of D (proof in a copy) THROUGH the controller, with `shadow_proof` on.

  fits     needs ~80 MB, limit 64Mi: OOMKilled. The memory fix (x1.5 -> 96Mi) is tried in a copy first: the control
           copy must fail and the candidate must run. Then the person approves (here the test harness), the fix is
           applied to the real Deployment and verified.
  toobig   needs ~200 MB, limit 64Mi: the same fix cannot help. The copy shows it, so the plan goes to a person and
           the real Deployment is NOT changed.

    python tools/shadow_live.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
CTX, NS = "kavach", "kv-shadow-live"
PY_IMAGE = "kavach:0.6"
STAGES = ("incident", "shadow_proof", "guards", "approval", "execute", "verify_immediate", "verify_eventual", "rollback",
          "escalate", "plan_rejected")


def dep(name: str, mib: int) -> str:
    prog = f"import time; b = b'a' * ({mib} * 1048576); time.sleep(36000)"
    return f"""apiVersion: apps/v1
kind: Deployment
metadata: {{name: {name}, namespace: {NS}}}
spec:
  replicas: 1
  selector: {{matchLabels: {{app: {name}}}}}
  template:
    metadata: {{labels: {{app: {name}}}}}
    spec:
      containers:
      - name: app
        image: {PY_IMAGE}
        imagePullPolicy: IfNotPresent
        command: ["python", "-c", {json.dumps(prog)}]
        resources: {{requests: {{memory: 32Mi}}, limits: {{memory: 64Mi}}}}
"""


def kubectl(*args, input_text=None, timeout=180):
    return subprocess.run(["kubectl", "--context", CTX, *args], input=input_text, capture_output=True, text=True,
                          timeout=timeout)


def limit(name: str) -> str:
    return kubectl("-n", NS, "get", "deploy", name, "-o",
                   "jsonpath={.spec.template.spec.containers[0].resources.limits.memory}").stdout.strip()


def main() -> int:
    from kavach.adapters.k8s_sources import KubernetesEventSource, KubernetesPodSource
    from kavach.adapters.kubernetes import KubernetesCluster
    from kavach.adapters.memory import MemoryAuditLog, StaticApproval
    from kavach.bootstrap import Settings, build_controller
    from kavach.controller import Sources

    run = ROOT / "runs" / f"shadow_live_{time.strftime('%Y%m%d-%H%M%S')}"
    run.mkdir(parents=True, exist_ok=True)
    kubectl("delete", "namespace", NS, "--wait=true", "--ignore-not-found")
    kubectl("create", "namespace", NS)
    kubectl("apply", "-f", "-", input_text=dep("fits", 80) + "---\n" + dep("toobig", 200))
    audit = MemoryAuditLog()
    approval = StaticApproval(True, who="test harness, in place of the person")
    settings = Settings(mode="enforce", approval_mode="strict", autonomy_ledger="", incident_memory="",
                        detectors=["k8s_events", "pod_status_rules"], learned_fixes="", learn_fixes=False,
                        fix_debts="", fix_debt_review_hours=0, investigations_per_hour=0, shadow_proof=True,
                        shadow_wait_s=90, verify_quiet_ticks=2, verify_deadline_ticks=10)
    c = build_controller(settings, cluster=KubernetesCluster(), audit=audit, approval=approval,
                         sources=Sources(pods=KubernetesPodSource([NS]), events=KubernetesEventSource([NS])))
    t0, log = time.time(), []
    for _ in range(40):
        n = len(audit.entries())
        c.tick()
        for e in audit.entries()[n:]:
            if e["stage"] in STAGES:
                row = {"t": round(time.time() - t0), "stage": e["stage"]}
                for k in ("incident", "subject", "remedy", "deployment", "verdict", "control", "candidate", "reason",
                          "passed", "approved"):
                    if k in e:
                        row[k] = e[k]
                log.append(row)
                print(json.dumps(row, default=str)[:260], flush=True)
        proofs = {r["deployment"].split("/")[-1]: r["verdict"] for r in log if r["stage"] == "shadow_proof"}
        done_fits = any(r["stage"] in ("verify_eventual", "rollback") for r in log)
        if "toobig" in proofs and done_fits:
            break
        time.sleep(10)
    report = {"limits": {"fits": limit("fits"), "toobig": limit("toobig")},
              "proofs": [r for r in log if r["stage"] == "shadow_proof"],
              "approvals_asked": approval.asked, "log": log, "seconds": round(time.time() - t0)}
    (run / "report.json").write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
    print(json.dumps({"limits": report["limits"], "proofs": [(p["deployment"], p["verdict"]) for p in report["proofs"]],
                      "verified": [r["passed"] for r in log if r["stage"] == "verify_eventual"],
                      "escalated": [r.get("reason", "")[:120] for r in log if r["stage"] == "escalate"],
                      "seconds": report["seconds"]}, indent=1, default=str))
    print(f"wrote {run / 'report.json'}")
    kubectl("delete", "namespace", NS, "--wait=false")
    return 0


if __name__ == "__main__":
    sys.exit(main())
