"""Live check of proof-gated learning (kavach/learning.py) on the minikube cluster.

Three rounds, each in a fresh namespace kv-learn: a ResourceQuota allows 2 pods, a Deployment wants 3, so Kubernetes
refuses the third pod ("exceeded quota: team-quota"). Kavach runs in enforce mode with the real event detector, the
real LLM investigator (structured mode) and approval_mode "strict" (a person approves every change).

  rounds 1-2  no catalogue fix exists: Kavach escalates. Then the script, standing in for the person, raises the quota
              (pods 2 -> 4). Kavach must see the change when the alarms stop ("learned_resolution").
  round 3     Kavach must propose the LEARNED fix instead of escalating; the harness approves it (in place of the
              person), Kavach applies it, and the fix must be verified on the cluster.

    python tools/learning_live.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
CTX, NS = "kavach", "kv-learn"
MANIFEST = f"""apiVersion: v1
kind: Namespace
metadata: {{name: {NS}}}
---
apiVersion: v1
kind: ResourceQuota
metadata: {{name: team-quota, namespace: {NS}}}
spec: {{hard: {{pods: "2"}}}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {{name: web, namespace: {NS}}}
spec:
  replicas: 3
  selector: {{matchLabels: {{app: web}}}}
  template:
    metadata: {{labels: {{app: web}}}}
    spec:
      terminationGracePeriodSeconds: 1
      containers:
      - name: web
        image: busybox:1.36
        command: ["sh", "-c", "sleep 36000"]
        resources: {{requests: {{cpu: 5m, memory: 8Mi}}, limits: {{cpu: 50m, memory: 32Mi}}}}
"""


def kubectl(*args, input_text=None, timeout=180):
    out = subprocess.run(["kubectl", "--context", CTX, *args], input=input_text, capture_output=True, text=True, timeout=timeout)
    return out.stdout.strip()


def quota_pods() -> str:
    return kubectl("-n", NS, "get", "resourcequota", "team-quota", "-o", "jsonpath={.spec.hard.pods}")


def fresh():
    kubectl("delete", "namespace", NS, "--wait=true", "--ignore-not-found")
    kubectl("apply", "-f", "-", input_text=MANIFEST)


def main() -> int:
    from kavach.adapters.k8s_sources import KubernetesEventSource, KubernetesPodSource
    from kavach.adapters.kubernetes import KubernetesCluster
    from kavach.adapters.memory import MemoryAuditLog, StaticApproval
    from kavach.bootstrap import Settings, build_controller
    from kavach.controller import Sources
    from kavach.learning import FixLearner

    run = ROOT / "runs" / f"learning_live_{time.strftime('%Y%m%d-%H%M%S')}"
    run.mkdir(parents=True, exist_ok=True)
    learner = FixLearner(run / "learned_fixes.json", need_support=2, need_verified=1)
    audit = MemoryAuditLog()
    approval = StaticApproval(True, who="test harness, in place of the person")
    settings = Settings(mode="enforce", approval_mode="strict", autonomy_ledger="", incident_memory="",
                        detectors=["k8s_events", "pod_status_rules"], learned_fixes="", verify_quiet_ticks=2,
                        verify_deadline_ticks=8, investigations_per_hour=10)
    cluster = KubernetesCluster()
    c = build_controller(settings, cluster=cluster, audit=audit, approval=approval,
                         sources=Sources(pods=KubernetesPodSource([NS]), events=KubernetesEventSource([NS])))
    c.learner = learner
    c.escalation_cooldown_s = 0  # each round is a new incident in a new namespace
    log = []

    def tick(rnd):
        n = len(audit.entries())
        c.tick()
        new = audit.entries()[n:]
        for e in new:
            if e["stage"] in ("incident", "investigation", "escalate", "learned_resolution", "learned_fix_proposed",
                              "guards", "approval", "execute", "verify_immediate", "verify_eventual", "rollback",
                              "plan_rejected"):
                row = {"round": rnd, "t": round(time.time() - t0), "stage": e["stage"]}
                for k in ("subject", "remedy", "reason", "rules", "changes", "passed", "approved", "root_cause", "culprit",
                          "candidate_stage", "people_fixed", "target", "tainted"):
                    if k in e:
                        row[k] = e[k]
                log.append(row)
                print(json.dumps(row, default=str)[:300], flush=True)
        time.sleep(15)
        return [e["stage"] for e in new]

    t0 = time.time()
    for rnd in (1, 2, 3):
        print(f"--- round {rnd}: quota allows 2 pods, the Deployment wants 3", flush=True)
        fresh()
        stages = []
        for _ in range(14):
            stages += tick(rnd)
            if rnd < 3 and "escalate" in stages:
                break
            if rnd == 3 and ("verify_eventual" in stages or "rollback" in stages or "escalate" in stages):
                break
        if rnd < 3:
            print(f"    person raises the quota: pods {quota_pods()} -> 4", flush=True)
            kubectl("-n", NS, "patch", "resourcequota", "team-quota", "--type=merge", "-p", '{"spec":{"hard":{"pods":"4"}}}')
            for _ in range(8):
                if "learned_resolution" in tick(rnd):
                    break
    report = {"quota_after_round_3": quota_pods(), "candidates": learner.report(),
              "gates": [c2.gates for c2 in learner.candidates.values()], "approvals_asked": approval.asked, "log": log}
    (run / "report.json").write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("quota_after_round_3", "candidates")}, indent=1, default=str))
    print(f"wrote {run / 'report.json'}")
    kubectl("delete", "namespace", NS, "--wait=false")
    return 0


if __name__ == "__main__":
    sys.exit(main())
