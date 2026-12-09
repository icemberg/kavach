"""Live check of H (AI inference servers) END TO END through the real controller: alarm -> plan -> approval ->
more replicas -> verified (the alarm must stay quiet with the new replica).

No GPU here, so a small server in the cluster serves vLLM-style metrics. Its load is honest about replicas: it counts
the pods behind a headless Service (DNS) and splits the demand between them. Demand rises to 13 requests; one replica
runs 4 at a time, so with one replica the queue grows (QueueBacklog), the KV cache fills (KVCacheSaturated) and
requests are preempted (Preempting). With two replicas the queue stays short and the alarms must stop.

    python tools/inference_live.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
CTX, NS, PORT = "kavach", "kv-ai", 18001
SERVER = '''import http.server, socket, time
t0, pre = time.time(), [0]
def replicas():
    try:
        return max(1, len({a[4][0] for a in socket.getaddrinfo("vllm-peers", 8000, proto=socket.IPPROTO_TCP)}))
    except OSError:
        return 1
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        n = replicas()
        demand = min(4 + int((time.time() - t0) / 8), 13)
        running = min(demand, 4 * n)
        waiting = max(0, demand - 4 * n)
        if waiting >= 6:
            pre[0] += waiting - 5
        body = (f"vllm:num_requests_running {running}\\n"
                f"vllm:num_requests_waiting {waiting}\\n"
                f"vllm:gpu_cache_usage_perc {min(0.5 + 0.05 * waiting, 0.99)}\\n"
                f"vllm:num_preemptions_total {pre[0]}\\n"
                f"kavach_sim_replicas_seen {n}\\n")
        self.send_response(200); self.send_header("Content-Type", "text/plain"); self.end_headers()
        self.wfile.write(body.encode())
    def log_message(self, *a): pass
http.server.HTTPServer(("", 8000), H).serve_forever()
'''
MANIFEST = f"""apiVersion: v1
kind: Namespace
metadata: {{name: {NS}}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {{name: vllm, namespace: {NS}}}
spec:
  replicas: 1
  selector: {{matchLabels: {{app: vllm}}}}
  template:
    metadata: {{labels: {{app: vllm}}}}
    spec:
      containers:
      - name: server
        image: kavach:0.6
        imagePullPolicy: IfNotPresent
        command: ["python", "/app/server.py"]
        ports: [{{containerPort: 8000}}]
        readinessProbe: {{tcpSocket: {{port: 8000}}, periodSeconds: 2}}
        volumeMounts: [{{name: app, mountPath: /app}}]
      volumes: [{{name: app, configMap: {{name: server}}}}]
---
apiVersion: v1
kind: Service
metadata: {{name: vllm, namespace: {NS}}}
spec: {{selector: {{app: vllm}}, ports: [{{port: 8000, targetPort: 8000}}]}}
---
apiVersion: v1
kind: Service
metadata: {{name: vllm-peers, namespace: {NS}}}
spec: {{clusterIP: None, selector: {{app: vllm}}, ports: [{{port: 8000, targetPort: 8000}}]}}
"""
STAGES = ("incident", "guards", "approval", "execute", "verify_immediate", "verify_eventual", "rollback", "escalate",
          "plan_rejected")


def kubectl(*args, input_text=None, timeout=180):
    return subprocess.run(["kubectl", "--context", CTX, *args], input=input_text, capture_output=True, text=True,
                          timeout=timeout)


def main() -> int:
    from kavach.adapters.kubernetes import KubernetesCluster
    from kavach.adapters.memory import MemoryAuditLog, StaticApproval
    from kavach.bootstrap import Settings, build_controller
    from kavach.controller import Sources
    from kavach.detectors.inference import InferenceMetricsSource

    run = ROOT / "runs" / f"inference_live_{time.strftime('%Y%m%d-%H%M%S')}"
    run.mkdir(parents=True, exist_ok=True)
    kubectl("delete", "namespace", NS, "--wait=true", "--ignore-not-found")
    kubectl("create", "namespace", NS)
    kubectl("-n", NS, "create", "configmap", "server", f"--from-literal=server.py={SERVER}")
    kubectl("apply", "-f", "-", input_text=MANIFEST)
    kubectl("-n", NS, "rollout", "status", "deploy/vllm", "--timeout=120s")
    pf = subprocess.Popen(["kubectl", "--context", CTX, "-n", NS, "port-forward", "svc/vllm", f"{PORT}:8000"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(4)
    audit = MemoryAuditLog()
    approval = StaticApproval(True, who="test harness, in place of the person")
    settings = Settings(mode="enforce", approval_mode="strict", autonomy_ledger="", incident_memory="",
                        detectors=["inference_health"], learned_fixes="", learn_fixes=False, fix_debts="",
                        investigations_per_hour=0, verify_quiet_ticks=3, verify_deadline_ticks=8)
    src = InferenceMetricsSource([{"namespace": NS, "workload": "vllm", "url": f"http://127.0.0.1:{PORT}/metrics"}])
    c = build_controller(settings, cluster=KubernetesCluster(), audit=audit, approval=approval,
                         sources=Sources(inference=src))
    t0, log, reads = time.time(), [], []
    try:
        for _ in range(26):
            n = len(audit.entries())
            sample = src.poll()
            reads.append({"t": round(time.time() - t0), **(sample[0].metrics if sample else {})})
            c.tick()
            for e in audit.entries()[n:]:
                if e["stage"] in STAGES:
                    row = {"t": round(time.time() - t0), "stage": e["stage"]}
                    for k in ("subject", "remedy", "reason", "passed", "approved", "labels"):
                        if k in e:
                            row[k] = e[k]
                    log.append(row)
                    print(json.dumps(row, default=str)[:240], flush=True)
            if any(r["stage"] in ("verify_eventual", "rollback") for r in log):
                break
            time.sleep(8)
    finally:
        pf.terminate()
    replicas = kubectl("-n", NS, "get", "deploy", "vllm", "-o", "jsonpath={.spec.replicas}").stdout
    stages = [r["stage"] for r in log]
    report = {"replicas_at_end": replicas, "applied": "execute" in stages, "verified": "verify_eventual" in stages,
              "rolled_back": "rollback" in stages, "remedy": next((r.get("remedy") for r in log if r.get("remedy")), None),
              "reads": reads, "log": log, "approvals_asked": len(approval.asked)}
    (run / "report.json").write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("replicas_at_end", "remedy", "applied", "verified", "rolled_back")}, indent=1))
    print(f"wrote {run / 'report.json'}")
    kubectl("delete", "namespace", NS, "--wait=false")
    return 0


if __name__ == "__main__":
    sys.exit(main())
