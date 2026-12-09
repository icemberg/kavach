"""Live checks of D (proof in a copy), F (check a change before it ships) and H (AI inference server) on minikube.

  D  a web Deployment whose readiness probe asks for a path nginx does not serve: never ready. The proposed fix
     (probe path "/") is tested in a shadow namespace: control (as it is) vs candidate (with the fix).
  F  `kavach check-change` on two manifests for the shop: one with the faults Kavach usually meets after the fact
     (selector typo, probe on an undeclared port, memory limit below current use), one without.
  H  a small exporter in the cluster that serves vLLM-style metrics (no GPU here): the KV cache fills, requests wait
     and preemptions grow; Kavach scrapes it through a port-forward and must raise the three alarms.

    python tools/new_features_live.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
CTX = "kavach"


def kubectl(*args, input_text=None, timeout=180):
    return subprocess.run(["kubectl", "--context", CTX, *args], input=input_text, capture_output=True, text=True,
                          timeout=timeout)


WEB = """apiVersion: v1
kind: Namespace
metadata: {name: kv-shadow-demo}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: kv-shadow-demo}
spec:
  replicas: 1
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers:
      - name: web
        image: nginx:1.27-alpine
        ports: [{containerPort: 80}]
        readinessProbe: {httpGet: {path: /healthz-wrong, port: 80}, periodSeconds: 3}
"""

EXPORTER = '''import http.server, time
t0 = time.time()
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        k = min(int((time.time() - t0) / 10), 9)
        body = ("vllm:num_requests_running 4\\n"
                f"vllm:num_requests_waiting {2 + 3 * k}\\n"
                f"vllm:gpu_cache_usage_perc {min(0.6 + 0.05 * k, 0.99)}\\n"
                f"vllm:num_preemptions_total {k * k}\\n")
        self.send_response(200); self.send_header("Content-Type", "text/plain"); self.end_headers()
        self.wfile.write(body.encode())
    def log_message(self, *a): pass
http.server.HTTPServer(("", 8000), H).serve_forever()
'''


def check_d():
    from kavach.shadow import ShadowProof

    kubectl("apply", "-f", "-", input_text=WEB)
    kubectl("-n", "kv-shadow-demo", "rollout", "status", "deploy/web", "--timeout=40s")
    patch = {"spec": {"template": {"spec": {"containers": [{"name": "web", "image": "nginx:1.27-alpine",
                                                            "ports": [{"containerPort": 80}],
                                                            "readinessProbe": {"httpGet": {"path": "/", "port": 80},
                                                                               "periodSeconds": 3}}]}}}}
    res = ShadowProof(context=CTX, wait_s=90, settle_s=15).run("kv-shadow-demo", "web", patch)
    kubectl("delete", "namespace", "kv-shadow-demo", "--wait=false")
    return res


def check_f(tmp: Path):
    bad = """apiVersion: v1
kind: Service
metadata: {name: cart, namespace: shop}
spec:
  selector: {app: crat}
  ports: [{port: 8080, targetPort: 8080}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: cart, namespace: shop}
spec:
  replicas: 1
  selector: {matchLabels: {app: cart}}
  template:
    metadata: {labels: {app: cart}}
    spec:
      containers:
      - name: cart
        image: nginx:1.27-alpine
        ports: [{containerPort: 8080}]
        readinessProbe: {httpGet: {path: /, port: 9090}}
        resources: {limits: {memory: 1Mi}}
"""
    good = bad.replace("{app: crat}", "{app: cart}").replace("port: 9090", "port: 8080").replace("memory: 1Mi", "memory: 256Mi")
    out = {}
    for name, text in (("bad", bad), ("good", good)):
        f = tmp / f"change_{name}.yaml"
        f.write_text(text, encoding="utf-8")
        r = subprocess.run([sys.executable, "-m", "kavach", "check-change", "-f", str(f), "--namespace", "shop",
                            "--context", CTX], capture_output=True, text=True, cwd=ROOT, timeout=120)
        out[name] = {"exit": r.returncode, "report": r.stdout.strip().splitlines()}
    return out


def check_h():
    from kavach.detectors.inference import InferenceBatch, InferenceHealthDetector, InferenceMetricsSource

    kubectl("create", "namespace", "kv-ai")
    kubectl("-n", "kv-ai", "create", "configmap", "exporter", f"--from-literal=app.py={EXPORTER}")
    pod = """apiVersion: v1
kind: Pod
metadata: {name: vllm-sim, namespace: kv-ai, labels: {app: vllm}}
spec:
  containers:
  - name: sim
    image: kavach:0.6
    imagePullPolicy: IfNotPresent
    command: ["python", "/app/app.py"]
    volumeMounts: [{name: app, mountPath: /app}]
  volumes: [{name: app, configMap: {name: exporter}}]
"""
    kubectl("apply", "-f", "-", input_text=pod)
    kubectl("-n", "kv-ai", "wait", "--for=condition=Ready", "pod/vllm-sim", "--timeout=90s")
    pf = subprocess.Popen(["kubectl", "--context", CTX, "-n", "kv-ai", "port-forward", "pod/vllm-sim", "18000:8000"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(4)
        src = InferenceMetricsSource([{"namespace": "kv-ai", "workload": "vllm", "url": "http://127.0.0.1:18000/metrics"}])
        det, seen, reads = InferenceHealthDetector(), [], []
        for _ in range(7):
            batch = src.poll()
            reads.append(batch[0].metrics if batch else {})
            seen += [s.label for s in det.detect(InferenceBatch(batch))]
            time.sleep(10)
        return {"reads": reads, "alarms": sorted(set(seen))}
    finally:
        pf.terminate()
        kubectl("delete", "namespace", "kv-ai", "--wait=false")


def main() -> int:
    tmp = ROOT / "runs" / f"new_features_live_{time.strftime('%Y%m%d-%H%M%S')}"
    tmp.mkdir(parents=True, exist_ok=True)
    result = {"D_shadow_proof": check_d(), "F_check_change": check_f(tmp), "H_inference": check_h()}
    (tmp / "report.json").write_text(json.dumps(result, indent=1, default=str), encoding="utf-8")
    print(json.dumps(result, indent=1, default=str)[:4000])
    print(f"wrote {tmp / 'report.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
