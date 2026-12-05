"""Load test: Kavach's pod, event and resource reading and its detectors with thousands of pods.

A laptop cannot run thousands of real pods, so the pods are simulated with KWOK (Kubernetes WithOut Kubelet,
kubernetes-sigs/kwok): fake nodes and fake pods that exist in the API server and change state like real ones, with
no containers. Kavach reads them through the real Kubernetes API, exactly as it reads real pods.

    python tools/load_test.py --pods 3000 --nodes 30          # set up, measure, clean up
    python tools/load_test.py --pods 3000 --keep               # leave the fake pods for another run

Measured per tick (15 s in production): time to read pods and events (list calls, and the watch cache when
kavach/adapters/watch_cache.py is present), time of the pod detectors, the agent's memory, and the number of
signals. Written to runs/load_test_<ts>.json.
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import subprocess
import sys
import time
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

KWOK = "v0.6.1"
KWOK_URL = f"https://github.com/kubernetes-sigs/kwok/releases/download/{KWOK}"
CTX, NS = "kavach", "kv-load"


def kubectl(*args, input_text=None, timeout=600, check=True):
    out = subprocess.run(["kubectl", "--context", CTX, *args], input=input_text, capture_output=True, text=True,
                         timeout=timeout)
    if check and out.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args)}: {out.stderr.strip()[:300]}")
    return out.stdout.strip()


def fake_node(i: int) -> str:
    return f"""
apiVersion: v1
kind: Node
metadata:
  name: kwok-node-{i}
  annotations: {{node.alpha.kubernetes.io/ttl: "0", kwok.x-k8s.io/node: fake}}
  labels: {{type: kwok, kubernetes.io/hostname: kwok-node-{i}, kubernetes.io/role: agent}}
spec:
  taints: [{{key: kwok.x-k8s.io/node, value: fake, effect: NoSchedule}}]
status:
  allocatable: {{cpu: "64", memory: 256Gi, pods: "500"}}
  capacity: {{cpu: "64", memory: 256Gi, pods: "500"}}
"""


def deployment(i: int, replicas: int) -> str:
    return f"""
apiVersion: apps/v1
kind: Deployment
metadata: {{name: svc-{i}, namespace: {NS}}}
spec:
  replicas: {replicas}
  selector: {{matchLabels: {{app: svc-{i}}}}}
  template:
    metadata: {{labels: {{app: svc-{i}}}}}
    spec:
      nodeSelector: {{type: kwok}}
      tolerations: [{{key: kwok.x-k8s.io/node, operator: Exists, effect: NoSchedule}}]
      containers:
      - name: app
        image: fake-image
        resources: {{requests: {{cpu: 10m, memory: 16Mi}}, limits: {{cpu: 100m, memory: 64Mi}}}}
"""


def setup(pods: int, nodes: int) -> None:
    print(f"KWOK {KWOK} controller (fake kubelet)", flush=True)
    kubectl("apply", "-f", f"{KWOK_URL}/kwok.yaml")
    kubectl("apply", "-f", f"{KWOK_URL}/stage-fast.yaml")
    kubectl("-n", "kube-system", "rollout", "status", "deploy/kwok-controller", "--timeout=180s")
    kubectl("apply", "-f", "-", input_text="\n---\n".join(fake_node(i) for i in range(nodes)))
    kubectl("create", "namespace", NS, check=False)
    per = 100
    kubectl("apply", "-f", "-", input_text="\n---\n".join(deployment(i, per) for i in range(pods // per)))
    t0 = time.time()
    while time.time() - t0 < 900:
        running = kubectl("-n", NS, "get", "pods", "--field-selector=status.phase=Running", "-o", "name").count("\n") + 1
        print(f"  {running} fake pods running", flush=True)
        if running >= pods:
            break
        time.sleep(10)


def cleanup(nodes: int) -> None:
    kubectl("delete", "namespace", NS, "--wait=true", timeout=900, check=False)
    kubectl("delete", "node", *[f"kwok-node-{i}" for i in range(nodes)], "--ignore-not-found", check=False)
    kubectl("delete", "-f", f"{KWOK_URL}/stage-fast.yaml", "--ignore-not-found", check=False)
    kubectl("delete", "-f", f"{KWOK_URL}/kwok.yaml", "--ignore-not-found", check=False)


def measure(ticks: int) -> dict:
    import psutil

    from kavach.adapters.k8s_sources import KubernetesEventSource, KubernetesPodSource
    from kavach.detectors.base import DetectorRegistry, EventBatch, PodBatch
    from kavach.bootstrap import Settings

    proc = psutil.Process(os.getpid())
    out = {}
    try:
        from kavach.bootstrap import build_registry as _br
        registry = _br(Settings(detectors=["pod_status_rules", "k8s_events"]))
    except Exception:  # noqa: BLE001 - older bootstrap: build the two detectors directly
        from kavach.detectors.service import EventStormDetector
        from kavach.detectors.workload import PodStatusRuleDetector
        registry = DetectorRegistry()
        registry.register(PodStatusRuleDetector(repo=None))
        registry.register(EventStormDetector(repo=None))

    def run(label, pod_src, ev_src):
        rows = []
        for i in range(ticks):
            t0 = time.perf_counter()
            pods = pod_src.poll()
            t1 = time.perf_counter()
            events = ev_src.poll()
            t2 = time.perf_counter()
            sigs = registry.run(PodBatch(pods)) + registry.run(EventBatch(events))
            t3 = time.perf_counter()
            rows.append({"pods": len(pods), "events": len(events), "read_pods_s": t1 - t0, "read_events_s": t2 - t1,
                         "detect_s": t3 - t2, "signals": len(sigs), "rss_mb": proc.memory_info().rss / 2**20})
            print(f"  [{label} t{i}] pods={len(pods)} events={len(events)} read={t2 - t0:.2f}s detect={t3 - t2:.3f}s "
                  f"rss={rows[-1]['rss_mb']:.0f}MB", flush=True)
            time.sleep(1)
        warm = rows[1:] or rows
        return {"ticks": rows, "median_read_s": statistics.median(r["read_pods_s"] + r["read_events_s"] for r in warm),
                "median_detect_s": statistics.median(r["detect_s"] for r in warm), "max_rss_mb": max(r["rss_mb"] for r in rows),
                "pods": rows[-1]["pods"]}

    out["list"] = run("list", KubernetesPodSource([NS]), KubernetesEventSource([NS]))
    try:
        from kavach.adapters.watch_cache import CachedEventSource, CachedPodSource, WatchCache
    except ImportError:
        out["watch"] = "kavach/adapters/watch_cache.py not present"
        return out
    t0 = time.perf_counter()
    cache = WatchCache([NS]).start()
    synced = cache.wait_synced(180)  # the first list + watch fills the cache
    out["watch_first_sync_s"] = round(time.perf_counter() - t0, 1)
    print(f"  watch cache synced={synced} after {out['watch_first_sync_s']} s", flush=True)
    try:
        out["watch"] = run("watch", CachedPodSource(cache), CachedEventSource(cache))
    finally:
        cache.stop()
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pods", type=int, default=3000)
    ap.add_argument("--nodes", type=int, default=30)
    ap.add_argument("--ticks", type=int, default=6)
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--skip-setup", action="store_true")
    a = ap.parse_args()
    if not a.skip_setup:
        setup(a.pods, a.nodes)
    try:
        res = {"pods": a.pods, "fake_nodes": a.nodes, "kwok": KWOK, "measured": measure(a.ticks)}
    finally:
        if not a.keep:
            cleanup(a.nodes)
    out = ROOT / "runs" / f"load_test_{time.strftime('%Y%m%d-%H%M%S')}.json"
    out.write_text(json.dumps(res, indent=1), encoding="utf-8")
    m = res["measured"]
    for k in ("list", "watch"):
        if isinstance(m.get(k), dict):
            print(f"{k:5}: {m[k]['pods']} pods, read {m[k]['median_read_s']:.2f} s/tick, detect {m[k]['median_detect_s']:.3f} s, "
                  f"max memory {m[k]['max_rss_mb']:.0f} MB")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
