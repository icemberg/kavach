"""Live fault injection: does each pod/resource detector catch each failure, and how fast?

Deploys one Deployment per fault into a throwaway namespace `faults`, then polls
the live pod/resource sources every --interval seconds and records, per fault,
the first time each detector flagged it. A healthy control must never be flagged.
The namespace is deleted at the end.

    python tools/fault_injection.py --ticks 24 --interval 15
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kavach.adapters.k8s_sources import KubernetesPodSource, KubernetesResourceSource  # noqa: E402
from kavach.bootstrap import Settings, build_registry  # noqa: E402
from kavach.detectors.base import PodBatch, ResourceBatch  # noqa: E402

NS = "faults"
BUSYBOX = "busybox:1.36"

# name -> (failure class, container spec)
FAULTS = {
    "oom":       ("pod failure: OOMKilled", {"image": "polinux/stress:1.0.4",
                  "command": ["stress", "--vm", "1", "--vm-bytes", "80M", "--vm-hang", "0"],
                  "resources": {"limits": {"cpu": "100m", "memory": "64Mi"}}}),
    "crash":     ("pod failure: app exits with error", {"image": BUSYBOX,
                  "command": ["sh", "-c", "echo starting; sleep 5; exit 1"]}),
    "badimage":  ("pod failure: image cannot be pulled", {"image": "registry.invalid/does-not-exist:1"}),
    "probe":     ("pod failure: liveness probe fails", {"image": "nginx:1.27-alpine",
                  "livenessProbe": {"httpGet": {"path": "/", "port": 81}, "initialDelaySeconds": 2,
                                    "periodSeconds": 3, "failureThreshold": 1}}),
    "pending":   ("node/scheduling: pod cannot be scheduled", {"image": BUSYBOX, "command": ["sleep", "3600"],
                  "resources": {"requests": {"cpu": "50"}}}),
    "cpuhog":    ("resource exhaustion: CPU", {"image": BUSYBOX, "command": ["sh", "-c", "yes > /dev/null"],
                  "resources": {"limits": {"cpu": "500m", "memory": "32Mi"}}}),
    "memhigh":   ("resource exhaustion: memory near limit", {"image": "polinux/stress:1.0.4",
                  "command": ["stress", "--vm", "1", "--vm-bytes", "48M", "--vm-hang", "0"],
                  "resources": {"limits": {"cpu": "100m", "memory": "64Mi"}}}),
    "healthy":   ("control: must NOT be flagged", {"image": "nginx:1.27-alpine",
                  "resources": {"limits": {"cpu": "100m", "memory": "64Mi"}}}),
}


def kubectl(*args: str, input_text: str = None) -> str:
    out = subprocess.run(["kubectl", "--context", "kavach", *args], input=input_text, capture_output=True, text=True, timeout=120)
    return (out.stdout + out.stderr).strip()


def manifest() -> str:
    items = [{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NS}}]
    for name, (_, spec) in FAULTS.items():
        items.append({
            "apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": NS},
            "spec": {"replicas": 1, "selector": {"matchLabels": {"app": name}},
                     "template": {"metadata": {"labels": {"app": name}},
                                  "spec": {"containers": [{"name": name, **spec}]}}},
        })
    return json.dumps({"apiVersion": "v1", "kind": "List", "items": items})


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ticks", type=int, default=24)
    ap.add_argument("--interval", type=float, default=15.0)
    ap.add_argument("--keep", action="store_true", help="do not delete the namespace at the end")
    a = ap.parse_args()

    settings = Settings(detectors=["pod_failure_lstm", "pod_status_rules", "resource_anomaly"],
                        site_calibration=str(ROOT / "models" / "site_calibration.kavach.json"))
    reg = build_registry(settings)
    print(kubectl("apply", "-f", "-", input_text=manifest()))
    pods, res = KubernetesPodSource([NS]), KubernetesResourceSource([NS])
    first = {name: {} for name in FAULTS}  # fault -> detector -> seconds after start
    status = {}
    t0 = time.time()
    for i in range(a.ticks):
        started = time.time()
        p_samples, r_samples = pods.poll(), res.poll()
        signals = reg.run(PodBatch(p_samples)) + reg.run(ResourceBatch(r_samples))
        for s in p_samples:
            status[s.workload] = f"{s.status} restarts={s.restarts}"
        for sig in signals:
            if not sig.is_anomaly:
                continue
            fault = next((n for n in FAULTS if sig.subject.name.startswith(n + "-")), None)
            if fault and sig.detector not in first[fault]:
                first[fault][sig.detector] = round(time.time() - t0)
        print(f"tick {i:2d} t={time.time() - t0:4.0f}s flagged={ {k: sorted(v) for k, v in first.items() if v} }", flush=True)
        time.sleep(max(0.0, a.interval - (time.time() - started)))

    rows = []
    for name, (cls, _) in FAULTS.items():
        rows.append({"fault": name, "class": cls, "final_status": status.get(name, "?"),
                     "detected_by": first[name], "detected": bool(first[name])})
    out = ROOT / "runs" / f"fault_injection_{time.strftime('%Y%m%d-%H%M%S')}.json"
    out.write_text(json.dumps(rows, indent=2))
    print("\nRESULTS")
    for r in rows:
        det = ", ".join(f"{d} @{t}s" for d, t in sorted(r["detected_by"].items(), key=lambda kv: kv[1])) or "NOT DETECTED"
        print(f"  {r['fault']:9s} {r['class']:42s} {r['final_status']:28s} -> {det}")
    print(f"wrote {out}")
    if not a.keep:
        print(kubectl("delete", "namespace", NS, "--wait=false"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
