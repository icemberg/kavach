"""Node failure test: stop the node's kubelet, check that Kavach detects the
node as NotReady and sends it to a person, then ALWAYS start the kubelet again.

Single-node minikube: the API server keeps running (it is a container), so the
control plane notices the silent kubelet and marks the node NotReady after its
grace period (~40 s); Kavach waits 30 s more before alarming.

    python tools/node_fault.py --max-ticks 16 --interval 15
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import time
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kavach.adapters.k8s_sources import KubernetesNodeSource  # noqa: E402
from kavach.adapters.kubernetes import KubernetesCluster  # noqa: E402
from kavach.adapters.memory import MemoryAuditLog, StaticApproval  # noqa: E402
from kavach.bootstrap import Settings, build_controller  # noqa: E402
from kavach.controller import Sources  # noqa: E402


def sh(*cmd: str) -> str:
    out = subprocess.run(list(cmd), capture_output=True, text=True, timeout=180)
    return (out.stdout + out.stderr).strip()


def kubelet(action: str) -> str:
    return sh("minikube", "-p", "kavach", "ssh", "--", "sudo", "systemctl", action, "kubelet")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-ticks", type=int, default=16)
    ap.add_argument("--interval", type=float, default=15.0)
    a = ap.parse_args()
    audit = MemoryAuditLog()
    c = build_controller(Settings(mode="suggest", sie="local", autonomy_ledger="", incident_memory="",
                                  detectors=["node_conditions"]),
                         cluster=KubernetesCluster(), sources=Sources(nodes=KubernetesNodeSource()),
                         approval=StaticApproval(False), audit=audit)
    t0 = time.time()
    detected_at, reason = None, ""
    try:
        print("stopping kubelet:", kubelet("stop") or "ok", flush=True)
        for i in range(a.max_ticks):
            started = time.time()
            c.tick()
            esc = [e for e in audit.entries() if e["stage"] == "escalate"]
            inc = [e for e in audit.entries() if e["stage"] == "incident"]
            print(f"tick {i:2d} t={time.time() - t0:4.0f}s node incidents={len(inc)}", flush=True)
            if esc:
                detected_at, reason = round(time.time() - t0), esc[0]["reason"]
                break
            time.sleep(max(0.0, a.interval - (time.time() - started)))
    finally:
        print("starting kubelet:", kubelet("start") or "ok", flush=True)
        print(sh("kubectl", "--context", "kavach", "wait", "--for=condition=Ready", "node", "--all", "--timeout=180s"))
    if detected_at is None:
        print("RESULT: FAIL - node failure not detected")
        return 1
    print(f"RESULT: PASS - NodeNotReady detected and sent to a person {detected_at}s after the kubelet stopped")
    print(f"reason: {reason}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
