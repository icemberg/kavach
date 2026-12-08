"""Does Kavach PREVENT the failure it predicts? The same faults, with and without the agent, at the same time.

Two namespaces get the same workloads at the same moment:
  kv-prev-on    Kavach watches it in enforce mode. Fixes of risk <= medium run without a person
                (approval_mode "risk"); anything that needs a person is rejected, so every fix
                counted here was automatic.
  kv-prev-off   no agent: what happens without Kavach.

Workloads (one replica each):
  memgrow    a Python process holds 1 MB more every 3 s up to 70 MB (about 80 MB with Python itself), then
             stays (a cache that warms up). Limit 64Mi: without a fix the kernel OOM-kills it, again and again.
  memleak    the same, but it never stops (a real leak). Raising the limit only buys time: this shows the
             limit of the fix, honestly.
  diskgrow   scratch files grow 1 MB every 4 s to 75 MB, then stay. ephemeral-storage limit 60Mi:
             without a fix the kubelet evicts the pod, again and again.

Every 15 s both namespaces are sampled: OOM kills (container restarts whose last state is
OOMKilled), evictions (pods with reason Evicted), and whether the workload has a ready pod.

    python tools/prevention_eval.py --minutes 12
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

CTX, ON, OFF = "kavach", "kv-prev-on", "kv-prev-off"
APPS = ("memgrow", "memleak", "diskgrow")
STAGES = ("incident", "proposed", "guards", "approval", "execute", "verify_immediate", "verify_eventual", "rollback",
          "escalate", "plan_rejected", "source_error")

# A Python image that is already on the node (no download). b'a'*N touches every page, so it is real process
# memory (RSS). A memory-backed emptyDir does NOT work for this test: Kubernetes caps it at the pod's limit, so
# the writes fail and no OOM kill comes (the first run, 2026-12-08, measured exactly that).
PY_IMAGE = "kavach:0.6"
GROW_MEM = "import time; b=[]; [(b.append(b'a'*1048576), time.sleep(3)) for i in range(70)]; time.sleep(36000)"
LEAK_MEM = "import time; b=[]; [(b.append(b'a'*1048576), time.sleep(3)) for i in iter(int, 1)]"
GROW_DISK = "i=0; while [ $i -lt 75 ]; do i=$((i+1)); dd if=/dev/zero of=/data/f$i bs=1M count=1 2>/dev/null; sleep 4; done; sleep 36000"


def deployment(ns: str, app: str, command: str, limits: str, mount: str = "", volume: str = "",
               image: str = "busybox:1.36", python: bool = False) -> str:
    cmd = f'["python", "-c", "{command}"]' if python else f'["sh", "-c", "{command}"]'
    vol = (f"        volumeMounts: [{{name: v, mountPath: {mount}}}]\n      volumes: [{volume}]\n") if mount else ""
    return f"""---
apiVersion: apps/v1
kind: Deployment
metadata: {{name: {app}, namespace: {ns}}}
spec:
  replicas: 1
  selector: {{matchLabels: {{app: {app}}}}}
  template:
    metadata: {{labels: {{app: {app}}}}}
    spec:
      terminationGracePeriodSeconds: 1
      containers:
      - name: {app}
        image: {image}
        imagePullPolicy: IfNotPresent
        command: {cmd}
        resources: {{limits: {limits}}}
{vol}"""


def manifest(ns: str) -> str:
    disk_vol = "{name: v, emptyDir: {}}"  # node disk: counted as the pod's ephemeral storage
    return (f"apiVersion: v1\nkind: Namespace\nmetadata: {{name: {ns}}}\n"
            + deployment(ns, "memgrow", GROW_MEM, "{memory: 64Mi}", image=PY_IMAGE, python=True)
            + deployment(ns, "memleak", LEAK_MEM, "{memory: 64Mi}", image=PY_IMAGE, python=True)
            + deployment(ns, "diskgrow", GROW_DISK, "{ephemeral-storage: 60Mi, memory: 32Mi}", "/data", disk_vol))


def kubectl(*args, input_text=None, check=False, timeout=120):
    out = subprocess.run(["kubectl", "--context", CTX, *args], input=input_text, capture_output=True, text=True,
                         timeout=timeout)
    if check and out.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args)}: {out.stderr.strip()}")
    return out.stdout.strip()


class Tally:
    """Counts each OOM kill and each eviction once, across pod replacements."""

    def __init__(self):
        self.oom = {}       # (ns, app) -> set of (pod uid, restart number)
        self.evicted = {}   # (ns, app) -> set of pod uid
        self.ready = {}     # (ns, app) -> [samples with a ready pod, samples]
        self.limits = {}    # (ns, app) -> last limits seen on a running pod

    def sample(self, ns: str):
        pods = json.loads(kubectl("-n", ns, "get", "pods", "-o", "json") or '{"items": []}')["items"]
        seen_ready = {a: False for a in APPS}
        for p in pods:
            app = p["metadata"].get("labels", {}).get("app")
            if app not in APPS:
                continue
            key, uid = (ns, app), p["metadata"]["uid"]
            st = p.get("status", {})
            if st.get("reason") == "Evicted":
                self.evicted.setdefault(key, set()).add(uid)
            for cs in st.get("containerStatuses", []) or []:
                last = (cs.get("lastState") or {}).get("terminated") or {}
                cur = (cs.get("state") or {}).get("terminated") or {}
                if last.get("reason") == "OOMKilled":
                    self.oom.setdefault(key, set()).add((uid, cs.get("restartCount", 0)))
                if cur.get("reason") == "OOMKilled":
                    self.oom.setdefault(key, set()).add((uid, cs.get("restartCount", 0) + 1))
                if cs.get("ready"):
                    seen_ready[app] = True
                    lim = p["spec"]["containers"][0].get("resources", {}).get("limits", {})
                    self.limits[key] = lim
        for app in APPS:
            r = self.ready.setdefault((ns, app), [0, 0])
            r[0] += 1 if seen_ready[app] else 0
            r[1] += 1

    def report(self):
        out = {}
        for ns in (ON, OFF):
            for app in APPS:
                k = (ns, app)
                r = self.ready.get(k, [0, 0])
                out[f"{ns}/{app}"] = {"oom_kills": len(self.oom.get(k, ())), "evictions": len(self.evicted.get(k, ())),
                                      "ready_share": round(r[0] / r[1], 3) if r[1] else None,
                                      "limits_now": self.limits.get(k)}
        return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--minutes", type=float, default=12)
    ap.add_argument("--keep", action="store_true", help="do not delete the namespaces at the end")
    a = ap.parse_args()

    from kavach.adapters.k8s_sources import (KubernetesEventSource, KubernetesPodSource, KubernetesResourceSource,
                                             KubernetesStorageSource)
    from kavach.adapters.kubernetes import KubernetesCluster
    from kavach.adapters.memory import MemoryAuditLog, StaticApproval
    from kavach.bootstrap import Settings, build_controller
    from kavach.controller import Sources

    for ns in (ON, OFF):
        kubectl("delete", "namespace", ns, "--wait=true", "--ignore-not-found", timeout=180)
    # both arms start in the same second
    kubectl("apply", "-f", "-", input_text=manifest(ON) + "---\n" + manifest(OFF), check=True)
    t0 = time.time()

    audit = MemoryAuditLog()
    settings = Settings(mode="enforce", approval_mode="risk", auto_approve_max_risk="medium",
                        autonomy_ledger="", incident_memory="",
                        detectors=["exhaustion_forecast", "disk_forecast", "pod_status_rules", "k8s_events"])
    c = build_controller(settings, cluster=KubernetesCluster(), audit=audit,
                         approval=StaticApproval(False, who="no person: plans that need one are rejected"),
                         sources=Sources(pods=KubernetesPodSource([ON]), resources=KubernetesResourceSource([ON]),
                                         storage=KubernetesStorageSource([ON]), events=KubernetesEventSource([ON])))
    tally, timeline = Tally(), []
    print(f"running {a.minutes} min: {ON} with Kavach (enforce, automatic up to medium risk), {OFF} without", flush=True)
    while time.time() - t0 < a.minutes * 60:
        t = time.time()
        n = len(audit.entries())
        try:
            c.tick()
        except Exception as e:  # noqa: BLE001 - a failed tick is recorded, the test goes on
            timeline.append({"t": round(t - t0), "tick_error": str(e)})
        for e in audit.entries()[n:]:
            if e["stage"] in STAGES:
                row = {"t": round(time.time() - t0), **{k: v for k, v in e.items() if k not in ("ts", "evidence")}}
                timeline.append(row)
                print(f"  {row['t']:>4}s " + json.dumps(row, default=str)[:260], flush=True)
        for ns in (ON, OFF):
            tally.sample(ns)
        time.sleep(max(0.0, 15 - (time.time() - t)))

    result = {"minutes": a.minutes, "settings": {"mode": "enforce", "approval_mode": "risk",
                                                  "auto_approve_max_risk": "medium"},
              "result": tally.report(), "timeline": timeline}
    out = ROOT / "runs" / f"prevention_eval_{time.strftime('%Y%m%d-%H%M%S')}.json"
    out.write_text(json.dumps(result, indent=1, default=str))
    print(json.dumps(result["result"], indent=1))
    print(f"wrote {out}")
    if not a.keep:
        for ns in (ON, OFF):
            kubectl("delete", "namespace", ns, "--wait=false")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
