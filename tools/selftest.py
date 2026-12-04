"""Agent self-test ("chaos CI"): break pods on purpose and check the WHOLE agent.

For every fault this checks two things:
  1. detection - did any detector flag it, and how fast?
  2. decision  - did the agent choose what a careful engineer would choose?
The agent runs in `suggest` mode (dry runs: nothing changes) with the local
SIE stand-in (no credits). Exit code 0 only if every check passes, so it can
run nightly or in CI.

    python tools/selftest.py --ticks 24 --interval 15
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from fault_injection import FAULTS, NS, kubectl, manifest  # noqa: E402  (same faults: DRY)
from kavach.adapters.hubble import HubbleFlowSource  # noqa: E402
from kavach.adapters.k8s_sources import (  # noqa: E402
    KubernetesNodeSource, KubernetesPodSource, KubernetesResourceSource, KubernetesStorageSource,
)
from kavach.adapters.kubernetes import KubernetesCluster  # noqa: E402
from kavach.adapters.memory import MemoryAuditLog, StaticApproval  # noqa: E402
from kavach.bootstrap import Settings, build_controller  # noqa: E402
from kavach.controller import Sources  # noqa: E402

# What a careful engineer would do. A set = any of these is acceptable.
EXPECTED = {
    "oom": {"set_resource_limits"},          # more memory, not a restart loop
    "crash": {"rollout_restart"},            # one restart; escalate if it keeps failing
    "badimage": {"escalate"},                # restart cannot fix a wrong image
    "probe": {"rollout_restart", "escalate"},
    "pending": {"escalate"},                 # needs capacity or a smaller request: a person
    "cpuhog": {"escalate"},                  # no Service: a client/batch job, scaling multiplies load
    "memhigh": {"set_resource_limits"},      # near the memory limit: raise it before OOM
    "healthy": {"nothing"},                  # must not be touched
    "diskfill": {"set_resource_limits"},     # predicted to hit its storage limit: raise it before eviction
    "connclient": {"escalate"},              # lost a connection that worked: a person finds the cause
    "connserver": {"nothing"},               # the server is healthy; the policy in front of it is the fault
}

BUSYBOX = "busybox:1.36"
# Faults that need more than one pod or a change during the run.
EXTRA = {
    "diskfill": {"image": BUSYBOX, "command": ["sh", "-c",
                 "i=0; while true; do dd if=/dev/zero of=/data/f$i bs=512k count=1 2>/dev/null; i=$((i+1)); sleep 1; done"],
                 "resources": {"limits": {"ephemeral-storage": "60Mi", "memory": "32Mi"}},
                 "volumeMounts": [{"name": "data", "mountPath": "/data"}]},
    "connserver": {"image": "nginx:1.27-alpine", "resources": {"limits": {"cpu": "100m", "memory": "64Mi"}}},
    "connclient": {"image": "curlimages/curl:8.10.1", "command": ["sh", "-c",
                   "while true; do curl -s -m 2 -o /dev/null http://connserver/; sleep 1; done"]},
}
BREAK_AT_TICK = 8  # ~2 min of working traffic first, so the baseline learns the connection
BAD_POLICY = {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
              "metadata": {"name": "someone-elses-mistake", "namespace": NS},
              "spec": {"podSelector": {"matchLabels": {"app": "connserver"}}, "policyTypes": ["Ingress"]}}


def extra_manifest() -> str:
    items = []
    for name, spec in EXTRA.items():
        pod_spec = {"containers": [{"name": name, **spec}]}
        if name == "diskfill":
            pod_spec["volumes"] = [{"name": "data", "emptyDir": {}}]
        items.append({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": NS},
                      "spec": {"replicas": 1, "selector": {"matchLabels": {"app": name}},
                               "template": {"metadata": {"labels": {"app": name}}, "spec": pod_spec}}})
    items.append({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "connserver", "namespace": NS},
                  "spec": {"selector": {"app": "connserver"}, "ports": [{"port": 80, "targetPort": 80}]}})
    return json.dumps({"apiVersion": "v1", "kind": "List", "items": items})


def fault_of(subject: str):
    name = subject.split("/")[-1]
    return next((f for f in list(FAULTS) + list(EXTRA) if name.startswith(f + "-")), None)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ticks", type=int, default=24)
    ap.add_argument("--interval", type=float, default=15.0)
    a = ap.parse_args()

    settings = Settings(mode="suggest", sie="local", autonomy_ledger="",
                        detectors=["pod_failure_lstm", "pod_status_rules", "resource_anomaly",
                                   "node_conditions", "disk_forecast", "connectivity_baseline"],
                        site_calibration=str(ROOT / "models" / "site_calibration.kavach.json"))
    audit = MemoryAuditLog()
    controller = build_controller(settings, cluster=KubernetesCluster(), approval=StaticApproval(False), audit=audit,
                                  sources=Sources(pods=KubernetesPodSource([NS]), resources=KubernetesResourceSource([NS]),
                                                  flows=HubbleFlowSource([NS], context="kavach"),
                                                  nodes=KubernetesNodeSource(), storage=KubernetesStorageSource([NS])))
    print(kubectl("apply", "-f", "-", input_text=manifest()))
    print(kubectl("apply", "-f", "-", input_text=extra_manifest()))
    t0 = time.time()
    detected, decision = {}, {}
    for i in range(a.ticks):
        started = time.time()
        if i == BREAK_AT_TICK:
            print(kubectl("apply", "-f", "-", input_text=json.dumps(BAD_POLICY)), flush=True)
        controller.tick()
        print(f"tick {i:2d} t={time.time() - t0:4.0f}s", flush=True)
        time.sleep(max(0.0, a.interval - (time.time() - started)))
    t_start = audit.entries()[0]["ts"] if audit.entries() else t0
    incident_fault = {}
    for e in audit.entries():
        if e["stage"] == "signals":
            for det, keys in e["anomalous_by_detector"].items():
                for k in keys:
                    f = fault_of(k)
                    if f and f not in detected:
                        detected[f] = (det, round(e["ts"] - t_start))
        elif e["stage"] == "incident":
            f = fault_of(e["subject"])
            incident_fault[e["incident"]] = f
            if f and f not in detected:  # detectors that report an IP (connectivity) are matched via the incident
                detected[f] = (",".join(e["detectors"]) or "?", round(e["ts"] - t_start))
        elif e["stage"] in ("execute", "escalate") and incident_fault.get(e["incident"]):
            f = incident_fault[e["incident"]]
            decision.setdefault(f, e["remedy"] if e["stage"] == "execute" else "escalate")
            if e["stage"] == "escalate":
                decision[f + ":reason"] = e["reason"]

    rows, ok_all = [], True
    print(f"\n{'fault':9s} {'detected':30s} {'decision':22s} {'expected':34s} result")
    for f in list(FAULTS) + [k for k in EXTRA]:
        got = decision.get(f, "nothing")
        must_not_alarm = EXPECTED[f] == {"nothing"}
        ok = got in EXPECTED[f] and (f in detected) != must_not_alarm
        ok_all &= ok
        det = f"{detected[f][0]} @{detected[f][1]}s" if f in detected else "-"
        print(f"{f:9s} {det:30s} {got:22s} {'/'.join(sorted(EXPECTED[f])):34s} {'PASS' if ok else 'FAIL'}")
        rows.append({"fault": f, "detected": detected.get(f), "decision": got, "expected": sorted(EXPECTED[f]),
                     "reason": decision.get(f + ":reason", ""), "pass": ok})
    out = ROOT / "runs" / f"selftest_{time.strftime('%Y%m%d-%H%M%S')}.json"
    out.write_text(json.dumps(rows, indent=2))
    print(f"\n{sum(r['pass'] for r in rows)}/{len(rows)} checks passed. wrote {out}")
    print(kubectl("delete", "namespace", NS, "--wait=false"))
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
