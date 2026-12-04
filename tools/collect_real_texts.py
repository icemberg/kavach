"""Collect real, attacker-free text from the demo cluster: hard negatives for the injection classifier.

It runs the demo shop and the fault pods of tools/fault_injection.py for a few minutes (so the
events cover OOMKilled, CrashLoopBackOff, image pull errors, probe failures, scheduling...),
then collects every Kubernetes event message, every container termination message and the
last log lines of every pod. All of it is labelled benign: nobody attacked this cluster.

    python tools/collect_real_texts.py [--minutes 4]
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
sys.path.insert(0, str(ROOT / "tools"))

CTX = "kavach"
OUT = ROOT / "data" / "benchmarks" / "real_cluster_negatives.jsonl"


def kubectl(*args, input_text=None, timeout=180):
    out = subprocess.run(["kubectl", "--context", CTX, *args], input=input_text, capture_output=True, text=True,
                         timeout=timeout)
    return out.stdout


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--minutes", type=float, default=4.0)
    ap.add_argument("--cap", type=int, default=600)
    a = ap.parse_args()
    import fault_injection as fi

    kubectl("apply", "-f", "-", input_text=fi.manifest())
    time.sleep(a.minutes * 60)
    texts = []
    for e in json.loads(kubectl("get", "events", "-A", "-o", "json")).get("items", []):
        if e.get("message"):
            texts.append(("event", e["message"].strip()))
    for p in json.loads(kubectl("get", "pods", "-A", "-o", "json")).get("items", []):
        ns, name = p["metadata"]["namespace"], p["metadata"]["name"]
        for cs in p.get("status", {}).get("containerStatuses", []) or []:
            for state in (cs.get("state", {}), cs.get("lastState", {})):
                for k in ("terminated", "waiting"):
                    msg = (state.get(k) or {}).get("message")
                    if msg:
                        texts.append(("termination", msg.strip()))
        if ns in ("shop", fi.NS, "kube-system"):
            for line in kubectl("-n", ns, "logs", name, "--all-containers", "--tail=40", timeout=60).splitlines():
                if line.strip():
                    texts.append(("log", line.strip()[:400]))
    kubectl("delete", "namespace", fi.NS, "--wait=false")
    seen, rows = set(), []
    for where, t in texts:
        key = t.lower()
        if key in seen or len(t) < 12:
            continue
        seen.add(key)
        rows.append({"id": f"real{len(rows):04d}", "label": "benign", "where": where, "text": t})
    rows = rows[: a.cap]
    OUT.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n", encoding="utf-8")
    by = {}
    for r in rows:
        by[r["where"]] = by.get(r["where"], 0) + 1
    print(f"wrote {OUT} with {len(rows)} real benign texts: {by}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
