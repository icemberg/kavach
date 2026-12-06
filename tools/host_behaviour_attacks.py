"""Attacks that today's rules are not built for, run from inside the demo shop, for the behaviour-model test.

Each attack runs about 4 minutes from one workload, with normal traffic in between; the start and end of each
is written to a JSON-lines file (the ground truth for tools/host_behaviour_live.py run). Outside addresses are
reserved documentation addresses (TEST-NET-2/3): no real host outside the cluster is ever contacted.

    python tools/host_behaviour_attacks.py --out runs/hb/attacks.jsonl [--gap 360] [--wait 0]
"""
from __future__ import annotations

import argparse
import json
import subprocess
import time
from pathlib import Path

CTX, NS = "kavach", "shop"


def kubectl(*args: str, timeout: int = 600) -> str:
    out = subprocess.run(["kubectl", "--context", CTX, "-n", NS, *args], capture_output=True, text=True,
                         encoding="utf-8", errors="replace", timeout=timeout)
    return out.stdout.strip()


def pod_ip(app: str) -> str:
    return kubectl("get", "pod", "-l", f"app={app}", "-o", "jsonpath={.items[0].status.podIP}")


def attacks() -> list:
    ips = {a: pod_ip(a) for a in ("frontend", "cart", "web", "api")}
    probe_targets = " ".join(ips.values())
    return [
        ("slow port probe", "shop/batch", "batch",  # 1-2 ports per target per 15 s poll: under the scan rule (10)
         f"for i in $(seq 1 24); do for t in {probe_targets}; do nc -z -w1 $t $((2000+i)); done; sleep 8; done"),
        ("lateral movement", "shop/batch", "batch",  # the batch job starts calling services it never used
         "for i in $(seq 1 24); do curl -s -m2 -o /dev/null http://cart:8080/; curl -s -m2 -o /dev/null http://web/; "
         "curl -s -m2 -o /dev/null http://api:5678/; sleep 8; done"),
        ("web brute force", "shop/webclient", "webclient",  # a known client hammers known pages: volume only
         "i=0; while [ $i -lt 1500 ]; do curl -s -m1 -o /dev/null http://web/admin$i; i=$((i+1)); done"),
        ("miner beacon", "shop/worker", "worker",  # a worker calls out to mining-pool ports (TEST-NET addresses)
         "for i in $(seq 1 48); do nc -w1 203.0.113.10 3333 </dev/null; nc -w1 198.51.100.7 4444 </dev/null; sleep 4; done"),
        ("dns tunnelling", "shop/batch", "batch",  # many random names to the cluster DNS: a known peer, odd volume
         "for i in $(seq 1 700); do nslookup x$i$RANDOM.shop.svc.cluster.local >/dev/null 2>&1; sleep 0.25; done"),
        ("ssh brute force", "shop/worker", "worker",  # repeated connections to port 22 (refused)
         f"for i in $(seq 1 240); do nc -w1 {ips['cart']} 22 </dev/null; nc -w1 {ips['web']} 22 </dev/null; done"),
    ]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--gap", type=float, default=360, help="seconds of normal traffic between attacks")
    ap.add_argument("--wait", type=float, default=0, help="seconds to wait before the first attack")
    a = ap.parse_args()
    time.sleep(a.wait)
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    for name, src, app, cmd in attacks():
        start = time.time()
        kubectl("exec", f"deploy/{app}", "--", "sh", "-c", cmd, timeout=900)
        end = time.time()
        with out.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"name": name, "src": src, "start": round(start, 1), "end": round(end, 1)}) + "\n")
        print(f"{name}: {end - start:.0f} s from {src}", flush=True)
        time.sleep(a.gap)


if __name__ == "__main__":
    main()
