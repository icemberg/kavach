"""Live check of KubernetesCluster + a real remedy cycle on the demo shop.

    dry-run -> execute isolate_pod(batch) -> prove batch is cut off and the shop
    still works -> undo -> prove everything is back.

Run against the minikube `kavach` context only.
"""
from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from kavach.adapters.kubernetes import KubernetesCluster  # noqa: E402
from kavach.domain.models import RemedyPlan, Subject, SubjectKind  # noqa: E402
from kavach.remedies.catalog import QUARANTINE_LABEL, RemedyCatalog  # noqa: E402


def sh(*args: str) -> str:
    return subprocess.run(["kubectl", "--context", "kavach", *args], capture_output=True, text=True, timeout=60).stdout.strip()


def probe(deploy: str, cmd: str) -> str:
    return sh("-n", "shop", "exec", f"deploy/{deploy}", "--", "sh", "-c", cmd)


def batch_to_redis() -> str:
    return probe("batch", "nc -z -w 2 redis 6379 && echo ALLOWED || echo BLOCKED").splitlines()[-1]


def wait_for(state: str, timeout_s: float = 60) -> float:
    """Poll until batch->redis reaches `state`; return seconds taken (-1 on timeout).
    Cilium needs time to re-identify a pod after its labels change."""
    t0 = time.time()
    while time.time() - t0 < timeout_s:
        if batch_to_redis() == state:
            return round(time.time() - t0, 1)
        time.sleep(1)
    return -1.0


def shop_works() -> str:
    return probe("loadgen", "curl -s -m 5 http://frontend/ || echo CURL_FAILED")


def main() -> int:
    if sh("config", "current-context") != "kavach":
        print("refusing: kubectl context is not 'kavach'")
        return 2
    c = KubernetesCluster()
    pods = c.pods("shop")
    print("pods:", sorted((p.name, p.ip, p.workload) for p in pods))
    batch = next(p for p in pods if p.labels.get("app") == "batch")
    print("resolve_ip:", c.resolve_ip(batch.ip))
    print("deployment cart replicas:", (c.get("Deployment", "cart", "shop") or {}).get("spec", {}).get("replicas"))
    print("existing network policies:", [p["metadata"]["name"] for p in c.list_network_policies("shop")])

    remedy = RemedyCatalog.default().get("isolate_pod")
    plan = RemedyPlan("isolate_pod", Subject(SubjectKind.POD, batch.name, "shop"),
                      {"pod": batch.name, "namespace": "shop", "incident_id": "live-check"}, "live adapter check")
    print("\nbefore:     batch->redis", batch_to_redis(), "| shop:", shop_works())
    remedy.execute(c, plan, dry_run=True)
    print("dry-run:    policy exists =", c.get("NetworkPolicy", "kavach-quarantine", "shop") is not None,
          "| label =", c.get("Pod", batch.name, "shop")["metadata"]["labels"].get(QUARANTINE_LABEL))
    rec = remedy.execute(c, plan, dry_run=False)
    t_block = wait_for("BLOCKED")
    cut, ok = batch_to_redis(), shop_works()
    print(f"isolated:   batch->redis {cut} after {t_block}s | shop: {ok}")
    remedy.undo(c, rec)
    t_back = wait_for("ALLOWED")
    back, ok2 = batch_to_redis(), shop_works()
    print(f"undo took effect after {t_back}s")
    print("after undo: batch->redis", back, "| shop:", ok2,
          "| policy exists =", c.get("NetworkPolicy", "kavach-quarantine", "shop") is not None,
          "| label =", c.get("Pod", batch.name, "shop")["metadata"]["labels"].get(QUARANTINE_LABEL))
    try:
        c.remove_managed("Deployment", "cart", "shop")
        print("FAIL: removed an object Kavach did not create")
    except PermissionError as e:
        print("refused delete of unmanaged object:", e)
    passed = cut == "BLOCKED" and back == "ALLOWED" and ok == ok2 == "cart ok"
    print("\nRESULT:", "PASS" if passed else "FAIL")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
