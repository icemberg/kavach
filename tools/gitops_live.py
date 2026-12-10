"""Live check of the GitOps features against a real Argo CD (v3.6.6 core install on minikube).

Argo CD syncs deploy/demo/shop.yaml from the public Kavach repository into `shop`, with self-heal on.
  1. self-heal: scale `frontend` by hand; Argo CD must put it back (why a live fix would not last);
  2. recent_changes('shop') must list the Argo CD sync with its Git revision;
  3. the real controller's guard chain must refuse a live scale_deployment on `frontend`;
  4. with a Git repository configured, OwnerRoutingCluster must turn the same fix into a pull request (a local bare
     Git remote and a local stand-in for the GitHub API: nothing reaches a real GitHub), and leave the cluster as is.

    python tools/gitops_live.py
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
CTX, NS = "kavach", "shop"


def kubectl(*args):
    return subprocess.run(["kubectl", "--context", CTX, *args], capture_output=True, text=True, timeout=120).stdout.strip()


def replicas():
    return kubectl("-n", NS, "get", "deploy", "frontend", "-o", "jsonpath={.spec.replicas}")


def main() -> int:
    from kavach.adapters.gitops import GitOpsCluster, GitOpsConfig, OwnerRoutingCluster
    from kavach.adapters.k8s_reader import LiveReader
    from kavach.adapters.kubernetes import KubernetesCluster
    from kavach.adapters.memory import MemoryAuditLog, StaticApproval
    from kavach.bootstrap import Settings, build_controller
    from kavach.controller import Sources
    from kavach.domain.models import RemedyPlan, Subject, SubjectKind
    from kavach.remedies.catalog import RemedyCatalog
    from kavach.safety.guards import GuardContext

    run = ROOT / "runs" / f"gitops_live_{time.strftime('%Y%m%d-%H%M%S')}"
    run.mkdir(parents=True, exist_ok=True)
    report = {}

    # 1. self-heal
    before = replicas()
    kubectl("-n", NS, "scale", "deploy", "frontend", "--replicas=3")
    t0, back = time.time(), None
    for _ in range(30):
        time.sleep(2)
        if replicas() == before:
            back = round(time.time() - t0, 1)
            break
    report["self_heal"] = {"replicas_in_git": before, "scaled_by_hand_to": "3", "put_back_after_s": back}
    print("1 self-heal:", report["self_heal"], flush=True)

    # 2. recent_changes
    rc = LiveReader().recent_changes(NS, 60)
    report["recent_changes_problems"] = rc["problems"]
    report["argo_rows"] = [c for c in rc["changes"] if c["object"].startswith("Argo CD")]
    print("2 recent_changes:", rc["problems"][:3], flush=True)

    # 3. the real guard chain refuses the live fix
    audit = MemoryAuditLog()
    c = build_controller(Settings(mode="enforce", approval_mode="strict", autonomy_ledger="", incident_memory="",
                                  learned_fixes="", learn_fixes=False, fix_debts="", investigations_per_hour=0,
                                  detectors=["k8s_events"]),
                         cluster=KubernetesCluster(), audit=audit, approval=StaticApproval(True), sources=Sources())
    plan = RemedyPlan("scale_deployment", Subject(SubjectKind.WORKLOAD, "frontend", NS),
                      {"deployment": "frontend", "namespace": NS, "add": 1}, "test")
    remedy = c.catalog.get("scale_deployment")
    ok, verdicts = c.guards.evaluate(GuardContext(plan, remedy, remedy.changes(c.cluster, plan)))
    report["guard"] = {"allowed": ok, "last": verdicts[-1].__dict__}
    print("3 guard:", ok, verdicts[-1].reason[:160], flush=True)

    # 4. routing to a pull request (local Git remote + local GitHub stand-in)
    from _fake_http import FakeHttp  # tests/_fake_http.py

    opened = []

    def route(method, path, query, body, headers):
        if method == "POST" and path.endswith("/pulls"):
            opened.append(body)
            return 201, {"number": len(opened), "html_url": f"http://stand-in/pull/{len(opened)}", "state": "open"}
        return 404, {}

    http = FakeHttp(route)
    tmp = Path(tempfile.mkdtemp(prefix="kavach-gitops-"))
    git = lambda *a, cwd=None: subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True)  # noqa: E731
    git("init", "--quiet", "--bare", "--initial-branch=main", str(tmp / "remote.git"))
    git("clone", "--quiet", str(tmp / "remote.git"), str(tmp / "work"))
    (tmp / "work" / "README.md").write_text("infra\n")
    git("add", ".", cwd=tmp / "work")
    git("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "--quiet", "-m", "seed", cwd=tmp / "work")
    git("push", "--quiet", "origin", "HEAD:refs/heads/main", cwd=tmp / "work")
    os.environ["GITHUB_TOKEN"] = "stand-in"
    live = KubernetesCluster()
    routing = OwnerRoutingCluster(live, GitOpsCluster(live, GitOpsConfig(
        repo_path=str(tmp / "work"), folder="clusters/kavach/kavach", github_repo="local/stand-in",
        github_api=http.url)))
    routing.set_incident("live-gitops-1")
    before = replicas()
    RemedyCatalog.default().get("scale_deployment").execute(routing, plan, dry_run=False)
    report["routing"] = {"became_pull_request": routing.proposes_changes, "pull_requests": len(opened),
                         "replicas_before": before, "replicas_after": replicas(),
                         "pr_title": opened[0]["title"] if opened else None}
    http.close()
    print("4 routing:", report["routing"], flush=True)
    (run / "report.json").write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
    print(f"wrote {run / 'report.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
