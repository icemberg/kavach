"""Production wiring: metrics come from the audit log; with GitOps a real change is a proposal, not a cluster write."""
from __future__ import annotations

from typing import Any, Dict, List

from kavach import telemetry
from kavach.adapters.memory import MemoryAuditLog
from kavach.reporting import group_by_incident, outcome, receipt
from kavach.telemetry_audit import TelemetryAuditLog

from test_controller import build, normal_traffic, scan


def _metric(text: str, name: str, **labels: str) -> float:
    want = ",".join(f'{k}="{v}"' for k, v in labels.items())
    for line in text.splitlines():
        if line.startswith(name) and (not labels or "{" + want + "}" in line or all(f'{k}="{v}"' in line for k, v in labels.items())):
            return float(line.rsplit(" ", 1)[1])
    return 0.0


def test_every_audited_stage_moves_its_metric():
    t = telemetry.Telemetry(metrics=True)
    previous = telemetry.use(t)  # use() returns the one it replaces
    try:
        log = TelemetryAuditLog(MemoryAuditLog())
        log.record("incident", {"incident": "i1", "diagnosis": {"category": "network_attack"}})
        log.record("guards", {"incident": "i1", "remedy": "isolate_pod", "verdicts": [{"guard": "blast_radius", "allowed": True}]})
        log.record("approval", {"incident": "i1", "remedy": "isolate_pod", "approved": True})
        log.record("execute", {"incident": "i1", "remedy": "isolate_pod", "dry_run": False})
        log.record("verify_eventual", {"incident": "i1", "passed": True})
        log.record("guards", {"incident": "i2", "remedy": "default_deny_ingress",
                              "verdicts": [{"guard": "blast_radius", "allowed": False}]})
        log.record("escalate", {"incident": "i3"})
        log.record("investigation", {"incident": "i3", "model": "Qwen/Qwen3.8-27B-FP8", "unsure": False})
        text = t.metrics_text().decode()
        assert _metric(text, "kavach_incidents_total", category="network_attack") == 1
        assert _metric(text, "kavach_plans_total", remedy="isolate_pod") == 1
        assert _metric(text, "kavach_guard_blocks_total", guard="blast_radius") == 1
        assert _metric(text, "kavach_approvals_total", decision="approved") == 1
        assert _metric(text, "kavach_fixes_total", remedy="isolate_pod", outcome="verified") == 1
        assert _metric(text, "kavach_escalations_total") == 1
        assert _metric(text, "kavach_investigations_total", outcome="proven") == 1
        assert len(list(log.entries())) == 8  # the audit log itself is unchanged
    finally:
        telemetry.use(previous)


class ProposingCluster:
    """Stands in for GitOpsCluster: reads and dry runs go to the real (here in-memory) cluster; a real change is
    only recorded as a pull request."""

    proposes_changes = True

    def __init__(self, live):
        self.live, self.proposals, self._incident = live, [], ""

    def set_incident(self, incident_id: str) -> None:
        self._incident = incident_id

    def apply(self, obj: Dict[str, Any], dry_run: bool = False) -> Dict[str, Any]:
        if dry_run:
            return self.live.apply(obj, dry_run=True)
        pr = {"incident": self._incident, "url": f"https://github.example/pr/{len(self.proposals) + 1}"}
        self.proposals.append(pr)
        return pr

    def patch(self, kind, name, namespace, patch, dry_run: bool = False) -> Dict[str, Any]:
        if dry_run:
            return self.live.patch(kind, name, namespace, patch, dry_run=True)
        pr = {"incident": self._incident, "url": f"https://github.example/pr/{len(self.proposals) + 1}"}
        self.proposals.append(pr)
        return pr

    def __getattr__(self, name):
        return getattr(self.live, name)


def test_with_gitops_a_fix_is_proposed_once_and_never_written_or_rolled_back(cluster):
    gitops = ProposingCluster(cluster)
    ticks = [normal_traffic() + scan(t) for t in (1_700_000_010, 1_700_000_020, 1_700_000_030)]
    c, audit, approval = build(gitops, ticks)
    for _ in range(3):
        c.tick()
    stages = [e["stage"] for e in audit.entries()]
    assert approval.asked, "a person still approves before the pull request is opened"
    assert stages.count("proposed") == 1, stages  # not proposed again while the PR waits for review
    assert "verify_immediate" not in stages and "rollback" not in stages
    assert cluster.get("NetworkPolicy", "kavach-quarantine", "shop") is None  # nothing written to the cluster
    prop = [e for e in audit.entries() if e["stage"] == "proposed"][0]
    assert prop["pull_requests"] and prop["pull_requests"][0].startswith("https://github.example/pr/")
    events = group_by_incident(audit.entries())[prop["incident"]]
    assert outcome(events) == "PROPOSED AS A PULL REQUEST"
    assert "Proposed as a pull request (GitOps)" in receipt(prop["incident"], events)
