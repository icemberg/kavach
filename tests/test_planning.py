"""RankedPlanner: a model review that can only make a plan more cautious."""
from __future__ import annotations

from typing import Sequence

from kavach.domain.models import Diagnosis, Domain, Incident, RemedyPlan, Signal, Subject, SubjectKind
from kavach.planning import PERSON, RankedPlanner
from kavach.ports import PlannerPort

SUBJ = Subject(SubjectKind.POD, "leaky-1", "shop")
INC = Incident(SUBJ, [Signal("pod_status_rules", Domain.POD_HEALTH, SUBJ, 0.9, True, "OOMKilled", {"workload": "leaky"})])
DIAG = Diagnosis(INC.id, "pod_failure", None, 0.9, "OOMKilled 3 times", facts={"failure reason": "OOMKilled"})
PLAN = RemedyPlan("set_resource_limits", SUBJ, {"deployment": "leaky", "resource": "memory", "factor": 1.5}, "OOM")


class Rules(PlannerPort):
    def __init__(self, steps):
        self.steps, self.last_reason = steps, "" if steps else "a person decides: node down"

    def plan(self, incident, diagnosis, catalog) -> list[RemedyPlan]:
        return list(self.steps)


class Decide:
    def __init__(self, p_action: float | None = None, p_person: float | None = None, fail: bool = False):
        self.p_action, self.p_person, self.fail, self.asked = p_action, p_person, fail, []

    def decide(self, text: str, question: str, choices: Sequence[str]) -> dict[str, float]:
        self.asked.append((text, choices))
        if self.fail:
            raise RuntimeError("SIE down")
        return {choices[0]: self.p_action, choices[1]: self.p_person}


def test_agreement_keeps_the_plan_and_notes_it():
    sie = Decide(0.9, 0.1)
    p = RankedPlanner(Rules([PLAN]), sie)
    out = p.plan(INC, DIAG, [])
    assert [s.remedy for s in out] == ["set_resource_limits"] and "model review agrees (P=0.90)" in out[0].rationale
    assert p.last_review["verdict"] == "agreed"
    text, choices = sie.asked[0]
    assert "OOMKilled" in text and choices == ["raise the resource limit of the deployment (deployment leaky, factor 1.5, resource memory)", PERSON]


def test_a_confident_veto_sends_it_to_a_person():
    p = RankedPlanner(Rules([PLAN]), Decide(0.2, 0.8))
    assert p.plan(INC, DIAG, []) == []
    assert p.last_review["verdict"] == "vetoed" and "prefers a person" in p.last_reason


def test_an_unsure_model_abstains():
    p = RankedPlanner(Rules([PLAN]), Decide(0.45, 0.55), min_confidence=0.7)
    out = p.plan(INC, DIAG, [])
    assert out and out[0].remedy == "set_resource_limits" and p.last_review["verdict"] == "abstained"


def test_the_model_is_not_asked_when_the_rules_already_escalate():
    sie = Decide(0.9, 0.1)
    p = RankedPlanner(Rules([]), sie)
    assert p.plan(INC, DIAG, []) == [] and sie.asked == [] and "node down" in p.last_reason


def test_no_review_never_changes_the_plan():
    p = RankedPlanner(Rules([PLAN]), Decide(fail=True))
    assert p.plan(INC, DIAG, []) == [PLAN] and p.last_review["verdict"] == "unavailable"


def test_a_bad_image_right_after_a_new_revision_is_rolled_back_and_an_old_one_goes_to_a_person():
    """Found live (2026-12-09): a bad image tag after `kubectl set image` went to a person though the old version ran."""
    from datetime import datetime, timedelta, timezone

    from kavach.adapters.local_ai import KeywordSie, RulePlanner
    from kavach.adapters.memory import InMemoryCluster
    from kavach.correlation import Correlator, Diagnoser
    from kavach.domain.models import Domain, Signal, Subject, SubjectKind

    def setup(age_s):
        c = InMemoryCluster()
        c.add_deployment("web", "shop", replicas=1, containers=[{"name": "web", "image": "web:bad"}])
        c.objects[("Deployment", "shop", "web")]["metadata"].setdefault("annotations", {})["deployment.kubernetes.io/revision"] = "2"
        now = datetime.now(timezone.utc)
        for rev, img, age in ((1, "web:good", 86400), (2, "web:bad", age_s)):
            c.objects[("ReplicaSet", "shop", f"web-{rev}")] = {"kind": "ReplicaSet", "metadata": {
                "name": f"web-{rev}", "namespace": "shop", "creationTimestamp": (now - timedelta(seconds=age)).isoformat(),
                "annotations": {"deployment.kubernetes.io/revision": str(rev)},
                "ownerReferences": [{"kind": "Deployment", "name": "web"}]},
                "spec": {"template": {"metadata": {"labels": {"app": "web"}}, "spec": {"containers": [{"name": "web", "image": img}]}}}}
        return c

    sig = Signal("pod_status_rules", Domain.POD_HEALTH, Subject(SubjectKind.POD, "web-2-abcde", "shop"), 1.0, True,
                 "ImagePullBackOff", {"workload": "web", "events": []})
    for age, expect in ((120, ["rollout_undo"]), (3 * 86400, [])):
        c = setup(age)
        if not c.replica_sets("web", "shop"):
            import pytest
            pytest.skip("the in-memory cluster has no replica_sets() for added objects")
        inc = Correlator(c).correlate([sig])[0]
        d = Diagnoser(KeywordSie()).diagnose(inc)
        assert [p.remedy for p in RulePlanner(c).plan(inc, d, ["rollout_undo", "rollout_restart"])] == expect, age


def test_a_planned_rollback_names_the_failing_version():
    """rollout_undo carries the failing pod's pod-template-hash, so it can refuse when someone fixed it first."""
    from kavach.adapters.local_ai import _failing_hash
    from kavach.adapters.memory import InMemoryCluster

    c = InMemoryCluster()
    c.add_pod("web-2-abcde", "shop", "10.0.0.9", {"app": "web", "pod-template-hash": "5d4f8"}, workload="web")
    assert _failing_hash(c, Subject(SubjectKind.POD, "web-2-abcde", "shop")) == {"failing_hash": "5d4f8"}
    assert _failing_hash(c, Subject(SubjectKind.WORKLOAD, "web", "shop")) == {}


def _rolled_out(c, name, ns, age_s):
    """A Deployment whose current revision (2) was created `age_s` seconds ago."""
    from datetime import datetime, timedelta, timezone

    c.add_deployment(name, ns, replicas=1, containers=[{"name": name, "image": f"{name}:2"}])
    c.objects[("Deployment", ns, name)]["metadata"].setdefault("annotations", {})["deployment.kubernetes.io/revision"] = "2"
    now = datetime.now(timezone.utc)
    for rev, age in ((1, 86400), (2, age_s)):
        c.objects[("ReplicaSet", ns, f"{name}-{rev}")] = {"kind": "ReplicaSet", "metadata": {
            "name": f"{name}-{rev}", "namespace": ns, "creationTimestamp": (now - timedelta(seconds=age)).isoformat(),
            "annotations": {"deployment.kubernetes.io/revision": str(rev)},
            "ownerReferences": [{"kind": "Deployment", "name": name}]},
            "spec": {"template": {"metadata": {"labels": {"app": name}}, "spec": {"containers": [{"name": name}]}}}}


def test_new_edges_right_after_a_rollout_are_the_change_not_lateral_movement():
    """Found on the production-app test (2026-12-11): a frontend env change (new cart address) was called lateral
    movement and the frontend was quarantined. A recent rollout + contract-only evidence -> a person, not isolate."""
    from kavach.adapters.local_ai import RulePlanner
    from kavach.adapters.memory import InMemoryCluster
    from kavach.domain.models import Diagnosis, Domain, Incident, Signal

    def plan(age_s, label):
        c = InMemoryCluster()
        _rolled_out(c, "frontend", "shop", age_s)
        c.add_pod("frontend-2-x", "shop", "10.0.0.10", {"app": "frontend"}, workload="frontend")
        sig = Signal("service_contract", Domain.NETWORK, Subject(SubjectKind.POD, "frontend-2-x", "shop"), 1.0, True,
                     label, {"new_edges": ["shop/cartservice:7071"], "new_edge_count": 1})
        inc = Incident(Subject(SubjectKind.POD, "frontend-2-x", "shop"), [sig])
        d = Diagnosis(inc.id, "network_attack", "LateralMovement", 0.9, "rule detector matched LateralMovement")
        planner = RulePlanner(c)
        return [p.remedy for p in planner.plan(inc, d, ["isolate_pod"])], planner.last_reason

    remedies, why = plan(120, "ContractViolation")
    assert remedies == [] and "new revision of frontend" in why and "cartservice:7071" in why
    assert plan(3 * 3600, "ContractViolation")[0] == ["isolate_pod"]  # no recent rollout: an attack, as before
    assert plan(120, "PortScan")[0] == ["isolate_pod"]  # a scan is not a contract-only change: acts as before


def test_a_reused_replicaset_still_counts_as_a_recent_rollout_through_its_new_pods():
    """Going back to a template used before, Kubernetes reuses the old ReplicaSet (old creation time). Found on the
    production-app test (2026-12-11): the rollout looked hours old and the rollback was not planned."""
    from datetime import datetime, timedelta, timezone

    from kavach.adapters.local_ai import _rolled_out_within
    from kavach.adapters.memory import InMemoryCluster

    c = InMemoryCluster()
    _rolled_out(c, "web", "shop", 3 * 86400)  # revision 2's ReplicaSet was created three days ago
    c.add_pod("web-2-new", "shop", "10.0.0.9", {"app": "web"}, workload="web")
    pod = c.objects[("Pod", "shop", "web-2-new")]["metadata"]
    pod["ownerReferences"] = [{"kind": "ReplicaSet", "name": "web-2"}]
    pod["creationTimestamp"] = (datetime.now(timezone.utc) - timedelta(seconds=90)).isoformat()
    assert _rolled_out_within(c, "web", "shop", 900)  # its pods are 90 s old: the revision just started again
    pod["creationTimestamp"] = (datetime.now(timezone.utc) - timedelta(days=3)).isoformat()
    assert not _rolled_out_within(c, "web", "shop", 900)  # old pods too: no recent rollout


def test_more_traffic_on_known_connections_is_not_isolated_as_lateral_movement():
    """Found on the production-app test (2026-12-11): a load generator sent more requests while the shop failed
    fast; the classifier said "lateral movement" and the pod was quarantined."""
    from kavach.adapters.local_ai import RulePlanner
    from kavach.adapters.memory import InMemoryCluster
    from kavach.domain.models import Diagnosis, Domain, Incident, Signal

    c = InMemoryCluster()
    c.add_deployment("loadgen", "shop")
    c.add_pod("loadgen-1", "shop", "10.0.0.77", {"app": "loadgen"}, workload="loadgen")
    pod = Subject(SubjectKind.POD, "loadgen-1", "shop")

    def plan(label, new_edges):
        sig = Signal("service_contract", Domain.NETWORK, pod, 1.0, True, label,
                     {"new_edge_count": new_edges, "values": {"flows": 48}, "z": {"flows": 7.1}})
        inc = Incident(pod, [sig])
        planner = RulePlanner(c)
        d = Diagnosis(inc.id, "network_attack", "LateralMovement", 0.77, "SIE classified evidence as lateral movement")
        return [p.remedy for p in planner.plan(inc, d, ["isolate_pod"])], planner.last_reason

    remedies, why = plan("VolumeSurge", 0)
    assert remedies == [] and "usual connections" in why and "flows 48" in why
    assert plan("ContractViolation", 3)[0] == ["isolate_pod"]  # new destinations: acts as before
