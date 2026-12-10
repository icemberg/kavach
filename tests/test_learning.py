"""Proof-gated learning of new fixes (kavach/learning.py): Kavach learns only what people repeat, only safe kinds
and fields, and a learned fix needs live proof before it is promoted."""
from __future__ import annotations

from kavach.adapters.memory import InMemoryCluster
from kavach.domain.models import RemedyPlan, Subject, SubjectKind
from kavach.learning import FixLearner, LearnedRemedy, abstract, diff, merge, static_check

SIG = "Event:FailedCreate|ResourceQuota"


def quota(cluster, name, ns, pods="5", cpu="2"):
    cluster.objects[("ResourceQuota", ns, name)] = {"kind": "ResourceQuota", "metadata": {"name": name, "namespace": ns},
                                                    "spec": {"hard": {"pods": pods, "requests.cpu": cpu}}}


def person_fixes(learner, cluster, incident, ns, name, new_pods):
    learner.watch(cluster, incident, SIG, f"pod:{ns}/x", [("ResourceQuota", name, ns)], {})
    learner.observe(cluster, [f"pod:{ns}/x"], now=1.0)          # still broken
    cluster.objects[("ResourceQuota", ns, name)]["spec"]["hard"]["pods"] = new_pods   # a person raises the quota
    learner.observe(cluster, [], now=2.0)
    return learner.observe(cluster, [], now=3.0)                  # quiet for 2 ticks: resolved


def test_a_fix_two_people_repeat_becomes_a_candidate_and_works_on_the_next_incident():
    c, learner = InMemoryCluster(), FixLearner(need_support=2)
    quota(c, "team-quota", "shop")
    quota(c, "batch-quota", "jobs", pods="10")
    assert person_fixes(learner, c, "inc-1", "shop", "team-quota", "8")[0]["rules"] == [
        {"path": "spec.hard.pods", "op": "scale", "factor": 1.6}]
    assert learner.candidate_for(SIG) is None                     # one person once is not a pattern
    person_fixes(learner, c, "inc-2", "jobs", "batch-quota", "16")
    cand = learner.candidate_for(SIG)
    assert cand is not None and cand.stage == "proposed" and cand.support == ["inc-1", "inc-2"]
    quota(c, "web-quota", "web", pods="10")
    r = LearnedRemedy(cand, lambda plan: {})
    plan = RemedyPlan(cand.remedy, Subject(SubjectKind.POD, "x", "web"),
                      {"kind": "ResourceQuota", "name": "web-quota", "namespace": "web"}, "learned")
    rec = r.execute(c, plan, dry_run=False)
    assert c.get("ResourceQuota", "web-quota", "web")["spec"]["hard"] == {"pods": "16", "requests.cpu": "2"}
    r.undo(c, rec)
    assert c.get("ResourceQuota", "web-quota", "web")["spec"]["hard"]["pods"] == "10"


def test_a_value_copied_from_the_workload_is_learned_as_a_copy_not_a_constant():
    changes = [("spec.selector.app", "catlog", "catalog")]
    rules = abstract(changes, {"labels": {"app": "catalog"}})
    assert rules == [{"path": "spec.selector.app", "op": "copy", "source": "labels.app"}]
    other = abstract([("spec.selector.app", "paymnt", "payments")], {"labels": {"app": "payments"}})
    assert merge(rules, other) == rules                           # same rule: copy the pod template's label


def test_a_port_is_copied_from_the_container_never_scaled():
    rules = abstract([("spec.ports[http].targetPort", 8080, 9090)], {"ports": [{"name": "http", "containerPort": 9090}]})
    assert rules == [{"path": "spec.ports[http].targetPort", "op": "copy", "source": "ports[http].containerPort"}]


def test_different_fixes_by_people_teach_nothing():
    a = [{"path": "spec.hard.pods", "op": "scale", "factor": 1.5}]
    assert merge(a, [{"path": "spec.hard.pods", "op": "scale", "factor": 3.0}]) is None
    assert merge(a, [{"path": "spec.hard.requests.cpu", "op": "scale", "factor": 1.5}]) is None


def test_unsafe_changes_are_never_learned():
    assert abstract([("spec.template.spec.containers[app].image", "shop:1.0", "shop:1.1")], {}) is None   # images
    assert abstract([("spec.template.spec.containers[app].env[TOKEN].value", "a", "b")], {}) is None     # env values
    assert abstract([("spec.hard.pods", "5", None)], {}) is None                                         # removals
    assert static_check("Secret", [{"path": "spec.hard.pods", "op": "scale", "factor": 1.5}])[0] is False
    assert static_check("ResourceQuota", [{"path": "spec.hard.pods", "op": "scale", "factor": 5.0}])[0] is False
    c, learner = InMemoryCluster(), FixLearner()
    learner.watch(c, "inc-9", SIG, "pod:shop/x", [("Secret", "db", "shop")], {})
    assert learner.watching == {}                                 # a Secret is not even watched


def test_promotion_needs_verified_live_fixes_and_one_failure_sends_it_back(tmp_path):
    c, learner = InMemoryCluster(), FixLearner(path=tmp_path / "learned.json", need_support=2, need_verified=2)
    quota(c, "q1", "a")
    quota(c, "q2", "b")
    person_fixes(learner, c, "inc-1", "a", "q1", "8")
    person_fixes(learner, c, "inc-2", "b", "q2", "8")
    cand = learner.candidate_for(SIG)
    learner.outcome(cand.remedy, "inc-3", verified=True)
    assert cand.stage == "proposed"
    learner.outcome(cand.remedy, "inc-4", verified=True)
    assert cand.stage == "promoted"
    learner.outcome(cand.remedy, "inc-5", verified=False)
    assert cand.stage == "proposed" and cand.verified == []
    again = FixLearner(path=tmp_path / "learned.json")            # kept across restarts
    assert again.candidate_for(SIG).failed == ["inc-5"]


def test_diff_names_list_items_by_name():
    before = {"spec": {"template": {"spec": {"containers": [{"name": "app", "resources": {"limits": {"memory": "64Mi"}}}]}}}}
    after = {"spec": {"template": {"spec": {"containers": [{"name": "app", "resources": {"limits": {"memory": "96Mi"}}}]}}}}
    assert diff(before, after) == [("spec.template.spec.containers[app].resources.limits.memory", "64Mi", "96Mi")]
    assert abstract(diff(before, after), {}) == [
        {"path": "spec.template.spec.containers[app].resources.limits.memory", "op": "scale", "factor": 1.5}]


# ------------------------------------------------------------------ the whole loop, in the controller
from kavach.controller import Mode, Sources  # noqa: E402
from kavach.detectors.base import Detector, DetectorRegistry, FlowBatch  # noqa: E402
from kavach.domain.models import Domain, Signal  # noqa: E402
from kavach.investigator import InvestigationReport  # noqa: E402
from kavach.learning import FixLearner as _Learner  # noqa: E402


class _Ticks:
    """One normal flow per tick: the detector base skips an empty batch."""

    def poll(self):
        import time as _t

        from conftest import flow
        return [flow("10.0.0.10", "10.0.0.20", 8080, _t.time())]


class QuotaEvents(Detector):
    """FailedCreate while the namespace quota allows fewer pods than the workload needs."""
    name, consumes, domain = "k8s_events", FlowBatch, Domain.SERVICE

    def __init__(self, cluster, need=8):
        super().__init__(repo=None)
        self.cluster, self.need = cluster, need

    def _load(self):
        pass

    def _detect(self, batch):
        q = self.cluster.get("ResourceQuota", "team-quota", "shop")
        if q and int(q["spec"]["hard"]["pods"]) < self.need:
            return [Signal(self.name, Domain.SERVICE, Subject(SubjectKind.POD, "cart-1", "shop"), 0.9, True,
                           "Event:FailedCreate", {"workload": "cart", "meaning": "exceeded quota: team-quota"})]
        return []


class NamesTheQuota:
    """Stands in for the LLM investigator: a grounded, sure report naming the quota (no catalogue fix)."""
    model = "fake"

    def investigate(self, alarm, catalogue, namespace=None):
        return InvestigationReport(model="fake", root_cause="the ResourceQuota team-quota allows too few pods",
                                   culprit={"kind": "ResourceQuota", "name": "team-quota", "namespace": "shop"},
                                   evidence=[{"tool": "get_resource_quotas", "quote": "pods 5/5", "grounded": True}],
                                   confidence=0.9, fix={"type": "person", "steps": ["raise pods in team-quota"]},
                                   unsure=False)


def _loop(cluster, learner, approve=True):
    from kavach.adapters.memory import MemoryAuditLog, StaticApproval
    from kavach.bootstrap import Settings, build_controller

    reg = DetectorRegistry()
    reg.register(QuotaEvents(cluster))
    audit, approval = MemoryAuditLog(), StaticApproval(approve)
    settings = Settings(mode="enforce", verify_quiet_ticks=2, verify_deadline_ticks=3, autonomy_ledger="",
                        incident_memory="", approval_mode="risk")
    c = build_controller(settings, cluster=cluster, sources=Sources(flows=_Ticks()), approval=approval, audit=audit,
                         registry=reg)
    c.investigator, c.learner = NamesTheQuota(), learner
    c.escalation_cooldown_s = 0  # each round is a new incident in this test
    return c, audit, approval


def test_people_fix_a_quota_twice_then_kavach_proposes_the_fix_a_person_approves_and_it_is_verified(cluster):
    learner = _Learner(need_support=2, need_verified=1)
    for round_, (before, after) in enumerate((("5", "8"), ("5", "8")), start=1):
        quota(cluster, "team-quota", "shop", pods=before)
        c, audit, _ = _loop(cluster, learner)
        c.tick()
        assert "escalate" in [e["stage"] for e in audit.entries()], f"round {round_}: no fix known yet"
        cluster.objects[("ResourceQuota", "shop", "team-quota")]["spec"]["hard"]["pods"] = after  # a person fixes it
        c.tick()
        c.tick()
        assert [e for e in audit.entries() if e["stage"] == "learned_resolution"], f"round {round_}: fix not seen"
    cand = learner.candidate_for("Event:FailedCreate", "ResourceQuota")
    assert cand is not None and cand.rules == [{"path": "spec.hard.pods", "op": "scale", "factor": 1.6}]

    quota(cluster, "team-quota", "shop", pods="5")          # the third time
    c, audit, approval = _loop(cluster, learner)
    c.tick()
    st = [e["stage"] for e in audit.entries()]
    assert "learned_fix_proposed" in st and "escalate" not in st
    assert approval.asked, "a learned fix is HIGH risk: a person approves it"
    assert cluster.get("ResourceQuota", "team-quota", "shop")["spec"]["hard"]["pods"] == "8"
    for _ in range(3):
        c.tick()
    assert cand.verified and cand.stage == "promoted"
    assert [g["gate"] for g in cand.gates][:2] == ["static", "guards, dry run and a person's approval"]


def test_a_rejected_learned_fix_changes_nothing(cluster):
    learner = _Learner(need_support=2)
    for _ in range(2):
        quota(cluster, "team-quota", "shop", pods="5")
        c, _, _ = _loop(cluster, learner)
        c.tick()
        cluster.objects[("ResourceQuota", "shop", "team-quota")]["spec"]["hard"]["pods"] = "8"
        c.tick()
        c.tick()
    quota(cluster, "team-quota", "shop", pods="5")
    c, audit, approval = _loop(cluster, learner, approve=False)
    c.tick()
    assert approval.asked and cluster.get("ResourceQuota", "team-quota", "shop")["spec"]["hard"]["pods"] == "5"
