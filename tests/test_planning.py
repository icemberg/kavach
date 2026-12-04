"""RankedPlanner: a model review that can only make a plan more cautious."""
from __future__ import annotations

from typing import Dict, List, Sequence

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

    def plan(self, incident, diagnosis, catalog) -> List[RemedyPlan]:
        return list(self.steps)


class Decide:
    def __init__(self, p_action: float = None, p_person: float = None, fail: bool = False):
        self.p_action, self.p_person, self.fail, self.asked = p_action, p_person, fail, []

    def decide(self, text: str, question: str, choices: Sequence[str]) -> Dict[str, float]:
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
