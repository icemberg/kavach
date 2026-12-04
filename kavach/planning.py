"""Planner with a model review that can only make a plan MORE cautious.

The rule planner (RulePlanner) decides what is allowed. This decorator then
asks SIE GLiNER2.5-Decide one question with exactly two answers:

    the rule's action, in plain words      vs      "send it to a person"

and acts on the answer only in the safe direction:

    model agrees (P >= min_confidence)            -> the rule's plan, noted in its rationale
    model prefers a person (P >= min_confidence)  -> no plan: escalate, with the model's reason
    model unsure (P <  min_confidence)            -> the rule's plan; the model abstains

The model never picks an action that the rules did not pick, never widens a
plan, and never removes the approval step. Every review is kept in
`last_review` (and in the plan rationale), so a person can see when the model
disagreed and why. Why not let a model choose freely: the published decision
benchmark for this model is about 60 % exact match (vendor suite), too weak to
replace rules; as a second opinion toward caution it costs little.
"""
from __future__ import annotations

import dataclasses
from typing import Any, Dict, List, Optional, Sequence

from kavach.domain.models import Diagnosis, Incident, RemedyPlan
from kavach.ports import PlannerPort, SiePort

PERSON = "send it to a person to decide"
QUESTION = ("A Kubernetes agent found this problem. Which response is safer and more likely to fix it "
            "without harming other workloads?")
ACTION_WORDS = {
    "isolate_pod": "quarantine the pod (block all its traffic)",
    "block_source_ip": "block traffic from the source address",
    "default_deny_ingress": "deny all incoming traffic in the namespace",
    "scale_deployment": "add replicas to the deployment",
    "set_resource_limits": "raise the resource limit of the deployment",
    "rate_limit_ingress": "rate-limit the ingress",
    "rollout_restart": "restart the deployment's pods",
}


def describe_problem(incident: Incident, d: Diagnosis) -> str:
    parts = [f"Problem on {incident.subject.key()}: {d.category.replace('_', ' ')}"]
    if d.attack_type:
        parts.append(f"attack type {d.attack_type}")
    parts.append(f"evidence: {d.rationale}")
    if d.facts:
        parts.append("facts: " + ", ".join(f"{k} = {v}" for k, v in d.facts.items()))
    return ". ".join(parts) + "."


def describe_action(plan: RemedyPlan) -> str:
    words = ACTION_WORDS.get(plan.remedy, plan.remedy.replace("_", " "))
    extra = ", ".join(f"{k} {v}" for k, v in sorted(plan.params.items())
                      if k in ("resource", "factor", "add", "deployment", "pod"))
    return f"{words} ({extra})" if extra else words


class RankedPlanner(PlannerPort):
    def __init__(self, base: PlannerPort, sie: SiePort, min_confidence: float = 0.7):
        self.base, self.sie, self.min_confidence = base, sie, min_confidence
        self.last_reason = ""
        self.last_review: Optional[Dict[str, Any]] = None

    def plan(self, incident: Incident, diagnosis: Diagnosis, catalog: Sequence[str]) -> List[RemedyPlan]:
        steps = self.base.plan(incident, diagnosis, catalog)
        self.last_reason = getattr(self.base, "last_reason", "")
        self.last_review = None
        if not steps:
            return steps  # the rules already send it to a person
        action = describe_action(steps[0])
        try:
            probs = self.sie.decide(describe_problem(incident, diagnosis), QUESTION, [action, PERSON])
        except Exception as e:  # noqa: BLE001 - no review is not a reason to change the rule's plan
            self.last_review = {"verdict": "unavailable", "error": f"{type(e).__name__}: {e}"}
            return steps
        best = max(probs, key=probs.get)
        p = float(probs[best])
        review = {"rule_action": action, "probabilities": {k: round(float(v), 3) for k, v in probs.items()},
                  "model_choice": best, "p": round(p, 3), "min_confidence": self.min_confidence}
        if p < self.min_confidence:
            review["verdict"] = "abstained"
            note = f"model review: unsure (P={p:.2f}), the rule decides"
        elif best == PERSON:
            review["verdict"] = "vetoed"
            self.last_review = review
            self.last_reason = (f"the rules chose to {action}, but the model review prefers a person "
                                f"(P={p:.2f}); in doubt, a person decides")
            return []
        else:
            review["verdict"] = "agreed"
            note = f"model review agrees (P={p:.2f})"
        self.last_review = review
        return [dataclasses.replace(steps[0], rationale=f"{steps[0].rationale}; {note}")] + list(steps[1:])
