"""Temporary fixes as debt (kavach/fix_debt.py): reviewed later, reverted only when the extra room was not used."""
from __future__ import annotations

import copy

from kavach.adapters.memory import InMemoryCluster
from kavach.domain.models import RemedyPlan, Subject, SubjectKind
from kavach.fix_debt import FixDebt, RevertTemporaryFix

NOW = [1000.0]


def dep(cluster, mem="64Mi"):
    cluster.add_deployment("cart", "shop", replicas=1, containers=[{"name": "cart", "resources": {"limits": {"memory": mem}}}])
    return cluster.get("Deployment", "cart", "shop")


def plan(remedy="set_resource_limits", **extra):
    return RemedyPlan(remedy, Subject(SubjectKind.WORKLOAD, "cart", "shop"),
                      {"deployment": "cart", "namespace": "shop", "resource": "memory", **extra}, "test")


def test_a_raised_limit_that_was_not_used_is_proposed_for_revert_and_restored():
    c, debts = InMemoryCluster(), FixDebt(None, review_after_s=3600, clock=lambda: NOW[0])
    before = dep(c, "64Mi")
    after = copy.deepcopy(before)
    after["spec"]["template"]["spec"]["containers"][0]["resources"]["limits"]["memory"] = "96Mi"
    c.objects[("Deployment", "shop", "cart")] = after
    d = debts.register("inc-1", plan(), before, after)
    assert (d.original, d.raised) == (64.0, 96.0)
    debts.observe("shop", "cart", "memory", 30.0)        # peak 30 MiB: 47 % of the old 64Mi limit
    assert debts.due() == []                             # not yet time
    NOW[0] += 3601
    assert [x.id for x in debts.due()] == [d.id]
    r = RevertTemporaryFix(debts)
    r.execute(c, RemedyPlan("revert_temporary_fix", plan().subject, {"debt": d.id, "namespace": "shop", "deployment": "cart"}, "t"),
              dry_run=False)
    assert c.get("Deployment", "cart", "shop")["spec"]["template"]["spec"]["containers"][0]["resources"]["limits"]["memory"] == "64Mi"


def test_a_raised_limit_that_is_used_is_kept_with_the_reason():
    c, debts = InMemoryCluster(), FixDebt(None, review_after_s=10, clock=lambda: NOW[0])
    before = dep(c, "64Mi")
    after = copy.deepcopy(before)
    after["spec"]["template"]["spec"]["containers"][0]["resources"]["limits"]["memory"] = "96Mi"
    d = debts.register("inc-2", plan(), before, after)
    debts.observe("shop", "cart", "memory", 80.0)        # peak 80 MiB: above the old limit
    NOW[0] += 11
    assert debts.due() == [] and d.state == "open" and "kept: peak 125% of the old limit" in d.history[-1]


def test_security_fixes_are_never_debt():
    debts = FixDebt(None)
    assert debts.register("inc-3", plan("isolate_pod"), {"spec": {}}, {"spec": {}}) is None
