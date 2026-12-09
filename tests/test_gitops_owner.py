"""A live fix to an object that GitOps corrects would not last (kavach/safety/gitops_owner.py)."""
from __future__ import annotations

from kavach.domain.models import RemedyPlan, ResourceChange, Subject, SubjectKind
from kavach.safety.gitops_owner import GitOpsOwnerGuard, owner
from kavach.safety.guards import GuardContext


class Cluster:
    def __init__(self, meta):
        self.meta = meta

    def get(self, kind, name, ns):
        return {"metadata": self.meta}


def ctx(action="patch"):
    plan = RemedyPlan("set_resource_limits", Subject(SubjectKind.WORKLOAD, "cart", "shop"), {}, "t")
    return GuardContext(plan, None, [ResourceChange("Deployment", "cart", "shop", action, {})])


ARGO = {"annotations": {"argocd.argoproj.io/tracking-id": "shop-app:apps/Deployment:shop/cart"}}


def test_argo_cd_with_self_heal_denies_and_without_it_warns():
    heal = GitOpsOwnerGuard(Cluster(ARGO), lambda app: {"spec": {"syncPolicy": {"automated": {"selfHeal": True}}}})
    v = heal.check(ctx())
    assert not v.allowed and "shop-app" in v.reason and "self-heal" in v.reason
    off = GitOpsOwnerGuard(Cluster(ARGO), lambda app: {"spec": {"syncPolicy": {"automated": {}}}}).check(ctx())
    assert off.allowed and off.reason.startswith("WARNING") and "self-heal is off" in off.reason
    unknown = GitOpsOwnerGuard(Cluster(ARGO), None).check(ctx())
    assert unknown.allowed and "could not be read" in unknown.reason


def test_flux_kustomize_denies_unless_the_object_opted_out():
    flux = {"managedFields": [{"manager": "kustomize-controller", "operation": "Apply"}]}
    assert not GitOpsOwnerGuard(Cluster(flux)).check(ctx()).allowed
    out = dict(flux, annotations={"kustomize.toolkit.fluxcd.io/reconcile": "disabled"})
    assert GitOpsOwnerGuard(Cluster(out)).check(ctx()).allowed


def test_unowned_objects_and_new_objects_pass():
    assert owner({"metadata": {"labels": {"app": "cart"}}}) is None
    assert GitOpsOwnerGuard(Cluster({"labels": {"app": "cart"}})).check(ctx()).reason == "ok"
    assert GitOpsOwnerGuard(Cluster(ARGO)).check(ctx("create")).reason == "ok"   # Kavach's own new policy
