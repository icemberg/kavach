from __future__ import annotations

import copy

import pytest

from kavach.domain.models import RemedyPlan, Subject, SubjectKind
from kavach.remedies.base import RemedyError, inverse_merge_patch
from kavach.remedies.catalog import QUARANTINE_LABEL, RemedyCatalog, _scale_quantity

CAT = RemedyCatalog.default()
S = Subject(SubjectKind.POD, "batch-1", "shop")

CASES = [
    ("block_source_ip", {"source_ip": "203.0.113.9", "namespace": "shop", "target_labels": {"app": "frontend"}}),
    ("isolate_pod", {"pod": "batch-1", "namespace": "shop"}),
    ("default_deny_ingress", {"namespace": "shop"}),
    ("scale_deployment", {"deployment": "cart", "namespace": "shop", "add": 2}),
    ("set_resource_limits", {"deployment": "cart", "namespace": "shop", "resource": "memory", "factor": 1.5}),
    ("rate_limit_ingress", {"ingress": "shop", "namespace": "shop", "rps": 50}),
    ("rollout_restart", {"deployment": "cart", "namespace": "shop", "incident_id": "abc"}),
]


@pytest.mark.parametrize("name,params", CASES)
def test_execute_then_undo_restores_cluster_exactly(cluster, name, params):
    before = copy.deepcopy(cluster.objects)
    remedy = CAT.get(name)
    rec = remedy.execute(cluster, RemedyPlan(name, S, params, "t"), dry_run=False)
    assert cluster.objects != before, "remedy changed nothing"
    remedy.undo(cluster, rec)
    assert cluster.objects == before


@pytest.mark.parametrize("name,params", CASES)
def test_dry_run_changes_nothing(cluster, name, params):
    before = copy.deepcopy(cluster.objects)
    CAT.get(name).execute(cluster, RemedyPlan(name, S, params, "t"), dry_run=True)
    assert cluster.objects == before


def test_isolate_labels_pod_and_creates_managed_policy(cluster):
    CAT.get("isolate_pod").execute(cluster, RemedyPlan("isolate_pod", S, {"pod": "batch-1", "namespace": "shop"}, "t"), False)
    assert cluster.get("Pod", "batch-1", "shop")["metadata"]["labels"][QUARANTINE_LABEL] == "true"
    pol = cluster.get("NetworkPolicy", "kavach-quarantine", "shop")
    assert pol["metadata"]["labels"]["app.kubernetes.io/managed-by"] == "kavach"


def test_cannot_remove_objects_kavach_did_not_create(cluster):
    cluster.add_network_policy({"kind": "NetworkPolicy", "metadata": {"name": "team-policy", "namespace": "shop"}, "spec": {}})
    with pytest.raises(PermissionError):
        cluster.remove_managed("NetworkPolicy", "team-policy", "shop")


def test_scale_is_capped(cluster):
    with pytest.raises(RemedyError):
        CAT.get("scale_deployment").changes(cluster, RemedyPlan("scale_deployment", S,
                                            {"deployment": "cart", "namespace": "shop", "max_replicas": 2}, "t"))


def test_missing_params_rejected():
    with pytest.raises(RemedyError):
        CAT.get("isolate_pod").validate(RemedyPlan("isolate_pod", S, {"namespace": "shop"}, "t"))


def test_unknown_remedy_rejected():
    with pytest.raises(RemedyError):
        CAT.get("kubectl_delete_namespace")


def test_quantity_scaling():
    assert _scale_quantity("500m", 1.5) == "750m"
    assert _scale_quantity("512Mi", 1.5) == "768Mi"
    assert _scale_quantity("1", 2) == "2"


def test_inverse_patch_deletes_keys_that_did_not_exist():
    before = {"metadata": {"labels": {"a": "1"}}}
    patch = {"metadata": {"labels": {"b": "2"}, "annotations": {"x": "y"}}}
    assert inverse_merge_patch(before, patch) == {"metadata": {"labels": {"b": None}, "annotations": None}}
