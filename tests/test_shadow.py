"""Proof in a copy (kavach/shadow.py): the pure parts; the live run is in tools/shadow_live.py."""
from __future__ import annotations

from kavach.shadow import configmaps, copy_for, needs_secrets, verdict

DEP = {"metadata": {"name": "web", "namespace": "shop"}, "spec": {"replicas": 3, "template": {
    "metadata": {"labels": {"app": "web"}}, "spec": {"nodeName": "n1", "containers": [{
        "name": "web", "image": "nginx:1.27", "readinessProbe": {"httpGet": {"path": "/healthz-wrong", "port": 80}},
        "envFrom": [{"configMapRef": {"name": "web-env"}}]}],
        "volumes": [{"name": "cfg", "configMap": {"name": "web-cfg"}}]}}}}


def test_the_copy_is_one_replica_with_its_own_labels_and_the_patch_applied():
    cand = copy_for(DEP, "kavach-shadow-x", "candidate",
                    {"spec": {"template": {"spec": {"containers": [{"name": "web", "image": "nginx:1.27",
                                                                    "readinessProbe": {"httpGet": {"path": "/", "port": 80}}}]}}}})
    assert cand["spec"]["replicas"] == 1 and cand["metadata"]["namespace"] == "kavach-shadow-x"
    assert cand["spec"]["selector"]["matchLabels"] == {"app.kubernetes.io/managed-by": "kavach", "kavach.io/shadow": "candidate"}
    assert cand["spec"]["template"]["spec"]["containers"][0]["readinessProbe"]["httpGet"]["path"] == "/"
    assert "nodeName" not in cand["spec"]["template"]["spec"]
    assert DEP["spec"]["template"]["spec"]["containers"][0]["readinessProbe"]["httpGet"]["path"] == "/healthz-wrong"


def test_configmaps_are_copied_but_a_workload_with_secrets_is_refused():
    assert configmaps(DEP) == ["web-cfg", "web-env"] and needs_secrets(DEP) == []
    s = {"spec": {"template": {"spec": {"containers": [{"env": [{"name": "P", "valueFrom": {"secretKeyRef": {"name": "db"}}}]}]}}}}
    assert needs_secrets(s) == ["db"]


def test_proven_only_when_the_control_fails_and_the_candidate_is_healthy():
    assert verdict({"ready": False, "restarts": 0}, {"ready": True, "restarts": 0}).startswith("PROVEN")
    assert verdict({"ready": True, "restarts": 0}, {"ready": True, "restarts": 0}).startswith("NOT PROVEN: the copy does not show")
    assert verdict({"ready": False, "restarts": 2}, {"ready": False, "restarts": 3}).startswith("NOT PROVEN: the fix did not")
