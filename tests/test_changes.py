"""What changed before the incident (kavach/changes.py)."""
from __future__ import annotations

from datetime import datetime, timezone

from kavach.changes import recent_changes, template_diff

NOW = 1_800_000_000.0


def rs(rev, image, created, probe_port=8080):
    return {"metadata": {"name": f"web-{rev}", "creationTimestamp": created, "ownerReferences": [{"kind": "Deployment", "name": "web"}],
                         "annotations": {"deployment.kubernetes.io/revision": str(rev)}},
            "spec": {"template": {"metadata": {"labels": {"app": "web"}}, "spec": {"containers": [
                {"name": "web", "image": image, "readinessProbe": {"tcpSocket": {"port": probe_port}}}]}}}}


def test_a_new_revision_is_listed_first_with_its_template_diff():
    out = recent_changes([], [rs(1, "web:1.0", NOW - 7200), rs(2, "web:1.1", NOW - 240, probe_port=9090)], now=NOW)
    first = out["changes"][0]
    assert first["object"] == "Deployment/web" and first["minutes_ago"] == 4.0
    assert "web.image: web:1.0 -> web:1.1" in first["fields"] and any("readinessProbe" in f for f in first["fields"])
    assert out["problems"][0].startswith("Deployment/web changed 4.0 min ago")


def test_field_managers_in_the_window_and_old_changes_left_out():
    svc = {"kind": "Service", "metadata": {"name": "cart", "managedFields": [
        {"manager": "kubectl-edit", "operation": "Update", "time": "2027-01-15T07:55:00Z", "fieldsV1": {"f:spec": {"f:selector": {}}}},
        {"manager": "helm", "operation": "Update", "time": "2020-01-01T00:00:00Z"}]}}
    now = datetime(2027, 1, 15, 8, 0, tzinfo=timezone.utc).timestamp()
    out = recent_changes([svc], now=now)
    assert [(c["object"], c["by"], c["fields"]) for c in out["changes"]] == [("Service/cart", "kubectl-edit", ["selector"])]


def test_template_diff_sees_pod_level_fields():
    a = {"spec": {"containers": [{"name": "x", "image": "i"}]}}
    b = {"spec": {"containers": [{"name": "x", "image": "i"}], "nodeSelector": {"env": "prod"}}}
    assert template_diff(a, b) == ["nodeSelector: None -> {'env': 'prod'}"]
