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


# ---------------------------------------------------------------- wired into the controller (2026-12-09)
class FakeShadow:
    def __init__(self, verdict):
        self.verdict, self.calls = verdict, []

    def run(self, namespace, deployment, patch):
        self.calls.append((namespace, deployment))
        return {"verdict": self.verdict, "control": {"ready": False, "restarts": 3}, "candidate": {"ready": True, "restarts": 0}}


def _ctl(shadow, approve=True):
    from kavach.adapters.memory import InMemoryCluster, MemoryAuditLog, StaticApproval
    from kavach.bootstrap import Settings, build_controller
    from kavach.controller import Sources

    cluster = InMemoryCluster()
    cluster.add_deployment("cart", "shop", replicas=1,
                           containers=[{"name": "cart", "resources": {"limits": {"memory": "64Mi"}}}])
    audit, approval = MemoryAuditLog(), StaticApproval(approve)
    c = build_controller(Settings(mode="enforce", approval_mode="strict", autonomy_ledger="", incident_memory="",
                                  learned_fixes="", fix_debts=""), cluster=cluster, sources=Sources(), approval=approval,
                         audit=audit)
    c.shadow = shadow
    return c, cluster, audit, approval


def _limit_plan():
    from kavach.domain.models import Incident, RemedyPlan, Subject, SubjectKind

    subj = Subject(SubjectKind.WORKLOAD, "cart", "shop")
    return Incident(subj, []), RemedyPlan("set_resource_limits", subj, {"deployment": "cart", "namespace": "shop",
                                                                        "resource": "memory", "factor": 1.5}, "OOMKilled")


def test_a_limit_fix_is_proved_in_a_copy_and_the_person_sees_the_verdict():
    from kavach.controller import TickReport

    shadow = FakeShadow("PROVEN IN A COPY: the fault shows without the fix and is gone with it")
    c, cluster, audit, approval = _ctl(shadow)
    inc, plan = _limit_plan()
    assert c._run_plan(inc, plan, TickReport())
    assert shadow.calls == [("shop", "cart")]
    assert "proof in a copy: PROVEN IN A COPY" in approval.asked[0]
    assert any(e["stage"] == "shadow_proof" for e in audit.entries())


def test_a_fix_that_fails_in_the_copy_never_reaches_the_real_workload():
    from kavach.controller import TickReport

    c, cluster, audit, approval = _ctl(FakeShadow("NOT PROVEN: the fix did not make the copy healthy"))
    inc, plan = _limit_plan()
    assert not c._run_plan(inc, plan, TickReport())
    assert approval.asked == []                                            # no person is asked to approve it
    lim = cluster.get("Deployment", "cart", "shop")["spec"]["template"]["spec"]["containers"][0]["resources"]["limits"]
    assert lim["memory"] == "64Mi"                                         # the real workload is unchanged
    assert [e for e in audit.entries() if e["stage"] == "escalate"]


def test_a_proof_that_cannot_run_leaves_the_normal_path():
    from kavach.controller import TickReport

    class Broken:
        def run(self, *a):
            raise RuntimeError("no rights to create namespaces")

    c, cluster, audit, approval = _ctl(Broken())
    inc, plan = _limit_plan()
    assert c._run_plan(inc, plan, TickReport())
    assert "NOT RUN: RuntimeError" in approval.asked[0]


def test_only_a_pod_template_patch_of_one_deployment_is_proved():
    from kavach.domain.models import ResourceChange
    from kavach.shadow import applicable

    tmpl = ResourceChange("Deployment", "cart", "shop", "patch", {"spec": {"template": {"spec": {}}}})
    assert applicable("set_resource_limits", [tmpl])
    assert not applicable("rollout_restart", [tmpl])
    assert not applicable("scale_deployment", [ResourceChange("Deployment", "cart", "shop", "patch", {"spec": {"replicas": 2}})])
    assert not applicable("isolate_pod", [ResourceChange("NetworkPolicy", "q", "shop", "create", {})])


def test_a_copy_has_no_service_account_and_a_workload_with_a_volume_claim_is_refused():
    from kavach.shadow import claims, copy_for

    dep = {"spec": {"template": {"metadata": {"labels": {"app": "db"}}, "spec": {
        "serviceAccountName": "db-sa", "containers": [{"name": "db"}],
        "volumes": [{"name": "data", "persistentVolumeClaim": {"claimName": "db-data"}}]}}}}
    spec = copy_for(dep, "kavach-shadow-x", "control")["spec"]["template"]["spec"]
    assert "serviceAccountName" not in spec and spec["automountServiceAccountToken"] is False
    assert claims(dep) == ["db-data"]
