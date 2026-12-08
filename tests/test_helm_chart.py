"""charts/kavach rendered with helm (on PATH, or the binary in HELM_BIN; skipped without one)."""
from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Dict, List, Optional

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
CHART = ROOT / "charts" / "kavach"
HELM = shutil.which(os.environ.get("HELM_BIN") or "helm")

pytestmark = pytest.mark.skipif(HELM is None, reason="helm not found (put it on PATH or set HELM_BIN)")

NS = "kavach"


def _helm(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([HELM, *args], capture_output=True, text=True, timeout=120)


def render(*sets: str, ok: bool = True) -> List[Dict]:
    args = ["template", "kavach", str(CHART), "--namespace", NS]
    for s in sets:
        args += ["--set", s]
    res = _helm(*args)
    if not ok:
        assert res.returncode != 0, "helm template should have failed"
        return [{"error": res.stderr}]
    assert res.returncode == 0, res.stderr
    return [d for d in yaml.safe_load_all(res.stdout) if d]


def one(docs: List[Dict], kind: str, name: Optional[str] = None) -> Dict:
    found = [d for d in docs if d["kind"] == kind and (name is None or d["metadata"]["name"] == name)]
    assert len(found) == 1, f"expected one {kind} {name or ''}, got {len(found)}"
    return found[0]


def kinds(docs: List[Dict]) -> List[str]:
    return [d["kind"] for d in docs]


def container(workload: Dict) -> Dict:
    (c,) = workload["spec"]["template"]["spec"]["containers"]
    return c


def env(c: Dict) -> Dict[str, Dict]:
    return {e["name"]: e for e in c.get("env", [])}


def settings_fields() -> set:
    """Field names of kavach.bootstrap.Settings, read from the source (no heavy imports)."""
    tree = ast.parse((ROOT / "kavach" / "bootstrap.py").read_text(encoding="utf-8"))
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Settings")
    return {n.target.id for n in cls.body if isinstance(n, ast.AnnAssign)}


# ------------------------------------------------------------------ lint
def test_helm_lint_passes():
    for extra in ([], ["--set", "replicaCount=2", "--set", "leaderElection.enabled=true"],
                  ["--set", "sharding.shards=3"]):
        res = _helm("lint", str(CHART), *extra)
        assert res.returncode == 0, res.stdout + res.stderr
        assert "0 chart(s) failed" in res.stdout


# ------------------------------------------------------------------ defaults
def test_default_render_is_a_hardened_single_agent():
    docs = render()
    assert "StatefulSet" not in kinds(docs)
    dep = one(docs, "Deployment")
    spec = dep["spec"]
    assert spec["replicas"] == 1 and spec["strategy"]["type"] == "Recreate"
    pod = spec["template"]["spec"]
    assert pod["securityContext"]["runAsNonRoot"] is True
    assert pod["securityContext"]["runAsUser"] == 10001
    assert pod["securityContext"]["seccompProfile"]["type"] == "RuntimeDefault"
    c = container(dep)
    sc = c["securityContext"]
    assert sc["readOnlyRootFilesystem"] is True and sc["allowPrivilegeEscalation"] is False
    assert sc["capabilities"]["drop"] == ["ALL"]
    assert c["image"] == "ghcr.io/icemberg/kavach:0.8.1"
    assert c["resources"]["requests"] and c["resources"]["limits"]
    for probe in ("startupProbe", "livenessProbe"):
        cmd = " ".join(c[probe]["exec"]["command"])
        assert "/data/heartbeat" in cmd, probe
    assert c["startupProbe"]["failureThreshold"] * c["startupProbe"]["periodSeconds"] >= 600
    # the args work with today's CLI: no flag the agent does not know
    assert c["args"] == ["live", "--in-cluster", "--ticks", "0", "--mode", "suggest", "--namespaces", "shop"]
    assert c["command"][-2:] == ["--config", "/etc/kavach/config.json"]
    mounts = {m["mountPath"]: m["name"] for m in c["volumeMounts"]}
    assert mounts["/data"] == "data" and "/tmp" in mounts
    vols = {v["name"]: v for v in pod["volumes"]}
    assert vols["data"]["persistentVolumeClaim"]["claimName"] == one(docs, "PersistentVolumeClaim")["metadata"]["name"]
    ports = {p["name"]: p["containerPort"] for p in c["ports"]}
    assert ports == {"metrics": 9102, "console": 8765}
    assert env(c)["KAVACH_METRICS_PORT"]["value"] == "9102"
    svc_ports = {p["name"]: p["port"] for p in one(docs, "Service")["spec"]["ports"]}
    assert svc_ports == {"metrics": 9102, "console": 8765}
    # optional pieces are off by default
    for kind in ("Ingress", "ServiceMonitor", "PodMonitor", "Secret"):
        assert kind not in kinds(docs), kind
    roles = [d for d in docs if d["kind"] == "Role"]
    assert not any(r["apiGroups"] == ["coordination.k8s.io"] for d in roles for r in d["rules"])


def test_rbac_matches_the_least_privilege_rules():
    docs = render()
    cr = one(docs, "ClusterRole")
    verbs = {(g, res): set(r["verbs"]) for r in cr["rules"] for g in r["apiGroups"] for res in r["resources"]}
    assert "delete" not in verbs[("", "pods")] and "delete" not in verbs[("apps", "deployments")]
    assert not any(res == "secrets" for (_, res) in verbs)
    assert not any(g == "rbac.authorization.k8s.io" for (g, _) in verbs)
    cilium = one(docs, "Role", "kavach-cilium-read")
    assert cilium["metadata"]["namespace"] == "kube-system"
    binding = one(docs, "ClusterRoleBinding")
    assert binding["subjects"][0] == {"kind": "ServiceAccount", "name": "kavach", "namespace": NS}


def test_config_json_is_valid_settings():
    docs = render("mode=observe")
    cfg = json.loads(one(docs, "ConfigMap")["data"]["config.json"])
    assert cfg["mode"] == "observe"
    assert NS in cfg["protected_namespaces"]  # the release namespace is always protected
    assert set(cfg) <= settings_fields(), set(cfg) - settings_fields()
    assert cfg["sie"] == "local"  # no SIE key: serverless would stop the agent at start-up
    cfg = json.loads(one(render("sie.existingSecret=kavach-sie"), "ConfigMap")["data"]["config.json"])
    assert cfg["sie"] == "serverless"


# ------------------------------------------------------------------ secrets
SECRETISH = re.compile(r"(password|passwd|token|apikey|api_key|secret|dsn|credential)s?$", re.I)


def _walk(node, path=""):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _walk(v, f"{path}.{k}" if path else str(k))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _walk(v, f"{path}[{i}]")
    else:
        yield path, node


def test_values_hold_no_secret_values():
    values = yaml.safe_load((CHART / "values.yaml").read_text(encoding="utf-8"))
    for path, value in _walk(values):
        if SECRETISH.search(path.split(".")[-1]):
            assert value in ("", None), f"{path} has a default value: secrets come from existingSecret"


def test_secrets_are_only_referenced():
    docs = render("sie.existingSecret=kavach-sie", "postgres.existingSecret=kavach-pg",
                  "oidc.enabled=true", "oidc.issuerUrl=https://id.example.com", "oidc.clientId=kavach",
                  "oidc.existingSecret=kavach-oidc")
    assert "Secret" not in kinds(docs)
    e = env(container(one(docs, "Deployment")))
    assert e["SIE_API_KEY"]["valueFrom"]["secretKeyRef"] == {"name": "kavach-sie", "key": "SIE_API_KEY"}
    assert e["KAVACH_POSTGRES_DSN"]["valueFrom"]["secretKeyRef"] == {"name": "kavach-pg", "key": "dsn"}
    assert e["KAVACH_OIDC_CLIENT_SECRET"]["valueFrom"]["secretKeyRef"]["name"] == "kavach-oidc"
    for name in ("SIE_API_KEY", "KAVACH_POSTGRES_DSN", "KAVACH_OIDC_CLIENT_SECRET"):
        assert "value" not in e[name], name
    # the schema refuses a secret value passed as a value
    err = render("sie.apiKey=sk-123", ok=False)[0]["error"]
    assert "apiKey" in err


def test_without_secrets_no_secret_env_is_rendered():
    e = env(container(one(render(), "Deployment")))
    assert not {"SIE_API_KEY", "KAVACH_POSTGRES_DSN", "KAVACH_OIDC_CLIENT_SECRET"} & set(e)


# ------------------------------------------------------------------ leader election
def test_leader_election_adds_the_lease_rbac():
    docs = render("replicaCount=2", "leaderElection.enabled=true")
    dep = one(docs, "Deployment")
    assert dep["spec"]["replicas"] == 2 and dep["spec"]["strategy"]["type"] == "RollingUpdate"
    lease = one(docs, "Role", "kavach-leader-election")
    assert lease["metadata"]["namespace"] == NS
    rules = lease["rules"]
    assert all(r["apiGroups"] == ["coordination.k8s.io"] and r["resources"] == ["leases"] for r in rules)
    assert {v for r in rules for v in r["verbs"]} == {"create", "get", "update", "patch"}
    assert any(r.get("resourceNames") == ["kavach"] for r in rules)
    rb = one(docs, "RoleBinding", "kavach-leader-election")
    assert rb["roleRef"]["name"] == "kavach-leader-election"
    e = env(container(dep))
    assert e["KAVACH_LEADER_ELECTION"]["value"] == "true" and e["KAVACH_LEASE_NAME"]["value"] == "kavach"
    # replicas never share /data (heartbeat, local files): emptyDir each, no PVC
    vols = {v["name"]: v for v in dep["spec"]["template"]["spec"]["volumes"]}
    assert "emptyDir" in vols["data"]
    assert "PersistentVolumeClaim" not in kinds(docs)


def test_two_replicas_without_leader_election_are_refused():
    err = render("replicaCount=2", ok=False)[0]["error"]
    assert "leaderElection" in err


# ------------------------------------------------------------------ sharding
def test_shards_render_a_statefulset_with_the_shard_index():
    docs = render("sharding.shards=3")
    assert "Deployment" not in kinds(docs)
    sts = one(docs, "StatefulSet")
    assert sts["spec"]["replicas"] == 3
    headless = one(docs, "Service", sts["spec"]["serviceName"])
    assert headless["spec"]["clusterIP"] == "None"
    e = env(container(sts))
    assert e["KAVACH_SHARDS"]["value"] == "3"
    assert e["KAVACH_SHARD_INDEX"]["valueFrom"]["fieldRef"]["fieldPath"] == \
        "metadata.labels['apps.kubernetes.io/pod-index']"
    assert "POD_NAME" in e  # fallback: the ordinal at the end of the pod name
    (vct,) = sts["spec"]["volumeClaimTemplates"]
    assert vct["metadata"]["name"] == "data"
    assert "PersistentVolumeClaim" not in kinds(docs)  # one claim per shard, from the template
    c = container(sts)
    assert c["securityContext"]["readOnlyRootFilesystem"] is True and "startupProbe" in c


def test_sharding_and_leader_election_are_exclusive():
    render("sharding.shards=3", "leaderElection.enabled=true", ok=False)


# ------------------------------------------------------------------ ingress and monitors
def test_ingress_with_tls_points_at_the_console():
    docs = render("ingress.enabled=true", "ingress.className=nginx", "ingress.tls[0].secretName=kavach-tls",
                  "ingress.tls[0].hosts[0]=kavach.example.com")
    ing = one(docs, "Ingress")
    assert ing["spec"]["ingressClassName"] == "nginx"
    assert ing["spec"]["tls"] == [{"hosts": ["kavach.example.com"], "secretName": "kavach-tls"}]
    backend = ing["spec"]["rules"][0]["http"]["paths"][0]["backend"]["service"]
    assert backend == {"name": "kavach", "port": {"name": "console"}}


def test_service_monitor_and_pod_monitor():
    docs = render("metrics.serviceMonitor.enabled=true", "metrics.podMonitor.enabled=true",
                  "metrics.serviceMonitor.labels.release=prom")
    sm = one(docs, "ServiceMonitor")
    assert sm["spec"]["endpoints"][0]["port"] == "metrics"
    assert sm["metadata"]["labels"]["release"] == "prom"
    assert sm["spec"]["selector"]["matchLabels"] == one(docs, "Service", "kavach")["spec"]["selector"]
    pm = one(docs, "PodMonitor")
    assert pm["spec"]["podMetricsEndpoints"][0]["port"] == "metrics"
    # metrics off: no monitor, no metrics port
    docs = render("metrics.enabled=false", "metrics.serviceMonitor.enabled=true")
    assert "ServiceMonitor" not in kinds(docs)
    assert "KAVACH_METRICS_PORT" not in env(container(one(docs, "Deployment")))


def test_tracing_endpoint_sets_the_otel_env():
    e = env(container(one(render("tracing.endpoint=http://otel-collector:4318"), "Deployment")))
    assert e["OTEL_EXPORTER_OTLP_ENDPOINT"]["value"] == "http://otel-collector:4318"
    assert e["OTEL_SERVICE_NAME"]["value"] == "kavach"


def test_schema_rejects_an_unknown_mode():
    assert "mode" in render("mode=yolo", ok=False)[0]["error"]
