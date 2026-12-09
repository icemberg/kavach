"""Workload specs checked against the cluster (kavach/spec_check.py): shapes taken from the public benchmark's recordings."""
from __future__ import annotations

from kavach.spec_check import check_specs


def dep(name, spec, replicas=1, labels=None):
    labels = labels or {"app": name}
    return {"kind": "Deployment", "metadata": {"name": name}, "spec": {"replicas": replicas, "selector": {"matchLabels": labels},
            "template": {"metadata": {"labels": labels}, "spec": spec}}}


NODES = [{"name": "master", "labels": {"kubernetes.io/hostname": "master"}, "taints": ["node.kubernetes.io/unschedulable:NoSchedule"],
          "ready": True, "unschedulable": True, "allocatable": {"cpu": "8", "memory": "15671352Ki"}},
         {"name": "worker-01", "labels": {"kubernetes.io/hostname": "worker-01", "workload": "high-performance"},
          "taints": ["environment=production:NoSchedule"], "ready": True, "allocatable": {"cpu": "8", "memory": "15671348Ki"}},
         {"name": "worker-02", "labels": {"kubernetes.io/hostname": "worker-02"}, "taints": [], "ready": True,
          "allocatable": {"cpu": "8", "memory": "15671348Ki"}},
         {"name": "worker-03", "labels": {"kubernetes.io/hostname": "worker-03"}, "taints": [], "ready": False,
          "allocatable": {"cpu": "8", "memory": "15671348Ki"}}]
C = [{"name": "server", "ports": [{"containerPort": 7000, "name": "grpc"}]}]


def problems(*ws, **kw):
    return check_specs(list(ws), NODES, **kw)["problems"]


def test_affinity_that_no_node_matches():
    spec = {"containers": C, "affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
        "nodeSelectorTerms": [{"matchExpressions": [{"key": "storage-vendor", "operator": "Exists"}]}]}}}}
    assert problems(dep("currency", spec)) == ["currency: the required node affinity (storage-vendor Exists) matches no node"]


def test_a_selector_that_matches_only_a_tainted_node_and_a_pin_to_a_dead_node():
    p = problems(dep("pay", {"containers": C, "nodeSelector": {"workload": "high-performance"}}))
    assert "worker-01 has taint environment=production:NoSchedule" in p[0]
    p = problems(dep("ship", {"containers": C, "nodeSelector": {"kubernetes.io/hostname": "worker-03"}}))
    assert "worker-03 is NotReady" in p[0] and "the node is the cause" in p[0]


def test_self_anti_affinity_with_more_replicas_than_usable_nodes():
    spec = {"containers": C, "affinity": {"podAntiAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [
        {"labelSelector": {"matchExpressions": [{"key": "app", "operator": "In", "values": ["ad"]}]},
         "topologyKey": "kubernetes.io/hostname"}]}}}
    p = problems(dep("ad", spec, replicas=5))
    assert "5 replicas and only 1 usable nodes" in p[0]


def test_probe_ports_and_protocols():
    bad_port = [{"name": "server", "ports": [{"containerPort": 3550}], "livenessProbe": {"grpc": {"port": 3551}}}]
    assert "livenessProbe (grpc) uses port 3551" in problems(dep("catalog", {"containers": bad_port}))[0]
    mixed = [{"name": "server", "ports": [{"containerPort": 8080}], "readinessProbe": {"httpGet": {"path": "/", "port": 8080}},
              "livenessProbe": {"grpc": {"port": 8080}}}]
    svc = {"metadata": {"name": "email"}, "spec": {"selector": {"app": "email"}, "ports": [{"name": "grpc", "port": 5000, "targetPort": 8080}]}}
    p = problems(dep("email", {"containers": mixed}), services=[svc])
    assert any("sends HTTP to port 8080 (grpc)" in x for x in p) and any("disagree on the protocol" in x for x in p)


def test_env_address_with_the_wrong_port_is_a_problem_and_an_absent_optional_service_only_a_note():
    env = [{"name": "server", "ports": [{"containerPort": 8080}],
            "env": [{"name": "CURRENCY_SERVICE_ADDR", "value": "currencyservice:7001"},
                    {"name": "SHOPPING_ASSISTANT_SERVICE_ADDR", "value": "shoppingassistantservice:80"}]}]
    svc = {"metadata": {"name": "currencyservice"}, "spec": {"selector": {"app": "currencyservice"}, "ports": [{"port": 7000}]}}
    out = check_specs([dep("frontend", {"containers": env})], NODES, [svc])
    assert out["problems"] == ["frontend: env CURRENCY_SERVICE_ADDR=currencyservice:7001 but Service currencyservice serves port(s) [7000]",
                               "Service currencyservice: selector {'app': 'currencyservice'} matches no workload's pod labels"]
    assert "shoppingassistantservice" in out["notes"][0]


def test_requests_larger_than_any_node_quota_full_and_missing_service_account():
    big = [{"name": "redis", "resources": {"requests": {"memory": "20Gi"}}}]
    assert "requests 20480 MiB of memory" in problems(dep("redis", {"containers": big}))[0]
    q = check_specs([], NODES, quotas=[{"name": "pod-quota", "hard": {"pods": "10"}, "used": {"pods": "10"}}])["problems"]
    assert q == ["ResourceQuota pod-quota: pods is full (10/10): new objects of this kind are refused"]
    sa = check_specs([dep("x", {"containers": C, "serviceAccountName": "x-sa"})], NODES, names={"serviceaccounts": {"default"}})
    assert sa["problems"] == ["x: ServiceAccount x-sa does not exist"]


def test_a_healthy_workload_has_no_problem():
    assert problems(dep("ok", {"containers": C})) == ["no spec problem found"]


def test_any_host_port_value_is_checked_whatever_the_variable_is_called():
    env = [{"name": "server", "env": [{"name": "UPSTREAM", "value": "http://cart:9090/api"},
                                      {"name": "DB", "value": "postgres.shop.svc.cluster.local:5433"},
                                      {"name": "CACHE", "value": "redsi:6379"}]}]
    svcs = [{"metadata": {"name": n}, "spec": {"selector": {"app": n}, "ports": [{"port": p}]}}
            for n, p in (("cart", 8080), ("postgres", 5432), ("redis", 6379))]
    pods = [{"name": f"{n}-1", "labels": {"app": n}, "node": "w"} for n in ("cart", "postgres", "redis")]
    out = check_specs([dep("api", {"containers": env})], NODES, svcs, pods)["problems"]
    assert "api: env UPSTREAM=http://cart:9090/api but Service cart serves port(s) [8080]" in out
    assert "api: env DB=postgres.shop.svc.cluster.local:5433 but Service postgres serves port(s) [5432]" in out
    assert any("CACHE=redsi:6379 points to redsi, not a Service here (did you mean redis?)" in x for x in out)
