"""Check a change before it ships (kavach/change_check.py)."""
from __future__ import annotations

from kavach.change_check import check

LIVE = {"namespace": "shop",
        "pods": [{"name": "cart-1", "owner": "cart", "labels": {"app": "cart"}, "ready": True,
                  "containers": [{"name": "cart", "ports": [{"containerPort": 8080, "protocol": "TCP"}]}]}],
        "services": [{"name": "cart", "selector": {"app": "cart"}}],
        "memory_used_mib": {"cart": 90.0}, "node_allocatable": {"cpu": 8, "memory_mib": 16000}}


def svc(selector, target=8080):
    return {"kind": "Service", "metadata": {"name": "cart", "namespace": "shop"},
            "spec": {"selector": selector, "ports": [{"port": 80, "targetPort": target}]}}


def dep(labels=None, mem="128Mi", probe_port=8080, image="shop/cart:1.4", cpu="100m"):
    return {"kind": "Deployment", "metadata": {"name": "cart", "namespace": "shop"},
            "spec": {"template": {"metadata": {"labels": labels or {"app": "cart"}}, "spec": {"containers": [{
                "name": "cart", "image": image, "ports": [{"containerPort": 8080}],
                "readinessProbe": {"httpGet": {"path": "/healthz", "port": probe_port}},
                "resources": {"limits": {"memory": mem}, "requests": {"cpu": cpu}}}]}}}}


def test_a_good_change_passes():
    assert check([svc({"app": "cart"}), dep()], LIVE)["verdict"] == "PASS"


def test_the_faults_kavach_sees_after_the_fact_are_caught_before_it():
    r = check([svc({"app": "kart"}), dep(mem="64Mi", probe_port=9090, cpu="50")], LIVE)
    text = " ".join(f["finding"] for f in r["findings"])
    assert r["verdict"] == "FAIL"
    assert "matches no pod" in text                       # selector typo
    assert "readinessProbe uses port 9090" in text          # probe on a port the container does not declare
    assert "below what it uses now (90 MiB)" in text       # OOM on the first rollout
    assert "never be scheduled" in text                    # requests more CPU than any node has


def test_new_labels_that_a_service_would_lose_and_an_untagged_image_are_reported():
    r = check([dep(labels={"app": "cart-v2"}, image="shop/cart")], LIVE)
    levels = {f["level"] for f in r["findings"]}
    assert r["verdict"] == "FAIL" and "WARN" in levels
    assert any("would lose these pods" in f["finding"] for f in r["findings"])
