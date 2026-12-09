"""Ingress -> Gateway API with a routing proof (kavach/migrate_ingress.py)."""
from __future__ import annotations

from kavach.migrate_ingress import proof, route_ingress, translate

ING = [{"kind": "Ingress", "metadata": {"name": "shop", "namespace": "shop",
                                        "annotations": {"nginx.ingress.kubernetes.io/configuration-snippet": "more_set_headers x"}},
        "spec": {"rules": [{"host": "shop.example", "http": {"paths": [
            {"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "frontend", "port": {"number": 80}}}},
            {"path": "/api", "pathType": "Prefix", "backend": {"service": {"name": "api", "port": {"number": 8080}}}},
            {"path": "/api/health", "pathType": "Exact", "backend": {"service": {"name": "health", "port": {"number": 9000}}}}]}},
            {"host": "admin.example", "http": {"paths": [
                {"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "admin", "port": {"number": 80}}}}]}}]}}]


def test_translation_keeps_routing_and_the_proof_says_so():
    routes, flags = translate(ING)
    p = proof(ING, routes)
    assert p["verdict"] == "SAME ROUTING" and p["different"] == [] and p["requests"] >= 8
    assert any("configuration-snippet" in f for f in flags)          # flagged for a person, not guessed


def test_matching_follows_exact_then_longest_prefix():
    assert route_ingress(ING, "shop.example", "/api/health") == "health:9000"
    assert route_ingress(ING, "shop.example", "/api/health/x") == "api:8080"
    assert route_ingress(ING, "shop.example", "/apix") == "frontend:80"   # /api is a path prefix, not a string prefix
    assert route_ingress(ING, "admin.example", "/anything") == "admin:80"


def test_a_broken_translation_is_caught_by_the_proof():
    routes, _ = translate(ING)
    routes[0]["spec"]["rules"][1]["backendRefs"][0]["name"] = "api-v2"     # someone edits the generated route
    p = proof(ING, routes)
    assert p["verdict"].startswith("ROUTING CHANGES") and {d["path"] for d in p["different"]} >= {"/api"}
