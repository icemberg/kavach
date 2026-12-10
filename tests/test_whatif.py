from __future__ import annotations

from conftest import normal_traffic

from kavach.whatif import load_policies, report, what_if

LEGACY = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: isolate-cart-pods, namespace: shop}
spec:
  podSelector: {matchLabels: {app: cart}}
  policyTypes: [Ingress, Egress]
  ingress: [{from: [{podSelector: {matchLabels: {app: frontend}}}], ports: [{protocol: TCP, port: 8080}]}]
  egress: [{to: [{podSelector: {matchLabels: {app: database}}}], ports: [{protocol: TCP, port: 5432}]}]
"""
GOOD = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: redis-allow-known, namespace: shop}
spec:
  podSelector: {matchLabels: {app: redis}}
  policyTypes: [Ingress]
  ingress: [{from: [{podSelector: {matchLabels: {app: cart}}}, {podSelector: {matchLabels: {app: batch}}}],
             ports: [{protocol: TCP, port: 6379}]}]
"""


def test_whatif_warns_about_the_legacy_policy(cluster):
    cut, considered = what_if(cluster, normal_traffic(), load_policies(LEGACY))
    assert [k for k, _ in cut] == ["shop/cart-1->shop/redis-1:6379"]
    assert report(load_policies(LEGACY), cut, considered, "10 min").startswith("WARNING")


def test_whatif_passes_a_policy_that_allows_all_real_traffic(cluster):
    cut, considered = what_if(cluster, normal_traffic(), load_policies(GOOD))
    assert cut == [] and considered == 3
    assert report(load_policies(GOOD), cut, considered, "10 min").startswith("SAFE")
