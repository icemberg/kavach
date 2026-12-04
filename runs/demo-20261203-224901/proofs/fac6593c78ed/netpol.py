"""Minimal Kubernetes NetworkPolicy evaluator.

Answers "would this flow be allowed given these policies?" so Kavach can
(1) measure a proposed policy's blast radius on recent benign traffic before
applying it and (2) prove after applying it that the attack flows are now
denied. Implements the semantics our remedies use:

  * policies are allow-lists and are additive: a pod is isolated for a
    direction only if at least one policy of that type selects it, and a flow
    is allowed if ANY selecting policy has a matching rule;
  * podSelector.matchLabels (empty = all pods in the policy's namespace);
  * peers: podSelector (same namespace) and ipBlock (cidr + except);
  * ports: protocol + port.
Not modelled (not used by our remedies): namespaceSelector, matchExpressions,
named ports, endPort.

Standard library only, on purpose: every offline proof bundle (kavach/proof.py) ships this exact file,
so anyone can re-check a network fix with plain Python, without Kavach or the cluster. A pod is any
object with `namespace` and `labels` (kavach.ports.PodInfo in Kavach, a small record in the bundle).
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional


@dataclass(frozen=True)
class Endpoint:
    ip: str
    pod: Optional[Any]  # a pod (namespace, labels); None = outside the cluster


@dataclass(frozen=True)
class Flow:
    src: Endpoint
    dst: Endpoint
    port: int
    protocol: str = "TCP"


def _selects(selector: Dict, pod: Optional[Any], namespace: str) -> bool:
    if pod is None or pod.namespace != namespace:
        return False
    return all(pod.labels.get(k) == v for k, v in (selector.get("matchLabels") or {}).items())


def _peer_matches(peer: Dict, ep: Endpoint, policy_ns: str) -> bool:
    if "ipBlock" in peer:
        block = peer["ipBlock"]
        ip = ipaddress.ip_address(ep.ip)
        if ip not in ipaddress.ip_network(block["cidr"], strict=False):
            return False
        return not any(ip in ipaddress.ip_network(e, strict=False) for e in block.get("except", []))
    if "podSelector" in peer:
        return _selects(peer["podSelector"], ep.pod, policy_ns)
    return False


def _port_matches(rule: Dict, flow: Flow) -> bool:
    ports = rule.get("ports")
    if not ports:
        return True
    return any(
        str(p.get("protocol", "TCP")).upper() == flow.protocol.upper() and ("port" not in p or int(p["port"]) == flow.port)
        for p in ports
    )


def _rule_allows(rule: Dict, peer_key: str, peer: Endpoint, flow: Flow, ns: str) -> bool:
    peers = rule.get(peer_key)
    peer_ok = True if not peers else any(_peer_matches(p, peer, ns) for p in peers)
    return peer_ok and _port_matches(rule, flow)


def _direction_allowed(policies: Iterable[Dict], flow: Flow, direction: str) -> bool:
    target = flow.dst if direction == "Ingress" else flow.src
    peer = flow.src if direction == "Ingress" else flow.dst
    rules_key, peer_key = ("ingress", "from") if direction == "Ingress" else ("egress", "to")
    selecting = [
        p for p in policies
        if direction in p["spec"].get("policyTypes", ["Ingress"])
        and _selects(p["spec"].get("podSelector", {}), target.pod, p["metadata"]["namespace"])
    ]
    if not selecting:
        return True  # not isolated in this direction
    return any(
        _rule_allows(rule, peer_key, peer, flow, p["metadata"]["namespace"])
        for p in selecting
        for rule in p["spec"].get(rules_key, []) or []
    )


def allowed(policies: List[Dict], flow: Flow) -> bool:
    return _direction_allowed(policies, flow, "Egress") and _direction_allowed(policies, flow, "Ingress")


def newly_denied(before: List[Dict], after: List[Dict], flows: Iterable[Flow]) -> List[Flow]:
    """Flows allowed under `before` but denied under `after` (= collateral damage)."""
    return [f for f in flows if allowed(before, f) and not allowed(after, f)]
