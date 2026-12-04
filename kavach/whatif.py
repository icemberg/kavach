"""`kavach whatif`: before anyone applies a NetworkPolicy, replay the cluster's
recent real traffic against it and list every flow it would cut.

Useful with or without the agent: as a CLI before `kubectl apply`, or as a CI
step (exit code 1 when traffic would be cut). Same simulation as the agent's
blast-radius guard (kavach.safety.guards.simulate_cut).
"""
from __future__ import annotations

from collections import Counter
from typing import Dict, List, Tuple

from kavach.domain.models import FlowRecord
from kavach.ports import ClusterPort
from kavach.safety.guards import describe_flow, simulate_cut, to_netpol_flows


def load_policies(text: str) -> List[Dict]:
    import yaml

    docs = [d for d in yaml.safe_load_all(text) if d]
    items = [i for d in docs for i in (d.get("items", []) if d.get("kind") == "List" else [d])]
    pols = [i for i in items if i.get("kind") == "NetworkPolicy"]
    for p in pols:
        p.setdefault("metadata", {}).setdefault("namespace", "default")
    return pols


def what_if(cluster: ClusterPort, flows: List[FlowRecord], policies: List[Dict]) -> Tuple[List[Tuple[str, int]], int]:
    """-> ([(flow, events seen), ...] most frequent first, distinct flows considered)."""
    cut, considered = simulate_cut(cluster, flows, policies)
    cut_keys = {describe_flow(f) for f in cut}
    weight: Counter = Counter()
    for f in flows:  # weight each cut flow by how often it was actually seen
        key = describe_flow(to_netpol_flows(cluster, [f])[0])
        if key in cut_keys:
            weight[key] += max(1, int(f.packets))
    return sorted(((k, weight[k]) for k in cut_keys), key=lambda kv: -kv[1]), considered


def report(policies: List[Dict], cut: List[Tuple[str, int]], considered: int, window: str) -> str:
    names = ", ".join(f"{p['metadata']['namespace']}/{p['metadata'].get('name', '?')}" for p in policies)
    if not cut:
        return f"SAFE: {names} cuts none of the {considered} distinct flows seen in the last {window}."
    lines = [f"WARNING: {names} would cut {len(cut)} of {considered} distinct flows seen in the last {window}:"]
    lines += [f"  {k}   ({n} events)" for k, n in cut]
    return "\n".join(lines)
