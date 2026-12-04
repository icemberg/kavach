"""Remedy = Command. Subclasses only *describe* the Kubernetes changes they want;
the base class owns snapshot, execute and undo, so every remedy is reversible
by construction and none of them can shell out (fixes legacy shell=True)."""
from __future__ import annotations

import copy
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional

from kavach.domain.models import ExecutionRecord, RemedyPlan, ResourceChange, Risk
from kavach.ports import ClusterPort


class RemedyError(ValueError):
    pass


class Remedy(ABC):
    name: str = ""
    risk: Risk = Risk.HIGH
    summary: str = ""
    required_params: tuple = ()

    def validate(self, plan: RemedyPlan) -> None:
        missing = [p for p in self.required_params if p not in plan.params]
        if missing:
            raise RemedyError(f"{self.name}: missing params {missing}")

    @abstractmethod
    def changes(self, cluster: ClusterPort, plan: RemedyPlan) -> List[ResourceChange]:
        """Pure: what this remedy would create/patch. Guards inspect this before anything runs."""

    # ---------------------------------------------------------------- command
    def execute(self, cluster: ClusterPort, plan: RemedyPlan, dry_run: bool) -> ExecutionRecord:
        self.validate(plan)
        changes = self.changes(cluster, plan)
        snapshot = {_key(c): copy.deepcopy(cluster.get(c.kind, c.name, c.namespace)) for c in changes}
        for c in changes:
            if c.action == "create":
                cluster.apply(c.spec, dry_run=dry_run)
            elif c.action == "patch":
                cluster.patch(c.kind, c.name, c.namespace, c.spec, dry_run=dry_run)
            else:
                raise RemedyError(f"unsupported action {c.action}")
        return ExecutionRecord(plan=plan, changes=changes, snapshot=snapshot, dry_run=dry_run)

    def undo(self, cluster: ClusterPort, record: ExecutionRecord) -> None:
        if record.dry_run:
            return
        for step in undo_steps(record):
            if step["action"] == "remove":
                cluster.remove_managed(step["kind"], step["name"], step["namespace"])
            elif step["action"] == "restore":
                cluster.apply(step["object"])
            else:
                cluster.patch(step["kind"], step["name"], step["namespace"], step["patch"])


def undo_steps(record: ExecutionRecord) -> List[Dict[str, Any]]:
    """The exact steps that reverse a record, newest change first. Used both to
    undo and to print the undo commands in the fix receipt (one source: DRY)."""
    steps: List[Dict[str, Any]] = []
    for c in reversed(record.changes):
        before = record.snapshot.get(_key(c))
        base = {"kind": c.kind, "name": c.name, "namespace": c.namespace}
        if c.action == "create":
            steps.append({**base, "action": "remove"} if before is None else {**base, "action": "restore", "object": before})
        else:
            steps.append({**base, "action": "patch", "patch": inverse_merge_patch(before or {}, c.spec)})
    return steps


def kubectl_command(step: Dict[str, Any]) -> str:
    """Human-runnable equivalent of an undo step."""
    import json

    kind, name, ns = step["kind"].lower(), step["name"], step["namespace"]
    if step["action"] == "remove":
        return f"kubectl -n {ns} delete {kind} {name}"
    if step["action"] == "restore":
        return f"kubectl -n {ns} apply -f -   # restores the previous {kind}/{name} (object in audit log)"
    return f"kubectl -n {ns} patch {kind} {name} --type merge -p '{json.dumps(step['patch'], separators=(',', ':'))}'"


def _key(c: ResourceChange) -> str:
    return f"{c.kind}/{c.namespace}/{c.name}"


def inverse_merge_patch(before: Dict[str, Any], patch: Dict[str, Any]) -> Dict[str, Any]:
    """JSON-merge-patch that restores `before` for exactly the keys `patch` touched.
    Lists are replaced wholesale by merge patch, so the old list is restored whole."""
    inverse: Dict[str, Any] = {}
    for k, v in patch.items():
        old: Optional[Any] = before.get(k) if isinstance(before, dict) else None
        if isinstance(v, dict) and isinstance(old, dict):
            inverse[k] = inverse_merge_patch(old, v)
        else:
            inverse[k] = copy.deepcopy(old)  # None deletes a key that did not exist before
    return inverse


def managed_metadata(name: str, namespace: str, incident_id: str) -> Dict[str, Any]:
    key, value = ClusterPort.MANAGED_LABEL
    return {
        "name": name,
        "namespace": namespace,
        "labels": {key: value},
        "annotations": {"kavach.io/incident": incident_id},
    }
