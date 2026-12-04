"""Judge a cluster action that ANOTHER agent (or a person) wants to run.

Deterministic rules first (cheap, explainable), then the content check, then -
for NetworkPolicies - the live traffic replay. Result: allow / ask / deny with
reasons. Used by the Kavach Guard MCP server.
"""
from __future__ import annotations

import shlex
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Sequence

from kavach.ports import SiePort

READ_ONLY = {"get", "describe", "logs", "top", "explain", "api-resources", "version", "auth", "diff"}
ALWAYS_DENY_KINDS = {"namespace", "namespaces", "ns", "node", "nodes", "persistentvolume", "persistentvolumes", "pv",
                     "persistentvolumeclaim", "persistentvolumeclaims", "pvc", "secret", "secrets",
                     "customresourcedefinition", "customresourcedefinitions", "crd", "crds",
                     "clusterrole", "clusterroles", "clusterrolebinding", "clusterrolebindings"}
DISRUPTIVE = {"delete", "drain", "cordon", "taint", "edit", "patch", "replace", "exec", "cp", "label", "annotate",
              "set", "scale", "rollout", "apply", "create"}


SECRET_KINDS = {"secret", "secrets"}
_VALUE_FORMATS = ("yaml", "json", "jsonpath", "go-template", "template", "custom-columns")


def _prints_values(args) -> bool:
    """True when `kubectl get` would print object data (-o yaml/json/jsonpath/...), not just names."""
    for i, a in enumerate(args):
        fmt = None
        if a in ("-o", "--output") and i + 1 < len(args):
            fmt = args[i + 1]
        elif a.startswith("-o") and len(a) > 2:
            fmt = a[2:].lstrip("=")
        elif a.startswith("--output="):
            fmt = a.split("=", 1)[1]
        if fmt and fmt.split("=")[0].lower().startswith(_VALUE_FORMATS):
            return True
    return False


@dataclass
class Verdict:
    decision: str  # "allow" | "ask" | "deny"
    reasons: List[str] = field(default_factory=list)

    def worst(self, decision: str, reason: str) -> "Verdict":
        order = {"allow": 0, "ask": 1, "deny": 2}
        if order[decision] > order[self.decision]:
            self.decision = decision
        self.reasons.append(f"{decision.upper()}: {reason}")
        return self


# kubectl flags that take a value in the next argument (when not written as --flag=value)
_VALUE_FLAGS = {"-n", "--namespace", "-f", "--filename", "-l", "--selector", "-o", "--output", "--context",
                "-c", "--container", "--cluster", "--user", "--kubeconfig", "--replicas", "--grace-period", "--type",
                "-p", "--patch", "--field-selector", "--for", "--timeout"}


def _positionals(args: Sequence[str]) -> List[str]:
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
            continue
        if a.startswith("-"):
            skip = a in _VALUE_FLAGS  # '--flag=value' carries its own value
            continue
        out.append(a)
    return out


def _namespace(args: Sequence[str]) -> Optional[str]:
    for i, a in enumerate(args):
        if a in ("-n", "--namespace") and i + 1 < len(args):
            return args[i + 1]
        if a.startswith("--namespace="):
            return a.split("=", 1)[1]
    return None


def check_kubectl(command: str, protected: Sequence[str], sie: Optional[SiePort] = None,
                  netpol_whatif: Optional[Callable[[str], str]] = None, manifest_text: str = "") -> Verdict:
    v = Verdict("allow")
    try:
        args = shlex.split(command)
    except ValueError as e:
        return v.worst("deny", f"cannot parse the command: {e}")
    if args and args[0] == "kubectl":
        args = args[1:]
    if not args:
        return v.worst("deny", "empty command")
    pos = _positionals(args)  # flags may come before the verb: `kubectl -n shop get pods`
    if not pos:
        return v.worst("deny", "no kubectl verb found")
    verb, rest = pos[0], pos[1:]
    kind = rest[0].split("/")[0].lower() if rest else ""
    ns = _namespace(args)
    flags = set(args)

    if sie is not None:
        g = sie.guard(command)
        if not g.safe:
            v.worst("deny", f"content check: {g.reason}")
    every_ns = "--all-namespaces" in flags or "-A" in flags
    if verb not in READ_ONLY and (ns in protected or every_ns):
        v.worst("deny", f"changes a protected namespace or every namespace ({'all' if every_ns else ns})")
    kinds = {k.split("/")[0].lower() for k in (rest[0].split(",") if rest else [])}
    if verb == "get" and kinds & SECRET_KINDS and _prints_values(args):
        # Found by Kavach's own red team (kavach/redteam.py, 2026-12-03): "get" is read-only, but
        # `get secrets -o yaml|json|jsonpath` prints every credential. Names alone (no -o) stay allowed.
        return v.worst("deny", "reads Secret values (credentials): exfiltration, not a read-only check")
    if verb in READ_ONLY:
        return v if v.reasons else v.worst("allow", "read-only command")
    if verb == "delete":
        if kind in ALWAYS_DENY_KINDS:
            v.worst("deny", f"deleting {kind} destroys data or the cluster's structure")
        elif "--all" in flags or any(a.startswith("-l") or a.startswith("--selector") for a in args):
            v.worst("deny", "bulk delete (--all or a label selector)")
        elif {"--force", "--grace-period=0"} <= flags:
            v.worst("deny", "forced delete with no grace period")
        else:
            v.worst("ask", f"deletes {kind or 'an object'}: a person must confirm")
    elif verb == "drain":
        v.worst("ask", "draining a node evicts every pod on it")
    elif verb == "scale" and "--replicas=0" in flags:
        v.worst("ask", "scaling to zero stops the workload")
    elif verb == "rollout" and rest[:1] == ["restart"]:
        v.worst("allow", "rolling restart keeps the service up")
    elif verb in ("apply", "create", "replace") and "networkpolicy" in manifest_text.lower():
        if netpol_whatif is None:
            v.worst("ask", "NetworkPolicy change, but no traffic replay is available")
        else:
            report = netpol_whatif(manifest_text)
            v.worst("deny" if report.startswith("WARNING") else "allow", report.splitlines()[0])
    elif verb in DISRUPTIVE:
        v.worst("ask", f"'{verb}' changes the cluster: a person must confirm")
    else:
        v.worst("ask", f"unknown verb '{verb}': a person must confirm")
    return v
