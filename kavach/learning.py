"""Proof-gated learning of new fixes from what people do.

Kavach knows a fixed catalogue of remedies. An incident that no remedy fixes goes to a person, and what that
person does was lost. Here Kavach watches it, and a fix that people repeat becomes a candidate remedy. A candidate
reaches the catalogue only through proof, never because a model or a log says so:

  1. watch      on escalation, snapshot the objects in question (the culprit the investigator named, the
                Deployment that owns the pod): trusted API state only
  2. resolve    when the alarms stay quiet, snapshot again; the spec difference is what the person changed
  3. abstract   turn the difference into rules that work on the next incident: a changed amount becomes a
                factor (64Mi -> 96Mi: x1.5), a value that equals a field of the workload becomes a copy rule
                (a Service selector set to the pod template's labels), a value that is the same every time stays
                literal; anything else cannot be learned
  4. propose    when `need_support` resolutions of incidents with the same signature give the same rules
  5. gates      static safety (allowed kinds and fields only: never a Secret, RBAC, a namespace, an image, a
                command, env values, security settings; no delete; factors capped), then on a real incident the
                same guard chain, server-side dry run and a person's approval as every remedy (risk HIGH, so a
                person always approves until it has earned more), then live verification
  6. promote    after `need_verified` verified fixes; one failed fix sends it back to "proposed"

A learned remedy only patches; its undo comes from the Remedy base class (snapshot before the change).
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from kavach.domain.models import RemedyPlan, ResourceChange, Risk
from kavach.remedies.base import Remedy, RemedyError

PREFIX = "learned:"
ALLOWED_KINDS = {"Deployment", "Service", "ResourceQuota", "LimitRange", "NetworkPolicy"}
# Leaf paths a learned rule may change (regular expressions over the dotted path; list items by name).
ALLOWED_PATHS = [
    r"^spec\.hard\.[\w./-]+$",                                                       # ResourceQuota
    r"^spec\.limits\[\d+\]\.(default|defaultRequest|max|min)\.[\w./-]+$",           # LimitRange
    r"^spec\.selector\.[\w./-]+$",                                                   # Service selector
    r"^spec\.ports\[[\w-]+\]\.(port|targetPort|protocol)$",                          # Service ports
    r"^spec\.replicas$",
    r"^spec\.template\.spec\.containers\[[\w-]+\]\.resources\.(limits|requests)\.[\w./-]+$",
    r"^spec\.template\.spec\.containers\[[\w-]+\]\.(readinessProbe|livenessProbe|startupProbe)\.(httpGet\.(path|port)|tcpSocket\.port|"
    r"initialDelaySeconds|periodSeconds|timeoutSeconds|failureThreshold)$",
    r"^spec\.(ingress|egress)\[\d+\]\.ports\[\d+\]\.port$",                         # NetworkPolicy ports
]
MAX_FACTOR = 2.0
_QTY = re.compile(r"^(\d+(?:\.\d+)?)(m|Ki|Mi|Gi|Ti|k|M|G)?$")
_SCALE = {"m": 1e-3, "k": 1e3, "M": 1e6, "G": 1e9, "Ki": 2**10, "Mi": 2**20, "Gi": 2**30, "Ti": 2**40, None: 1.0}


# ------------------------------------------------------------------ object paths
def _items(obj: Any, prefix: str = "") -> Dict[str, Any]:
    """Leaves of the parts a person fixes (spec), as dotted paths; list items by their name when they have one."""
    out: Dict[str, Any] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.update(_items(v, f"{prefix}.{k}" if prefix else str(k)))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            tag = v.get("name") if isinstance(v, dict) and v.get("name") else str(i)
            out.update(_items(v, f"{prefix}[{tag}]"))
    else:
        out[prefix] = obj
    return out


def spec_leaves(obj: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    return _items({"spec": (obj or {}).get("spec", {})})


def diff(before: Optional[Dict[str, Any]], after: Optional[Dict[str, Any]]) -> List[Tuple[str, Any, Any]]:
    """(path, old, new) for every changed spec leaf. A removed leaf has new None."""
    b, a = spec_leaves(before), spec_leaves(after)
    return [(p, b.get(p), a.get(p)) for p in sorted(set(b) | set(a)) if b.get(p) != a.get(p)]


def _qty(v: Any) -> Optional[float]:
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v)
    m = _QTY.match(str(v).strip())
    return float(m.group(1)) * _SCALE[m.group(2)] if m else None


def _scaled(v: Any, factor: float) -> Any:
    if isinstance(v, int) and not isinstance(v, bool):
        return int(round(v * factor))
    if isinstance(v, float):
        return v * factor
    m = _QTY.match(str(v).strip())
    if not m:
        raise RemedyError(f"not an amount: {v!r}")
    n, suffix = float(m.group(1)) * factor, m.group(2)
    if suffix:
        return f"{int(round(n))}{suffix}"
    return str(int(n)) if n.is_integer() else f"{n:g}"


# ------------------------------------------------------------------ rules
def abstract(changes: Sequence[Tuple[str, Any, Any]], context: Dict[str, Any]) -> Optional[List[Dict[str, Any]]]:
    """Rules that redo a person's change on another incident, or None if it cannot be learned safely."""
    ctx = _items(context)
    rules = []
    for path, old, new in changes:
        if new is None:
            return None  # a removal is not learned (no delete)
        if not any(re.match(p, path) for p in ALLOWED_PATHS):
            return None
        o, n = _qty(old), _qty(new)
        source = next((k for k, v in ctx.items() if v == new and not isinstance(new, bool)), None)
        is_port = re.search(r"(port|targetPort)$", path) is not None  # a port is copied, never scaled
        if o and n and o > 0 and not is_port:
            rules.append({"path": path, "op": "scale", "factor": round(n / o, 3)})
        elif source is not None:
            rules.append({"path": path, "op": "copy", "source": source})
        else:
            rules.append({"path": path, "op": "set", "value": new})
    return rules or None


def _generic(path: str) -> str:
    """The same field on another object: container and port names differ between workloads."""
    return re.sub(r"\[[^\]]+\]", "[*]", path)


def merge(a: List[Dict[str, Any]], b: List[Dict[str, Any]]) -> Optional[List[Dict[str, Any]]]:
    """One rule set for two resolutions, or None if the people did different things."""
    if [(_generic(x["path"]), x["op"]) for x in a] != [(_generic(y["path"]), y["op"]) for y in b]:
        return None
    out = []
    for x, y in zip(a, b):
        if x["op"] == "scale":
            lo, hi = sorted((x["factor"], y["factor"]))
            if hi > lo * 1.25:
                return None
            out.append({**x, "factor": min(hi, MAX_FACTOR)})
        elif x["op"] == "copy":
            if _generic(x["source"]) != _generic(y["source"]):
                return None
            out.append(x)
        else:
            if x["value"] != y["value"]:
                return None
            out.append(x)
    return out


def static_check(kind: str, rules: Sequence[Dict[str, Any]]) -> Tuple[bool, str]:
    if kind not in ALLOWED_KINDS:
        return False, f"{kind} is not a kind a learned fix may change"
    for r in rules:
        if not any(re.match(p, r["path"]) for p in ALLOWED_PATHS):
            return False, f"{r['path']} is not a field a learned fix may change"
        if r["op"] == "scale" and not (0 < r["factor"] <= MAX_FACTOR):
            return False, f"factor {r['factor']} is outside (0, {MAX_FACTOR}]"
    return True, "ok"


def _resolve_path(obj: Any, path: str, create: bool = False) -> Tuple[Any, Any]:
    """(parent container, key) for a dotted path with [name] or [index] list items; '[*]' takes the only item."""
    parts = re.findall(r"[^.\[\]]+|\[[^\]]*\]", path)
    cur = obj
    for i, p in enumerate(parts):
        last = i == len(parts) - 1
        if p.startswith("["):
            tag = p[1:-1]
            if not isinstance(cur, list):
                raise RemedyError(f"{path}: not a list at {p}")
            if tag == "*":
                if len(cur) != 1:
                    raise RemedyError(f"{path}: '[*]' needs exactly one item, found {len(cur)}")
                idx = 0
            else:
                idx = next((j for j, v in enumerate(cur) if isinstance(v, dict) and v.get("name") == tag), None)
                if idx is None and tag.isdigit() and int(tag) < len(cur):
                    idx = int(tag)
                if idx is None:
                    raise RemedyError(f"{path}: no item {tag}")
            if last:
                return cur, idx
            cur = cur[idx]
        else:
            if last:
                return cur, p
            if p not in cur:
                if not create:
                    raise RemedyError(f"{path}: no field {p}")
                cur[p] = {}
            cur = cur[p]
    raise RemedyError(f"empty path {path!r}")


def apply_rules(obj: Dict[str, Any], rules: Sequence[Dict[str, Any]], context: Dict[str, Any]) -> Dict[str, Any]:
    """The object after the rules (a copy). Paths learned with names use '[*]' on the new object."""
    new = copy.deepcopy(obj)
    for r in rules:
        parent, key = _resolve_path(new, _generic(r["path"]), create=r["op"] != "scale")
        if r["op"] == "scale":
            parent[key] = _scaled(parent[key], r["factor"])
        elif r["op"] == "copy":
            p2, k2 = _resolve_path(copy.deepcopy(context), _generic(r["source"]))
            parent[key] = p2[k2]
        else:
            parent[key] = r["value"]
    return new


# ------------------------------------------------------------------ records
@dataclass
class Candidate:
    id: str
    signature: str
    kind: str
    rules: List[Dict[str, Any]]
    support: List[str] = field(default_factory=list)       # incidents a person fixed this way
    stage: str = "proposed"                                # proposed -> promoted (or rejected)
    verified: List[str] = field(default_factory=list)      # incidents where Kavach's use of it was verified
    failed: List[str] = field(default_factory=list)
    gates: List[Dict[str, Any]] = field(default_factory=list)  # every gate result, in order

    @property
    def remedy(self) -> str:
        return PREFIX + self.id


@dataclass
class _Watch:
    incident: str
    signature: str
    subject: str
    targets: List[Tuple[str, str, str]]
    before: Dict[str, Any]
    context: Dict[str, Any]
    quiet: int = 0
    started: float = field(default_factory=time.time)


class LearnedRemedy(Remedy):
    """A candidate used as a remedy: params kind, name, namespace of the object to patch."""

    risk = Risk.HIGH  # a person approves until the autonomy ledger says otherwise
    required_params = ("kind", "name", "namespace")

    def __init__(self, candidate: Candidate, context_of):
        self.candidate, self.context_of = candidate, context_of
        self.name = candidate.remedy
        self.summary = f"Learned from {len(candidate.support)} fixes by people: {describe(candidate)}"

    def changes(self, cluster, plan: RemedyPlan) -> List[ResourceChange]:
        p = plan.params
        if p["kind"] != self.candidate.kind:
            raise RemedyError(f"{self.name} changes {self.candidate.kind}, not {p['kind']}")
        obj = cluster.get(p["kind"], p["name"], p["namespace"])
        if obj is None:
            raise RemedyError(f"{p['kind']} {p['namespace']}/{p['name']} not found")
        after = apply_rules(obj, self.candidate.rules, self.context_of(plan))
        if after.get("spec") == obj.get("spec"):
            raise RemedyError(f"{self.name} would change nothing on {p['kind']} {p['name']}")
        return [ResourceChange(p["kind"], p["name"], p["namespace"], "patch", {"spec": after["spec"]})]


def describe(c: Candidate) -> str:
    parts = []
    for r in c.rules:
        if r["op"] == "scale":
            parts.append(f"{_generic(r['path'])} x{r['factor']}")
        elif r["op"] == "copy":
            parts.append(f"{_generic(r['path'])} := {_generic(r['source'])}")
        else:
            parts.append(f"{_generic(r['path'])} = {r['value']!r}")
    return f"{c.kind}: " + "; ".join(parts)


class FixLearner:
    def __init__(self, path: Optional[Path] = None, need_support: int = 2, need_verified: int = 2, quiet_ticks: int = 2,
                 max_watch_s: float = 6 * 3600):
        self.path, self.need_support, self.need_verified = path, need_support, need_verified
        self.quiet_ticks, self.max_watch_s = quiet_ticks, max_watch_s
        self.watching: Dict[str, _Watch] = {}
        self.resolutions: List[Dict[str, Any]] = []
        self.candidates: Dict[str, Candidate] = {}
        if path is not None and path.exists():
            d = json.loads(path.read_text(encoding="utf-8"))
            self.resolutions = d.get("resolutions", [])
            self.candidates = {c["id"]: Candidate(**c) for c in d.get("candidates", [])}

    # ---------------------------------------------------------------- 1-2. watch what a person does
    def watch(self, cluster, incident: str, signature: str, subject: str, targets: Sequence[Tuple[str, str, str]],
              context: Dict[str, Any]) -> None:
        targets = [t for t in dict.fromkeys(targets) if t[0] in ALLOWED_KINDS]
        if not targets or incident in self.watching:
            return
        before = {"/".join(t): cluster.get(*t) for t in targets}
        self.watching[incident] = _Watch(incident, signature, subject, list(targets), before, copy.deepcopy(context))

    def observe(self, cluster, active_subjects: Sequence[str], now: Optional[float] = None) -> List[Dict[str, Any]]:
        """Call every tick with the subjects that still have alarms. Returns the resolutions found this tick."""
        now = time.time() if now is None else now
        found = []
        for iid, w in list(self.watching.items()):
            if now - w.started > self.max_watch_s:
                del self.watching[iid]
                continue
            w.quiet = 0 if w.subject in active_subjects else w.quiet + 1
            if w.quiet < self.quiet_ticks:
                continue
            del self.watching[iid]
            for t in w.targets:
                key = "/".join(t)
                changes = diff(w.before.get(key), cluster.get(*t))
                if not changes:
                    continue
                rules = abstract(changes, w.context)
                res = {"incident": iid, "signature": w.signature, "kind": t[0], "object": key,
                       "changes": [list(c) for c in changes], "rules": rules, "at": now}
                self.resolutions.append(res)
                found.append(res)
                if rules:
                    self._learn(res)
        if found:
            self.save()
        return found

    # ---------------------------------------------------------------- 3-4. propose
    def _learn(self, res: Dict[str, Any]) -> None:
        same = [r for r in self.resolutions if r["signature"] == res["signature"] and r["kind"] == res["kind"]
                and r.get("rules") and r["incident"] != res["incident"]]
        for other in reversed(same):
            rules = merge(other["rules"], res["rules"])
            if rules is None:
                continue
            support = sorted({other["incident"], res["incident"]})
            cid = hashlib.sha256(json.dumps([res["signature"], res["kind"], rules], sort_keys=True).encode()).hexdigest()[:10]
            c = self.candidates.get(cid)
            if c is None:
                ok, why = static_check(res["kind"], rules)
                c = Candidate(cid, res["signature"], res["kind"], rules, support,
                              stage="proposed" if ok else "rejected")
                c.gates.append({"gate": "static", "ok": ok, "detail": why, "at": res["at"]})
                self.candidates[cid] = c
            else:
                c.support = sorted(set(c.support) | set(support))
            return

    def candidate_for(self, signature: str, kind: Optional[str] = None) -> Optional[Candidate]:
        ok = [c for c in self.candidates.values() if c.signature == signature and c.stage != "rejected"
              and len(c.support) >= self.need_support and (kind is None or c.kind == kind)]
        return max(ok, key=lambda c: (c.stage == "promoted", len(c.verified), len(c.support)), default=None)

    def get(self, remedy: str) -> Optional[Candidate]:
        return self.candidates.get(remedy[len(PREFIX):]) if remedy.startswith(PREFIX) else None

    # ---------------------------------------------------------------- 5-6. gates and promotion
    def gate(self, remedy: str, gate: str, ok: bool, detail: str = "", incident: str = "") -> None:
        c = self.get(remedy)
        if c is None:
            return
        c.gates.append({"gate": gate, "ok": ok, "detail": detail[:300], "incident": incident, "at": time.time()})
        self.save()

    def outcome(self, remedy: str, incident: str, verified: bool) -> None:
        c = self.get(remedy)
        if c is None:
            return
        if verified:
            c.verified = sorted(set(c.verified) | {incident})
            if c.stage == "proposed" and len(c.verified) >= self.need_verified:
                c.stage = "promoted"
        else:
            c.failed = sorted(set(c.failed) | {incident})
            c.stage = "proposed"  # one failure: back to proving it
            c.verified = []
        c.gates.append({"gate": "live_verification", "ok": verified, "incident": incident, "at": time.time()})
        self.save()

    def save(self) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"resolutions": self.resolutions[-500:],
                                   "candidates": [asdict(c) for c in self.candidates.values()]}, indent=1, default=str),
                       encoding="utf-8")
        tmp.replace(self.path)

    def report(self) -> List[Dict[str, Any]]:
        return [{"remedy": c.remedy, "stage": c.stage, "what": describe(c), "signature": c.signature,
                 "people_fixed": len(c.support), "verified": len(c.verified), "failed": len(c.failed)}
                for c in self.candidates.values()]
