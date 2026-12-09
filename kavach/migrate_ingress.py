"""Migrate Ingress (ingress-nginx) to Gateway API, and PROVE that routing did not change.

ingress-nginx is no longer maintained, and the replacements are not drop-in. Kavach translates each Ingress into an
HTTPRoute (one shared Gateway), flags the annotations it cannot translate safely, and then sends every request through
BOTH rule sets with their own matching rules (ingress-nginx: Exact before Prefix, the longest prefix wins; Gateway API:
the same order). The proof lists every request whose backend differs; the migration is "same routing" only when there
is none. Requests come from a recorded access log, or from the rules themselves (each path, a path below it, a path no
rule has, each host).
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, List, Optional, Tuple

# Annotations with a safe Gateway API equivalent; every other nginx annotation is flagged for a person.
SAFE = {"nginx.ingress.kubernetes.io/ssl-redirect", "nginx.ingress.kubernetes.io/force-ssl-redirect",
        "kubernetes.io/ingress.class", "nginx.ingress.kubernetes.io/backend-protocol"}


def _backend(b: Dict[str, Any]) -> Optional[str]:
    svc = (b or {}).get("service") or {}
    if not svc:
        return None
    port = (svc.get("port") or {}).get("number") or (svc.get("port") or {}).get("name")
    return f"{svc.get('name')}:{port}"


def translate(ingresses: List[Dict[str, Any]], gateway: str = "kavach-migrated") -> Tuple[List[Dict[str, Any]], List[str]]:
    routes, flags = [], []
    for ing in ingresses:
        meta, spec = ing.get("metadata", {}), ing.get("spec", {})
        for k in (meta.get("annotations") or {}):
            if k.startswith("nginx.ingress.kubernetes.io/") and k not in SAFE:
                flags.append(f"{meta.get('namespace')}/{meta.get('name')}: annotation {k} has no safe Gateway API "
                             f"equivalent: a person must translate it")
        for n, rule in enumerate(spec.get("rules") or [{}]):
            matches = []
            for p in ((rule.get("http") or {}).get("paths") or []):
                ptype = p.get("pathType", "Prefix")
                if ptype == "ImplementationSpecific":
                    flags.append(f"{meta.get('namespace')}/{meta.get('name')}: path {p.get('path')} is "
                                 "ImplementationSpecific; translated as a prefix")
                be = _backend(p.get("backend"))
                name, port = be.split(":") if be else (None, None)
                matches.append({"matches": [{"path": {"type": "Exact" if ptype == "Exact" else "PathPrefix",
                                                      "value": p.get("path") or "/"}}],
                                "backendRefs": [{"name": name, "port": int(port) if str(port).isdigit() else port}]})
            if spec.get("defaultBackend") and not rule.get("http"):
                be = _backend(spec["defaultBackend"]).split(":")
                matches.append({"matches": [{"path": {"type": "PathPrefix", "value": "/"}}],
                                "backendRefs": [{"name": be[0], "port": int(be[1]) if be[1].isdigit() else be[1]}]})
            routes.append({"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
                           "metadata": {"name": f"{meta.get('name')}-{n}", "namespace": meta.get("namespace")},
                           "spec": {"parentRefs": [{"name": gateway}],
                                    **({"hostnames": [rule["host"]]} if rule.get("host") else {}), "rules": matches}})
    return routes, flags


def _pick(candidates: List[Tuple[str, str, str]], path: str) -> Optional[str]:
    """(type, value, backend) -> the backend for a path: Exact first, then the longest matching prefix."""
    exact = [b for t, v, b in candidates if t in ("Exact",) and path == v]
    if exact:
        return exact[0]
    best = None
    for t, v, b in candidates:
        v2 = v.rstrip("/")
        if t != "Exact" and (path == v2 or path.startswith(v2 + "/") or v == "/"):
            if best is None or len(v2) > len(best[0]):
                best = (v2, b)
    return best[1] if best else None


def route_ingress(ingresses: List[Dict[str, Any]], host: str, path: str) -> Optional[str]:
    cands, default = [], None
    for ing in ingresses:
        spec = ing.get("spec", {})
        if spec.get("defaultBackend"):
            default = _backend(spec["defaultBackend"])
        for rule in spec.get("rules") or []:
            if rule.get("host") and rule["host"] != host:
                continue
            for p in ((rule.get("http") or {}).get("paths") or []):
                t = "Exact" if p.get("pathType") == "Exact" else "Prefix"
                cands.append((t, p.get("path") or "/", _backend(p.get("backend"))))
    return _pick(cands, path) or default


def route_gateway(routes: List[Dict[str, Any]], host: str, path: str) -> Optional[str]:
    cands = []
    for r in routes:
        hosts = r["spec"].get("hostnames")
        if hosts and host not in hosts:
            continue
        for rule in r["spec"].get("rules", []):
            for m in rule.get("matches", []):
                ref = rule["backendRefs"][0]
                cands.append(("Exact" if m["path"]["type"] == "Exact" else "Prefix", m["path"]["value"],
                              f"{ref['name']}:{ref['port']}"))
    return _pick(cands, path)


def requests_from_rules(ingresses: List[Dict[str, Any]]) -> List[Tuple[str, str]]:
    out = set()
    for ing in ingresses:
        for rule in ing.get("spec", {}).get("rules") or []:
            host = rule.get("host", "")
            out.add((host, "/no-rule-has-this"))
            for p in ((rule.get("http") or {}).get("paths") or []):
                base = (p.get("path") or "/").rstrip("/") or ""
                out |= {(host, base or "/"), (host, f"{base}/deeper/page")}
    return sorted(out)


def proof(ingresses: List[Dict[str, Any]], routes: List[Dict[str, Any]],
          requests: Optional[List[Tuple[str, str]]] = None) -> Dict[str, Any]:
    reqs = requests or requests_from_rules(ingresses)
    rows = [{"host": h, "path": p, "ingress": route_ingress(ingresses, h, p), "gateway": route_gateway(routes, h, p)}
            for h, p in reqs]
    diff = [r for r in rows if r["ingress"] != r["gateway"]]
    body = {"requests": len(rows), "same": len(rows) - len(diff), "different": diff, "rows": rows}
    body["sha256"] = hashlib.sha256(json.dumps({"ingresses": ingresses, "routes": routes, "rows": rows},
                                               sort_keys=True).encode()).hexdigest()
    body["verdict"] = "SAME ROUTING" if not diff else f"ROUTING CHANGES for {len(diff)} of {len(rows)} requests"
    return body
