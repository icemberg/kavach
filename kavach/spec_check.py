"""Check each workload's spec against the cluster it runs in: the faults that `kubectl describe` does not show.

Found on the public benchmark (2026-12-09): a Deployment whose node affinity asks for a label no node has stayed
Pending; the scheduler said "didn't match Pod's node affinity/selector", but `kubectl describe` does not print the
affinity, so the investigator found the cause and still could not prove it. A frontend variable that points at the
wrong port, a liveness probe on a port the container does not open, a ServiceAccount that does not exist: all of these
are in the spec, and each one can be checked against the live objects without running anything.

check_specs(workloads, nodes, services, pods, names, quotas) -> {"problems": [...], "workloads": [...]}

  workloads  Deployment / StatefulSet / DaemonSet objects (dicts, as the API returns them or as YAML)
  nodes      [{"name", "labels", "taints": ["key=value:Effect" | "key:Effect"], "ready", "unschedulable",
               "allocatable": {"cpu", "memory"}}]
  services   Service objects (dicts)
  pods       [{"name", "labels", "node"}] (for anti-affinity)
  names      {"serviceaccounts": set, "secrets": set, "configmaps": set, "persistentvolumeclaims": set}: NAMES only;
             a kind that is missing from `names` is not checked (Kavach never reads Secret values)
  quotas     [{"name", "hard": {resource: value}, "used": {resource: value}}]
  configmaps {name: {key: text}}: the data of the ConfigMaps (never Secrets), for the route tables of API gateways
  cluster_dns the cluster DNS Service IPs (kube-system/kube-dns), for pods with their own DNS settings

Every check is read-only and deterministic: the same objects always give the same problems.
"""
from __future__ import annotations

import re
from typing import Any, Iterable, Sequence

# host:port, also with a scheme ("http://cart:8080") or a cluster DNS name ("cart.shop.svc.cluster.local:8080")
ADDR = re.compile(r"^(?:[a-z][a-z0-9+.-]*://)?([a-z0-9][a-z0-9-]*)(\.[a-z0-9.-]+)?:(\d{2,5})(?:/\S*)?$")


def _q(v: Any, memory: bool) -> float:
    """CPU in cores, memory in MiB."""
    s = str(v).strip()
    if not s:
        return 0.0
    if memory:
        units = {"Ki": 1 / 1024, "Mi": 1, "Gi": 1024, "Ti": 1024 * 1024, "K": 1000 / 1048576, "M": 1e6 / 1048576,
                 "G": 1e9 / 1048576}
        for u in sorted(units, key=len, reverse=True):
            if s.endswith(u):
                return float(s[: -len(u)]) * units[u]
        return float(s) / 1048576
    return float(s[:-1]) / 1000 if s.endswith("m") else float(s)


def _matches_expr(labels: dict[str, str], e: dict[str, Any]) -> bool:
    key, op, vals = e.get("key"), e.get("operator"), [str(v) for v in e.get("values") or []]
    have = key in labels
    if op == "In":
        return have and labels[key] in vals
    if op == "NotIn":
        return not have or labels[key] not in vals
    if op == "Exists":
        return have
    if op == "DoesNotExist":
        return not have
    if op in ("Gt", "Lt") and have and vals:
        try:
            return float(labels[key]) > float(vals[0]) if op == "Gt" else float(labels[key]) < float(vals[0])
        except ValueError:
            return False
    return False


def _taint_parts(t: str):
    key_val, _, effect = str(t).rpartition(":")
    key, _, value = key_val.partition("=")
    return key, value, effect


def _tolerated(taint: str, tolerations: Sequence[dict[str, Any]]) -> bool:
    key, value, effect = _taint_parts(taint)
    for t in tolerations or []:
        if t.get("effect") and t["effect"] != effect:
            continue
        if t.get("operator") == "Exists" and (not t.get("key") or t.get("key") == key):
            return True
        if t.get("key") == key and str(t.get("value", "")) == value:
            return True
    return False


def _ports(containers: Sequence[dict[str, Any]]):
    nums, names = set(), set()
    for c in containers:
        for p in c.get("ports") or []:
            if p.get("containerPort") is not None:
                nums.add(int(p["containerPort"]))
            if p.get("name"):
                names.add(p["name"])
    return nums, names


def _probe_port(probe: dict[str, Any]):
    for kind in ("httpGet", "tcpSocket", "grpc"):
        if kind in probe:
            return kind, (probe[kind] or {}).get("port")
    return None, None


def _template(w: dict[str, Any]) -> dict[str, Any]:
    return ((w.get("spec") or {}).get("template") or {})


def _selector_ok(labels: dict[str, str], sel: dict[str, Any]) -> bool:
    return all(labels.get(k) == str(v) for k, v in (sel or {}).items())


def _label_selector_ok(labels: dict[str, str], ls: dict[str, Any]) -> bool:
    return _selector_ok(labels, ls.get("matchLabels") or {}) and all(
        _matches_expr(labels, e) for e in ls.get("matchExpressions") or [])


def _schedule_problems(name: str, spec: dict[str, Any], nodes: list[dict[str, Any]], pods: list[dict[str, Any]],
                       replicas: int = 1, own_labels: dict[str, str] | None = None) -> list[str]:
    """Where can this pod run? The node selector, the required node affinity and the taints are checked TOGETHER
    (found on the benchmark: a selector matched one node, and that node had a taint the pod did not tolerate)."""
    out: list[str] = []
    if not nodes:
        return out
    sel = spec.get("nodeSelector") or {}
    req = (((spec.get("affinity") or {}).get("nodeAffinity") or {})
           .get("requiredDuringSchedulingIgnoredDuringExecution") or {}).get("nodeSelectorTerms") or []
    tol = spec.get("tolerations") or []

    def placed(n):
        lab = n.get("labels") or {}
        return _selector_ok(lab, sel) and (not req or any(
            all(_matches_expr(lab, e) for e in t.get("matchExpressions") or []) for t in req))

    def untolerated(n):
        return [t for t in n.get("taints") or [] if _taint_parts(t)[2] in ("NoSchedule", "NoExecute")
                and not _tolerated(t, tol) and not t.startswith("node.kubernetes.io/unschedulable")]

    what = " and ".join(x for x in ((f"nodeSelector {sel}" if sel else ""), ("the required node affinity (" + "; ".join(
        f"{e.get('key')} {e.get('operator')} {e.get('values', '')}".strip() for t in req for e in t.get("matchExpressions") or [])
        + ")" if req else "")) if x)
    fit = [n for n in nodes if placed(n)]
    usable = [n for n in fit if n.get("ready", True) and not n.get("unschedulable") and not untolerated(n)]
    if (sel or req) and not fit:
        out.append(f"{name}: {what} matches no node")
    elif fit and not usable:
        why = []
        for n in fit:
            if not n.get("ready", True):
                why.append(f"{n['name']} is NotReady (the node, or its kubelet, is down: the node is the cause)")
            elif n.get("unschedulable"):
                why.append(f"{n['name']} is cordoned")
            else:
                why.append(f"{n['name']} has taint {', '.join(untolerated(n))}, which the pod does not tolerate")
        lead = f"{name}: {what} matches only nodes that cannot take the pod:" if (sel or req) else f"{name}: no node can take the pod:"
        out.append(f"{lead} {'; '.join(why)}")
    anti = ((spec.get("affinity") or {}).get("podAntiAffinity") or {}).get("requiredDuringSchedulingIgnoredDuringExecution") or []
    for term in anti:
        if term.get("topologyKey") != "kubernetes.io/hostname":
            continue
        ls = term.get("labelSelector") or {}
        if not ls:
            continue
        if own_labels and _label_selector_ok(own_labels, ls) and replicas > len(usable) and usable:
            out.append(f"{name}: required pod anti-affinity against its own pods (one per node) but {replicas} replicas "
                       f"and only {len(usable)} usable nodes: {replicas - len(usable)} stay Pending")
            continue
        blocked = {p.get("node") for p in pods if p.get("node") and _label_selector_ok(p.get("labels") or {}, ls)
                   and not p["name"].startswith(name + "-")}
        if blocked and usable and all(n["name"] in blocked for n in usable):
            out.append(f"{name}: required pod anti-affinity, and every usable node already runs a matching pod")
    return out


def check_specs(workloads: Iterable[dict[str, Any]], nodes: list[dict[str, Any]] | None = None,
                services: Iterable[dict[str, Any]] | None = None, pods: list[dict[str, Any]] | None = None,
                names: dict[str, Iterable[str]] | None = None,
                quotas: list[dict[str, Any]] | None = None, configmaps: dict[str, dict[str, str]] | None = None,
                cluster_dns: Sequence[str] | None = None) -> dict[str, Any]:
    nodes, pods = nodes or [], pods or []
    services = [s for s in services or [] if s]
    names = {k: set(v) for k, v in (names or {}).items()}
    svc_ports = {s["metadata"]["name"]: {int(p["port"]) for p in (s.get("spec") or {}).get("ports") or [] if p.get("port")}
                 for s in services}
    problems: list[str] = []
    notes: list[str] = []
    rows = []
    for w in workloads:
        if not w or w.get("kind") not in ("Deployment", "StatefulSet", "DaemonSet"):
            continue
        name = w["metadata"]["name"]
        found: list[str] = []
        spec = _template(w).get("spec") or {}
        containers = spec.get("containers") or []
        if w["kind"] != "DaemonSet" and (w.get("spec") or {}).get("replicas") == 0:
            found.append(f"{name}: replicas is 0, so no pod runs")
        found += _schedule_problems(name, spec, nodes, pods, int((w.get("spec") or {}).get("replicas") or 1),
                                    (_template(w).get("metadata") or {}).get("labels") or {})
        nums, pnames = _ports(containers)
        svc_names = {}  # container port -> the name the Service gives it ("grpc", "http")
        own = (_template(w).get("metadata") or {}).get("labels") or {}
        for sv in services:
            ssel = (sv.get("spec") or {}).get("selector") or {}
            if ssel and _selector_ok(own, ssel):
                for sp in (sv.get("spec") or {}).get("ports") or []:
                    tp = sp.get("targetPort", sp.get("port"))
                    if str(tp).isdigit() and sp.get("name"):
                        svc_names[int(tp)] = sp["name"]
        for c in containers:
            for probe_kind in ("livenessProbe", "readinessProbe", "startupProbe"):
                pr = c.get(probe_kind)
                if not pr:
                    continue
                kind, port = _probe_port(pr)
                if port is None:
                    continue
                if isinstance(port, int) or str(port).isdigit():
                    if nums and int(port) not in nums:
                        found.append(f"{name}: {probe_kind} ({kind}) uses port {port}, which the container does not "
                                     f"open (it opens {sorted(nums)})")
                elif pnames and port not in pnames:
                    found.append(f"{name}: {probe_kind} uses port name {port!r}, not a port of the container ({sorted(pnames)})")
                by_num = {int(p["containerPort"]): p.get("name", "") for cc in containers for p in cc.get("ports") or []
                          if p.get("containerPort") is not None}
                pname = port if isinstance(port, str) and not str(port).isdigit() else (
                    by_num.get(int(port)) or svc_names.get(int(port), "")) if str(port).isdigit() else ""
                if kind == "httpGet" and "grpc" in str(pname).lower():
                    found.append(f"{name}: {probe_kind} sends HTTP to port {port} ({pname}), a gRPC port")
                if kind == "grpc" and str(pname).lower().startswith("http"):
                    found.append(f"{name}: {probe_kind} speaks gRPC to port {port} ({pname}), an HTTP port")
            kinds = {}
            for probe_kind in ("livenessProbe", "readinessProbe", "startupProbe"):
                kind, port = _probe_port(c.get(probe_kind) or {})
                if kind and port is not None:
                    kinds.setdefault(str(port), []).append((probe_kind, kind))
            for port, ks in kinds.items():
                if {"httpGet", "grpc"} <= {k for _, k in ks}:
                    found.append(f"{name}: probes on port {port} disagree on the protocol ("
                                 + ", ".join(f"{pk} {k}" for pk, k in ks) + "): one of them speaks the wrong protocol")
            for e in c.get("env") or []:
                m = ADDR.match(str(e.get("value", "")).strip())
                if not m:
                    continue
                host, port = m.group(1), int(m.group(3))
                if host in svc_ports:
                    if svc_ports[host] and port not in svc_ports[host]:
                        found.append(f"{name}: env {e.get('name')}={e['value']} but Service {host} serves port(s) "
                                     f"{sorted(svc_ports[host])}")
                elif svc_ports:  # any host:port value, whatever the variable is called
                    near = [s for s in svc_ports if _close(host, s)]
                    if near:  # a typo of a real Service is a fault
                        found.append(f"{name}: env {e.get('name')}={e['value']} points to {host}, not a Service here "
                                     f"(did you mean {near[0]}?)")
                    else:  # a Service that is simply not deployed (an optional feature) is only a note
                        notes.append(f"{name}: env {e.get('name')} points to {host}, which is not deployed here")
        found += _dns_problems(name, spec, cluster_dns)
        found += _route_problems(name, spec, configmaps or {}, set(names.get("services") or svc_ports))
        sa = spec.get("serviceAccountName")
        if sa and "serviceaccounts" in names and sa not in names["serviceaccounts"]:
            found.append(f"{name}: ServiceAccount {sa} does not exist")
        for v in spec.get("volumes") or []:
            for kind, key, field_ in (("secrets", "secret", "secretName"), ("configmaps", "configMap", "name"),
                                      ("persistentvolumeclaims", "persistentVolumeClaim", "claimName")):
                ref = (v.get(key) or {}).get(field_)
                if ref and kind in names and ref not in names[kind] and not (v.get(key) or {}).get("optional"):
                    found.append(f"{name}: volume {v.get('name')} needs {key} {ref}, which does not exist")
        for s in spec.get("imagePullSecrets") or []:
            if "secrets" in names and s.get("name") not in names["secrets"]:
                found.append(f"{name}: imagePullSecret {s.get('name')} does not exist")
        if nodes:
            for res, mem in (("cpu", False), ("memory", True)):
                need = sum(_q(((c.get("resources") or {}).get("requests") or {}).get(res, 0), mem) for c in containers)
                caps = [_q((n.get("allocatable") or {}).get(res, 0), mem) for n in nodes if (n.get("allocatable") or {}).get(res)]
                if need and caps and need > max(caps):
                    unit = "MiB" if mem else "cores"
                    found.append(f"{name}: requests {need:g} {unit} of {res}, more than any node has "
                                 f"(largest: {max(caps):g} {unit})")
        if found:
            problems += found
        rows.append({"workload": f"{w['kind']}/{name}", "problems": found})
    for s in services:
        sel = (s.get("spec") or {}).get("selector") or {}
        if not sel:
            continue
        tmpl = [w for w in workloads if w and all(((_template(w).get("metadata") or {}).get("labels") or {}).get(k) == v
                                                  for k, v in sel.items())]
        running = [p for p in pods if _selector_ok(p.get("labels") or {}, sel)]  # a Service for pods already running is fine
        if workloads and not tmpl and not running:
            problems.append(f"Service {s['metadata']['name']}: selector {sel} matches no workload's pod labels")
    for q in quotas or []:
        for res, hard in (q.get("hard") or {}).items():
            used = (q.get("used") or {}).get(res)
            if used is None:
                continue
            mem = "memory" in res or "storage" in res
            try:
                h, u = _q(hard, mem), _q(used, mem)
            except ValueError:
                continue
            if u >= h:
                problems.append(f"ResourceQuota {q.get('name')}: {res} is full ({used}/{hard}): new objects of this kind "
                                "are refused")
    out = {"problems": problems or ["no spec problem found"], "workloads": [r for r in rows if r["problems"]][:20]}
    if notes:
        out["notes"] = notes[:5]
    return out

def _dns_problems(name: str, spec: dict[str, Any], cluster_dns: Sequence[str] | None) -> list[str]:
    """dnsPolicy None: the pod uses only its own nameservers. Unless one of them is the cluster DNS, the names of
    Services (cart, cart.shop.svc.cluster.local) do not resolve, and every call to another service fails."""
    if spec.get("dnsPolicy") != "None":
        return []
    servers = [str(x) for x in ((spec.get("dnsConfig") or {}).get("nameservers") or [])]
    if cluster_dns and set(servers) & set(cluster_dns):
        return []
    known = f" (the cluster DNS is {', '.join(cluster_dns)})" if cluster_dns else ""
    return [f"{name}: dnsPolicy None with nameservers {servers or 'none'}{known}: the pod does not use the cluster DNS, "
            "so Service names do not resolve (DNS resolution failure)"]


_ROUTE_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*://", re.I)
_ENV_DEFAULT = re.compile(r"\$\{[A-Za-z0-9_.]+:([^}]*)\}")


def _route_target(uri: str) -> str | None:
    """lb://${ORDER_HOST:ts-order-service} -> ts-order-service; http://cart.shop.svc:8080/x -> cart; an outside
    host (a dot that is not a cluster name) or a variable with no default -> None."""
    u = _ENV_DEFAULT.sub(lambda m: m.group(1), uri.strip())
    if "${" in u:
        return None
    host = _ROUTE_SCHEME.sub("", u).split("/")[0].split(":")[0].lower()
    if not host or re.match(r"^[0-9.]+$", host):
        return None
    if "." in host:
        if ".svc" not in host:
            return None
        host = host.split(".")[0]
    return host


def _gateway_routes(text: str) -> list[dict[str, str]]:
    """Routes from a gateway config (Spring Cloud Gateway style YAML: routes with id, uri and a Path predicate)."""
    import yaml

    try:
        docs = [d for d in yaml.safe_load_all(text) if isinstance(d, (dict, list))]
    except yaml.YAMLError:
        return []
    out: list[dict[str, str]] = []

    def walk(o: Any) -> None:
        if isinstance(o, dict):
            for k, v in o.items():
                if k == "routes" and isinstance(v, list):
                    for r in v:
                        if isinstance(r, dict) and r.get("uri"):
                            path = next((str(p).split("=", 1)[1] for p in r.get("predicates") or []
                                         if str(p).startswith("Path=")), "")
                            out.append({"id": str(r.get("id") or ""), "uri": str(r["uri"]), "path": path})
                else:
                    walk(v)
        elif isinstance(o, list):
            for x in o:
                walk(x)
    for d in docs:
        walk(d)
    return out


def _tokens(name: str, common: set[str]) -> frozenset[str]:
    return frozenset(t for t in re.split(r"[^a-z0-9]+", name.lower()) if t and t not in common)


def _route_problems(name: str, spec: dict[str, Any], configmaps: dict[str, dict[str, str]],
                    services: set[str]) -> list[str]:
    """An API gateway whose route table sends a path to the wrong backend: a target that is not a Service here, or
    a route named for one Service (id "order", Path=/api/v1/orderservice/**) that sends traffic to another, while
    the Service it is named for gets no route at all."""
    mounted = [(v.get("configMap") or {}).get("name") for v in spec.get("volumes") or []]
    mounted += [(e.get("configMapRef") or {}).get("name") for c in spec.get("containers") or [] for e in c.get("envFrom") or []]
    routes = [r for cm in mounted if cm in configmaps for text in configmaps[cm].values()
              for r in _gateway_routes(str(text))]
    if len(routes) < 2 or not services:
        return []
    # name parts every Service shares ("ts", "service") say nothing about which Service a route is for
    counts: dict[str, int] = {}
    for sv in services:
        for t in set(re.split(r"[^a-z0-9]+", sv.lower())):
            counts[t] = counts.get(t, 0) + 1
    common = {t for t, n in counts.items() if n >= max(3, len(services) // 2)} | {"api", "v1", "v2", "svc"}
    by_tokens = {_tokens(sv, common): sv for sv in services}
    targets = [(r, _route_target(r["uri"])) for r in routes]
    routed = {t for _r, t in targets if t}
    found = []
    for r, t in targets:
        if not t:
            continue
        label = f"route {r['id'] or r['path']!r}" + (f" (Path={r['path']})" if r["path"] else "")
        own = _tokens(r["id"], common) if r["id"] else frozenset()
        meant = by_tokens.get(own)
        # A route whose target matches its own name is consistent even when that Service is not deployed (an optional
        # feature; found 2026-12-12: five admin routes of the second application point at Services it does not run).
        # The fault is a route named for a Service that IS here, whose traffic goes elsewhere.
        if not (own and meant and meant != t and meant not in routed):
            continue
        where = "which is not a Service here" if t not in services else "another Service"
        found.append(f"{name}: gateway {label} sends traffic to {t} ({where}), but Service {meant} matches the "
                     f"route's name and gets no route (gateway misrouted)")
    return found[:3]


def _close(a: str, b: str) -> bool:
    """Edit distance at most 2 (a typo), or one name inside the other (both at least 4 characters)."""
    if min(len(a), len(b)) >= 4 and (a in b or b in a):
        return True
    if abs(len(a) - len(b)) > 2:
        return False
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1] <= 2
