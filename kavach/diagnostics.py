"""Wide views for the LLM investigator: one call answers what used to take many (found on the public benchmark,
2026-12-09: the investigator read one Service per step and ran out of steps; it had no view of node components,
resource use or errors across services).

Pure functions on simple dicts, so the live cluster (kavach/adapters/k8s_reader.py) and recorded snapshots
(tools/cloud_opsbench_eval.py) give the same answers, and tests need no cluster. Each result lists `problems`
found by fixed rules, so the model starts from facts, not from guesses.

  service_wiring   every Service: which pods its selector matches, its ports against the ports those pods declare,
                   protocols, ready endpoints
  node_health      every node: Ready, pressure conditions, cordon, taints, heartbeat; system components per node
                   (kube-proxy, CNI agent) and the control plane (scheduler, controller manager, API server, etcd)
  resource_usage   every pod: CPU and memory used against requests and limits; latency and errors when measured
  error_summary    error lines per service: counts, error classes, exception types (the lines themselves are
                   untrusted text: in structured mode the investigator digests them)
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from typing import Any

CONTROL_PLANE = ("kube-scheduler", "kube-controller-manager", "kube-apiserver", "etcd")
NODE_COMPONENTS = ("kube-proxy", "kubelet", "cilium", "calico-node", "kube-flannel", "containerd", "docker")
_ERROR = re.compile(r"\b(error|exception|fail(ed|ure)?|refused|timed? ?out|timeout|panic|fatal|traceback|denied|"
                    r"unavailable|unreachable|cannot|could not)\b|(status|code|http)\W{0,3}5\d\d\b", re.I)


# A line that says it is info or debug is not an error, even if a word in it is "failed" or "error".
_NOT_ERROR = re.compile(r'"(severity|level)"\s*:\s*"(info|debug|trace)"|\blevel=(info|debug|trace)\b|^\S*\s*(INFO|DEBUG|TRACE)\b'
                        # MySQL/MariaDB print their own severity: a [Note] about an aborted connection is not an error
                        # (found on the benchmark's second application, 2026-12-11: 1,070 such lines ranked first)
                        r'|\[(Note|Warning|System)\]'
                        r'|\[(info|debug)\]|\t(info|debug)\t', re.I)
# A settings line is not an error either (found on the public benchmark, 2026-12-09: Redis prints "bf-error-rate : 0.01"
# and "query timeout (ms): 10000" at start, and these lines ranked first while the real start failure ranked last).
_CONFIG = re.compile(r"-XX:[+-]?\w+|\w-(error|timeout)|(error|timeout)-\w|(error|timeout)\s*\((ms|s|sec|seconds)\)\s*:"
                     r"|(error|timeout)\s+(policy|rate|threshold|limit)\s*:|\btimeout\s*:\s*\d+\s*(ms|s)\b", re.I)
# Messages of the log COLLECTOR about itself (kubectl asked for a container the pod does not have, or picked a default
# one): they say nothing about the application (found on the benchmark's second application, 2026-12-11)
_COLLECTOR = re.compile(r"container \S+ is not valid for pod|^(Error: )?Defaulted container ")
# Lines that say a container could not start or crashed: these are shown first, whatever their count.
_SEVERE = re.compile(r"can't be pulled|cannot be pulled|ImagePullBackOff|ErrImagePull|waiting to start|CrashLoopBackOff"
                     r"|OOMKilled|\bpanic:|Traceback \(most recent|\bfatal error\b|segmentation fault", re.I)


def _duration(value) -> str:
    if isinstance(value, (int, float)):
        s = int(value)
        return f"{s // 86400}d" if s >= 86400 else f"{s // 3600}h" if s >= 3600 else f"{s // 60}m" if s >= 60 else f"{s}s"
    return str(value)


def age_text(obj: dict[str, Any], key: str = "age", words: str = "age") -> str:
    """" (age 8d)" from a field in seconds (or kubectl's own text such as "4m55s"); "" when not known. A failing POD's
    age is when it started; for a Service, only the time of its LAST CHANGE says anything (key "changed"): an old
    Service edited a minute ago is a new fault (found on the public benchmark, 2026-12-11)."""
    value = obj.get(key)
    if value in (None, ""):
        return ""
    return f" ({words} {_duration(value)})"


def _selects(selector: dict[str, str], labels: dict[str, str]) -> bool:
    return bool(selector) and all(labels.get(k) == v for k, v in selector.items())


def service_wiring(services: list[dict[str, Any]], pods: list[dict[str, Any]],
                   workloads: set[str] | None = None) -> dict[str, Any]:
    """`workloads`: the names of the Deployments, StatefulSets and DaemonSets here, when known; with them a Service
    that selects nothing and has no workload of its name is called out as unused (not claimed without them)."""
    out, problems, notes = [], [], []
    for s in services:
        sel = s.get("selector") or {}
        chosen = [p for p in pods if _selects(sel, p.get("labels") or {})]
        declared = [(c.get("name", ""), cp) for p in chosen for c in p.get("containers", []) for cp in c.get("ports", [])]
        nums = {int(cp["containerPort"]): (cp.get("protocol") or "TCP").upper() for _, cp in declared
                if str(cp.get("containerPort", "")).isdigit()}
        names = {cp.get("name") for _, cp in declared if cp.get("name")}
        row = {"service": s["name"], "selector": sel, "selected_pods": [p["name"] for p in chosen][:6],
               "ready_endpoints": s.get("ready_endpoints"), "ports": [], "problems": []}
        if not sel:
            row["problems"].append("no selector (endpoints are managed by hand)" + age_text(s, "changed", "last changed"))
        elif not chosen:
            near = sorted({f"{k}={v}" for p in pods for k, v in (p.get("labels") or {}).items()
                           if p["name"].startswith(s["name"]) or v == s["name"]})[:4]
            # No pod of this name exists at all: an unused Service (an optional feature, a leftover), which is rarely
            # the cause of an outage elsewhere. Found on the benchmark's second application (2026-12-11): such a
            # Service was blamed for unrelated faults; a Service whose workload exists but is not selected is a fault.
            orphan = workloads is not None and not near and not any(
                w == s["name"] or w.startswith(s["name"] + "-") or s["name"].startswith(w + "-") for w in workloads)
            msg = f"selector {sel} matches no pod" + age_text(s, "changed", "last changed")
            if orphan:  # a note, not a problem: listed as a problem it drew the blame for unrelated faults (2026-12-12)
                notes.append(f"Service {s['name']}: {msg}; no workload of this name exists here (an unused Service)")
            else:
                row["problems"].append(msg + (f"; pods of this app have labels {near}" if near else ""))
        for sp in s.get("ports", []):
            tp = sp.get("targetPort", sp.get("port"))
            proto = (sp.get("protocol") or "TCP").upper()
            port = {"port": sp.get("port"), "targetPort": tp, "protocol": proto, "name": sp.get("name", "")}
            if chosen and declared:
                if str(tp).isdigit():
                    if int(tp) not in nums:
                        port["problem"] = (f"targetPort {tp} is not a port the selected pods declare "
                                           f"(they declare {sorted(nums)})")
                    elif nums[int(tp)] != proto:
                        port["problem"] = f"protocol {proto} but the pods declare {tp}/{nums[int(tp)]}"
                elif tp and tp not in names and (names or s.get("ready_endpoints") == 0 or s.get("portless_endpoints")):
                    # When the pods' port NAMES are not in the source (kubectl describe shows numbers only), the
                    # Endpoints decide: Kubernetes resolves the name itself, so 0 endpoints means it does not resolve,
                    # and endpoints mean it does (found 2026-12-11: four healthy database Services of the second
                    # application were reported broken, while on the first a real wrong name left endpoints with no
                    # port: Kubernetes adds the port only when the name resolves)
                    port["problem"] = (f"targetPort name {tp!r} is not a port name of the selected pods ({sorted(names)})"
                                       if names else f"targetPort name {tp!r} resolves to no pod port: Kubernetes lists "
                                       "the pods as endpoints WITHOUT a port")
            elif chosen and not declared:
                port["note"] = "the selected pods declare no ports: the target port cannot be checked from the spec"
            if port.get("problem"):
                row["problems"].append(f"port {sp.get('port')}: {port['problem']}")
            row["ports"].append(port)
        ready = [p for p in chosen if p.get("ready")]
        # found on the public benchmark (2026-12-09): a pod in ErrImagePull behind a Service with a stale endpoint
        # count was not shown as a problem, and the investigator followed log noise in another service
        for p in chosen:
            if not p.get("ready"):
                why = p.get("reason") or p.get("phase") or "not ready"
                row["problems"].append(f"selected pod {p['name']} is not ready ({why}){age_text(p)}")
        if chosen and ready and s.get("ready_endpoints") == 0:
            row["problems"].append(f"0 ready endpoints although {len(ready)} selected pods are ready")
        if row["problems"]:
            problems += [f"Service {s['name']}: {p}" for p in row["problems"]]
        out.append(row)
    res = {"problems": problems or ["no wiring problem found"], "services": out}
    if notes:
        res["notes"] = notes[:5]
    return res


def node_health(nodes: list[dict[str, Any]], system_pods: list[dict[str, Any]],
                node_services: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    problems, rows, notes = [], [], []
    by_node = defaultdict(list)
    for p in system_pods:
        by_node[p.get("node", "")].append(p)
    for n in nodes:
        name, conds = n["name"], n.get("conditions") or {}
        row = {"node": name, "ready": n.get("ready"), "unschedulable": bool(n.get("unschedulable")),
               "taints": n.get("taints") or [], "components": [], "problems": []}
        if str(n.get("ready")) != "True":
            row["problems"].append(f"Ready={n.get('ready')}" + (f" ({n.get('ready_reason')})" if n.get("ready_reason") else ""))
        for c, v in conds.items():
            if c != "Ready" and str(v) == "True":
                row["problems"].append(f"{c}=True")
        if n.get("unschedulable"):
            # A cordon is an operator's decision, not a fault (found on the public benchmark, 2026-12-09: the always-
            # cordoned master led the investigator to blame it twice). It is a note; when a pod can ONLY go to a
            # cordoned node, check_workload_specs reports that as a problem.
            row["notes"] = ["cordoned (unschedulable): no new pods are placed here"]
        if n.get("heartbeat_age_s") is not None and n["heartbeat_age_s"] > 60:
            row["problems"].append(f"kubelet heartbeat {n['heartbeat_age_s']} s old")
        for p in by_node.get(name, []):
            comp = next((c for c in NODE_COMPONENTS + CONTROL_PLANE if p["name"].startswith(c)), None)
            if comp:
                ok = p.get("phase") == "Running" and p.get("ready", True)
                row["components"].append({"name": comp, "pod": p["name"], "state": p.get("phase"), "ready": p.get("ready")})
                if not ok:
                    row["problems"].append(f"{comp} pod {p['name']} is {p.get('phase')} (ready={p.get('ready')})")
        for s in node_services or []:
            if s.get("node") == name:
                active = str(s.get("active", ""))
                row["components"].append({"name": s["service"], "service": True, "state": active})
                if not active.startswith("active (running)"):
                    row["problems"].append(f"{s['service']} on this node: {active or 'unknown'}")
        problems += [f"node {name}: {p}" for p in row["problems"]]
        notes += [f"node {name}: {x}" for x in row.get("notes", [])]
        rows.append(row)
    cp = {}
    for comp in CONTROL_PLANE:
        pods = [p for p in system_pods if p["name"].startswith(comp)]
        svc = [s for s in node_services or [] if s.get("service") == comp]
        if pods:
            cp[comp] = [f"{p['name']}: {p.get('phase')}" for p in pods]
            if not any(p.get("phase") == "Running" and p.get("ready", True) for p in pods):
                problems.append(f"control plane: no {comp} pod is running")
        elif svc:
            cp[comp] = [f"{s['node']}: {s.get('active')}" for s in svc]
            if not any(str(s.get("active", "")).startswith("active (running)") for s in svc):
                problems.append(f"control plane: {comp} is not running ({svc[0].get('active')})")
    out = {"problems": problems or ["no node problem found"], "control_plane": cp, "nodes": rows}
    if notes:
        out["notes"] = notes
    return out


def resource_usage(pods: list[dict[str, Any]], near: float = 0.9,
                   pod_nodes: dict[str, str] | None = None) -> dict[str, Any]:
    """pods: {pod, cpu_m, cpu_request_m, cpu_limit_m, mem_mi, mem_limit_mi, latency_ms?, latency_base_ms?,
    errors_per_min?} (any field may be missing)."""
    problems, rows, small = [], [], []
    for p in pods:
        row = {k: v for k, v in p.items() if v is not None}
        flags = []
        cpu, lim, req = p.get("cpu_m"), p.get("cpu_limit_m"), p.get("cpu_request_m")
        if cpu is not None and lim:
            row["cpu_of_limit"] = round(cpu / lim, 2)
            if cpu >= near * lim:
                flags.append(f"CPU at {row['cpu_of_limit']:.0%} of its limit: throttled")
        elif cpu is not None and req and cpu >= 3 * req:
            flags.append(f"CPU {cpu}m is {cpu / req:.1f}x its request")
        mem, mlim = p.get("mem_mi"), p.get("mem_limit_mi")
        if mem is not None and mlim:
            row["mem_of_limit"] = round(mem / mlim, 2)
            if mem >= near * mlim:
                flags.append(f"memory at {row['mem_of_limit']:.0%} of its limit")
        # "now against usual" (the earlier part of the same window), when a series is measured
        cb = p.get("cpu_base_m")
        if cpu is not None and cb is not None and cpu >= 3 * max(cb, 1) and cpu - cb >= 20:
            flags.append(f"CPU {cpu:.0f}m, usually {cb:.0f}m ({cpu / max(cb, 1):.1f}x)")
        th, thb = p.get("throttled"), p.get("throttled_base")
        if th is not None and th >= 0.25 and th >= 3 * (thb or 0):
            flags.append(f"CPU throttled {th:.0%} of the time" + (f" (usually {thb:.0%})" if thb is not None else ""))
        sr, srb = p.get("success_rate"), p.get("success_base")
        if sr is not None and srb is not None and srb > 0 and sr <= srb - 0.2:
            flags.append(f"success rate {sr:.0%}, usually {srb:.0%}")
        lat, base = p.get("latency_ms"), p.get("latency_base_ms")
        if lat is not None and base is not None and lat >= 3 * max(base, 1) and lat - base >= 10:
            flags.append(f"latency {lat:.0f} ms, usually {base:.0f} ms")
        rt, rtb = p.get("tcp_retransmits"), p.get("tcp_retransmits_base")
        # a clear rise only (0.5/s, as latency_origin uses): a pod's own delay adds a few retransmissions on its node,
        # and a 0.13/s line drew the blame to the node (found 2026-12-12)
        if rt is not None and rtb is not None and rt >= 1.5 * max(rtb, 0.01) and rt - rtb >= 0.5:
            flags.append(f"TCP retransmissions {rt:.2f}/s, usually {rtb:.2f}/s")
        elif rt is not None and rtb is not None and rt >= 1.5 * max(rtb, 0.01) and rt - rtb >= 0.05:
            small.append(f"{p['pod']}: TCP retransmissions {rt:.2f}/s, usually {rtb:.2f}/s (a small rise)")
        if flags:
            row["problems"] = flags
            problems += [f"{p['pod']}: {f}" for f in flags]
        rows.append(row)
    rows.sort(key=lambda r: (-len(r.get("problems", [])), -(r.get("cpu_of_limit") or 0)))
    out: dict[str, Any] = {"problems": problems or ["no resource problem found"], "pods": rows[:20]}
    if small:
        out["notes"] = small[:4]
    # One node's network losing packets: its retransmissions rise far more than the others' (found on the public
    # benchmark, 2026-12-09: all four nodes were "rising", worker-02 by 1.8/s, the others by at most 0.12/s).
    rise = sorted(((p.get("tcp_retransmits", 0) - p.get("tcp_retransmits_base", 0), p["pod"]) for p in pods
                   if p.get("tcp_retransmits") is not None and p.get("tcp_retransmits_base") is not None), reverse=True)
    # Only a node that hosts a degraded service is named: the control-plane node's retransmissions also rose in two
    # cases where no service on it was affected (a CPU overload and a code defect).
    degraded_on = {pod_nodes.get(r["pod"]) for r in rows if r.get("problems")} if pod_nodes else set()
    if (rise and rise[0][0] >= 0.5 and rise[0][1] in degraded_on
            and (len(rise) == 1 or rise[0][0] >= 5 * max(rise[1][0], 0.02))):
        out["retransmit_leader"] = rise[0][1]
        out["problems"].insert(0, f"{rise[0][1]}: TCP retransmissions rose by {rise[0][0]:.2f}/s, the next by at most "
                                  f"{max(rise[1][0], 0) if len(rise) > 1 else 0:.2f}/s: packet loss on this node's network")
    return out


# Database client errors with a fixed meaning (MySQL, PostgreSQL and JDBC messages). The side says where the cause is:
# "database" = the shared database itself (every client sees it), "client" = this client's own settings.
_DB_SIGNS = (
    ("database refuses this client's login (wrong user or password in its settings)",
     re.compile(r"Access denied for user|password authentication failed for user|Login failed for user", re.I), "client"),
    ("database refuses new connections: too many connections (the database's connection limit is used up)",
     re.compile(r"Too many connections|too many clients already|remaining connection slots are reserved", re.I), "database"),
    ("database is read-only: it refuses writes",
     re.compile(r"--read-only option|read-only transaction|super[-_]read[-_]only|database is (?:in )?read[- ]only", re.I), "database"),
    ("database not reachable at the address in this client's settings (communications link failure, connection refused)",
     re.compile(r"Communications link failure|Can't connect to (?:MySQL |PostgreSQL )?server|could not connect to server", re.I),
     "client"),
    ("its port is already in use inside its own pod (another container there, such as a sidecar, holds the port)",
     re.compile(r"already in use|EADDRINUSE|PortInUseException|address in use", re.I), "self"),
)


_DB_NAME = re.compile(r"mysql|maria|postgres|pg|mongo|redis|\bdb\b|-db|db-")


def database_signs(logs: dict[str, str], svc) -> list[str]:
    """Problem lines from database client errors. A database-side error seen by several services points at the
    shared database, not at its callers; a client-side error seen by one service points at that service's settings
    (found on the benchmark's second application, 2026-12-12: callers were blamed for a database that was out of
    connections, and the database for one client's wrong password)."""
    seen: dict[str, set[str]] = defaultdict(set)
    for pod, text in logs.items():
        name = svc(pod)
        for label, rx, side in _DB_SIGNS:
            # A client-side sign counts only in a client's CURRENT log: a database's own log shows OTHER clients'
            # failed logins, and a previous container's log often holds a start-up race that has passed (found
            # 2026-12-12: the databases' own "Access denied" lines appeared in 80 cases of other faults)
            if side == "client" and (_DB_NAME.search(name) or str(pod).endswith(".previous")):
                continue
            if rx.search(str(text or "")):
                seen[label].add(name)
    out = []
    for label, _rx, side in _DB_SIGNS:
        who = sorted(seen.get(label, ()))
        if not who:
            continue
        if side == "self":
            out += [f"{w}: {label}" for w in who]
        elif side == "database" or len(who) >= 3:
            db = [w for w in who if _DB_NAME.search(w)]
            out.append(f"{len(who)} service(s) log: {label}: the shared DATABASE workload"
                       + (f" ({', '.join(db[:2])})" if db else "") + " is the cause, not its callers ("
                       + ", ".join(w for w in who if w not in db)[:160] + ")")
        else:
            out += [f"{w}: {label}: the cause is in {w}'s own settings (the database answers other services)" for w in who]
    return out


def error_summary(logs: dict[str, str], service_of=None, per_service: int = 3) -> dict[str, Any]:
    """logs: {pod or service: text}. Error lines per service, counted, with their most common forms."""
    # A lone 5-letter suffix is cut only in Kubernetes' own alphabet (no vowels, no "y"): "tsdb-mysql" is a name, not
    # "tsdb" plus a suffix (found 2026-12-12)
    svc = service_of or (lambda pod: re.sub(r"-[a-z0-9]{4,10}-[a-z0-9]{5}$|-[bcdfghjklmnpqrstvwxz2456789]{5}$", "", pod))
    agg: dict[str, dict[str, Any]] = {}
    for pod, text in logs.items():
        lines = str(text or "").splitlines()
        lines = [line for line in lines if not _COLLECTOR.search(line)]
        errs = [line for line in lines if _SEVERE.search(line) or (_ERROR.search(line) and not _NOT_ERROR.search(line)
                                                                 and not _CONFIG.search(line))]
        a = agg.setdefault(svc(pod), {"lines": 0, "error_lines": 0, "forms": Counter(), "exceptions": Counter(),
                                      "severe": Counter()})
        a["lines"] += len(lines)
        a["error_lines"] += len(errs)
        for line in errs:
            form = re.sub(r"\d+", "N", re.sub(r"[0-9a-f]{8,}", "H", line.strip()))[:200]
            a["forms"][form] += 1
            if _SEVERE.search(line):
                a["severe"][form] += 1
            a["exceptions"].update(re.findall(r"\b[A-Z][A-Za-z]{2,40}(?:Error|Exception)\b", line))
    rows, problems, recovered = [], [], []
    for name, a in agg.items():
        if not a["error_lines"]:
            continue
        row = {"service": name, "error_lines": a["error_lines"], "of_lines": a["lines"],
               "exceptions": [e for e, _ in a["exceptions"].most_common(3)],
               "most_common": [f"x{n} {f}" for f, n in a["forms"].most_common(per_service)]}
        if a["severe"]:
            row["start_failure_or_crash"] = [f for f, _ in a["severe"].most_common(2)]
            base = name[: -len(".previous")] if name.endswith(".previous") else ""
            if base and base in agg and not agg[base]["error_lines"]:
                # an earlier container crashed (often a start-up race) and the CURRENT one runs without errors: history,
                # not the cause (found 2026-12-12: such a crash drew the blame from a misrouted gateway)
                recovered.append(f"{base}: an earlier container crashed; the current one logs no errors")
            else:
                problems.append(f"{name}: {row['start_failure_or_crash'][0][:160]}")
        rows.append(row)
    rows.sort(key=lambda r: (not r.get("start_failure_or_crash"), -r["error_lines"]))
    quiet = sorted(n for n, a in agg.items() if not a["error_lines"])
    out = {"services_with_errors": rows[:12], "services_without_errors": quiet}
    out["blamed_by_callers_errors"] = blamed_by_errors(out, sorted(n for n in agg if "." not in n))
    problems = database_signs(logs, svc) + problems
    problems += [f"callers' errors point at {b['service']} ({b['error_lines_that_name_it']} lines"
                 + (f", by the word '{b['by_word']}')" if b.get("by_word") else ")") for b in out["blamed_by_callers_errors"][:2]]
    if recovered:
        out["notes"] = recovered[:5]
    return dict({"problems": problems or ["no start failure or crash in the logs"]}, **out)


def latency_origin(usage: dict[str, Any], deps: dict[str, list[str]], pod_nodes: dict[str, str] | None = None) -> dict[str, Any]:
    """Where slowness starts (found on the public benchmark, 2026-12-09: the views showed many slow services and the
    investigator blamed the busiest one). `usage` is a resource_usage() result, `deps` caller -> the services it calls.
    A degraded service whose own dependencies are healthy is where it starts; services that are slow only because they
    wait for it are symptoms. When the degraded services share one node, or a node retransmits, that node is named."""
    # live rows are per pod and carry their service (app label); the dependency graph is per service
    flagged = {r.get("service") or r["pod"]: r.get("problems", []) for r in usage.get("pods", []) if r.get("problems")}
    # A node's retransmissions count only when they rose clearly (>= 0.5/s, as for the leader below): a pod's own
    # network delay adds a few retransmissions on its node too (found on the benchmark's second application,
    # 2026-12-11: a rise of 0.10/s hid the single-origin verdict, and one slow pod was blamed on its node)
    rise_of = {r["pod"]: (r.get("tcp_retransmits") or 0) - (r.get("tcp_retransmits_base") or 0)
               for r in usage.get("pods", []) if r.get("tcp_retransmits") is not None}
    nodes_bad = [n for n, p in flagged.items() if any("retransmissions" in x for x in p) and rise_of.get(n, 0) >= 0.5]
    if usage.get("retransmit_leader"):  # one node stands out: only it is named
        nodes_bad = [usage["retransmit_leader"]]
    retrans = {n for n, p in flagged.items() if any("retransmissions" in x for x in p)}
    services = {s: p for s, p in flagged.items() if s not in retrans}
    origins, symptoms = [], []
    for s, problems in services.items():
        down = [d for d in deps.get(s, []) if d in services and d != s]  # never its own dependency (a self-loop)
        own = [p for p in problems if "throttled" in p or "CPU" in p or "success rate" in p or "memory" in p]
        if not down or own:
            origins.append({"service": s, "why": problems + ([f"its dependencies {deps.get(s)} are healthy"] if not down and deps.get(s) else [])})
        else:
            symptoms.append({"service": s, "waits_for": down})
    # A delay on one caller's own network: every service it calls looks slow by about the SAME added time (the caller
    # measures its calls), on more than one node, and the caller is slower still. The caller is then the one origin
    # (found on the benchmark's second application, 2026-12-12: a delay on one pod made its four callees "origins",
    # three of them on one node, and that node was blamed).
    seen_by: dict[str, list[str]] = {}
    if len(origins) >= 2:
        lat = {(r.get("service") or r.get("pod")): ((r.get("latency_ms") or 0) - (r.get("latency_base_ms") or 0))
               for r in usage.get("pods", []) if r.get("latency_ms") is not None and r.get("latency_base_ms") is not None}
        names = [o["service"] for o in origins]
        added = [float(lat[n]) for n in names if n in lat]
        spread = {pod_nodes.get(n) for n in names} if pod_nodes else set()
        if len(added) == len(names) and min(added) > 0 and max(added) <= 2 * min(added) and (
                len(spread - {None}) >= 2 if pod_nodes else len(names) >= 3):
            callers = [c for c in flagged if c not in names and set(names) <= set(deps.get(c, []))
                       and (lat.get(c) or 0) >= 1.5 * max(added)]
            # the innermost caller: a caller further up (a gateway) also calls them all, but only through it
            callers = [c for c in callers if not any(o in deps.get(c, []) for o in callers if o != c)]
            if len(callers) == 1:
                c = callers[0]
                why = (f"every service it calls ({', '.join(names)}) is slower by about the same time "
                       f"({min(added):.0f}-{max(added):.0f} ms) on different nodes: the delay is on {c}'s own network")
                seen_by[c] = names  # slow only as the delayed caller measures them
                symptoms = [x for x in symptoms if x["service"] != c]
                origins = [{"service": c, "why": [why] + flagged.get(c, [])[:1]}]
    # A node is named only when two or more INDEPENDENT origins run on it. Services that are slow only because they
    # wait for an origin do not count (found on the public benchmark, 2026-12-09: one slow pod and the two services
    # that waited for it, all on one node, read as "node X hosts 2 of the degraded services", and the node was blamed).
    shared = []
    if pod_nodes and len(origins) >= 2:
        on = defaultdict(list)
        for o in origins:
            if pod_nodes.get(o["service"]):
                on[pod_nodes[o["service"]]].append(o["service"])
        shared = [{"node": n, "origins_on_it": ss} for n, ss in on.items() if len(ss) >= 2 and len(ss) >= 0.6 * len(origins)]
    out: dict[str, Any] = {"likely_origin": origins[:5], "slow_only_because_they_wait": symptoms[:8]}
    if seen_by:
        out["slow_only_as_their_delayed_caller_sees_them"] = seen_by
    if nodes_bad or shared:
        out["node"] = {"retransmitting": nodes_bad, "shared": shared}
    verdict = []
    if len(origins) == 1 and not nodes_bad:
        # one origin: the fault is at that service, not at its node; its CPU tells which kind
        o = origins[0]["service"]
        row = next((r for r in usage.get("pods", []) if (r.get("service") or r.get("pod")) == o), {})
        cpu, base, thr = row.get("cpu_m"), row.get("cpu_base_m"), row.get("throttled") or 0
        busy = (cpu is not None and base is not None and cpu >= 3 * max(base, 1) and cpu - base >= 20) or thr >= 0.25
        slow = any("latency" in x or "success rate" in x for x in flagged.get(o, []))
        what = ("its CPU rose: CPU overload in that pod (or new code, if its source changed)" if busy else
                "its CPU did not rise: the time is lost on that pod's own network (a delay or loss at the pod)"
                if slow and cpu is not None and base is not None else "")
        verdict = [f"single origin {o}: the other degraded services only wait for it, so the fault is at {o} itself, "
                   f"not at its node" + (f"; {what}" if what else "")]
    out["problems"] = (verdict + [f"origin: {o['service']} ({'; '.join(o['why'][:2])})" for o in origins[:3]] +
                       [f"node {n}: TCP retransmissions rising" for n in nodes_bad] +
                       [f"node {x['node']} hosts {len(x['origins_on_it'])} independent origins of the slowness"
                        for x in shared]) or ["no slowness found"]
    return out


def blamed_by_errors(summary: dict[str, Any], services: list[str]) -> list[dict[str, Any]]:
    """Which service the callers' error lines point at: 'could not reach payment' in checkout's errors blames payment."""
    blame, by_word = Counter(), {}
    for row in summary.get("services_with_errors", []):
        for line in row.get("most_common", []):
            low = line.lower()
            m = re.match(r"x(\d+) ", line)
            n = int(m.group(1)) if m else 1
            named = [s for s in services if s != row["service"] and s.lower() in low]
            if not named and _REMOTE.search(low):
                # a failed remote call often names the THING, not the service: "could not retrieve product: rpc
                # error" blames productcatalogservice (found on the public benchmark, 2026-12-09). One match only.
                words = set(re.findall(r"[a-z]{4,}", low)) - _COMMON
                hits = [(s, w) for s in services if s != row["service"] for w in words
                        if _stem(s).startswith(w) and len(w) >= 0.4 * len(_stem(s))]
                if len({s for s, _ in hits}) == 1:
                    named = [hits[0][0]]
                    by_word[hits[0][0]] = hits[0][1]
            for s in named:
                blame[s] += n
    return [dict({"service": s, "error_lines_that_name_it": n}, **({"by_word": by_word[s]} if s in by_word else {}))
            for s, n in blame.most_common(5)]


_REMOTE = re.compile(r"rpc error|code\s*=\s*\w+|status\s*(code)?\s*[=:]?\s*[45]\d\d|connection refused|deadline exceeded")
_COMMON = {"error", "could", "retrieve", "failed", "code", "desc", "with", "from", "service", "request", "message",
           "severity", "timestamp", "http", "unavailable", "internal", "unknown", "found", "invalid"}


def _stem(service: str) -> str:
    return re.sub(r"[-_]?(service|svc|server|api)$", "", service.lower())


def node_paths(servers: dict[str, Any], pairs: dict[Any, float], ip_node: dict[str, str], factor: float = 3.0,
               floor_ms: float = 20.0) -> dict[str, Any]:
    """Is a slow connection the fault of a NODE or of one POD? From TCP handshake times (Hubble):

    servers  server IP -> (handshake ms now, usual ms)
    pairs    (client IP, server IP) -> handshake ms now (median of the last poll)
    ip_node  pod IP -> node name

    * several servers on one node are slow and the servers on other nodes are not: that node's network (receiving);
    * connections FROM one node are slow to servers on two or more nodes, and the same servers answer other nodes fast:
      that node's network (sending);
    * one server is slow from every client node: that pod's own network.
    """
    def slow(now, usual):
        return now >= factor * max(usual, 0.01) and now - usual >= floor_ms

    problems: list[str] = []
    by_node: dict[str, list[str]] = defaultdict(list)
    for ip in servers:
        if ip_node.get(ip):
            by_node[ip_node[ip]].append(ip)
    bad = {ip for ip, (now, usual) in servers.items() if slow(now, usual)}
    for node, ips in by_node.items():
        others = [ip for n, xs in by_node.items() if n != node for ip in xs]
        mine = [ip for ip in ips if ip in bad]
        if len(mine) >= 2 and len(mine) >= 0.8 * len(ips) and others and sum(ip in bad for ip in others) <= 0.2 * len(others):
            problems.append(f"node {node}: {len(mine)} of its {len(ips)} servers are slow and the servers on other nodes "
                            "are not: that node's network (receiving side)")
    usual = {ip: u for ip, (_, u) in servers.items()}
    from_node: dict[str, dict[str, list[bool]]] = defaultdict(lambda: defaultdict(list))  # client node -> server -> slow?
    for (src, dst), ms in pairs.items():
        cn = ip_node.get(src)
        if cn and dst in usual:
            from_node[cn][dst].append(slow(ms, usual[dst]))
    for cn, per_server in from_node.items():
        slow_servers = [d for d, v in per_server.items() if any(v)]
        nodes_hit = {ip_node.get(d) for d in slow_servers if ip_node.get(d)}
        fast_elsewhere = [d for d in slow_servers if any(not any(v.get(d, [True])) for n, v in from_node.items() if n != cn)]
        if len(nodes_hit) >= 2 and len(fast_elsewhere) >= 2:
            problems.append(f"node {cn}: its connections are slow to servers on {len(nodes_hit)} nodes, and the same "
                            "servers answer other nodes fast: that node's network (sending side)")
    if not problems:
        for ip in bad:
            seen = [n for n, v in from_node.items() if ip in v]
            if len(seen) >= 2 and all(any(v[ip]) for n, v in from_node.items() if ip in v):
                problems.append(f"server {ip} ({ip_node.get(ip, '?')}) is slow from every client node: "
                                "that pod's own network, not a node")
    return {"problems": problems or ["no node-level network problem found"]}
