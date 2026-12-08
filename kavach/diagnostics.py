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
from typing import Any, Dict, List, Optional

CONTROL_PLANE = ("kube-scheduler", "kube-controller-manager", "kube-apiserver", "etcd")
NODE_COMPONENTS = ("kube-proxy", "kubelet", "cilium", "calico-node", "kube-flannel", "containerd", "docker")
_ERROR = re.compile(r"\b(error|exception|fail(ed|ure)?|refused|timed? ?out|timeout|panic|fatal|traceback|denied|"
                    r"unavailable|unreachable|cannot|could not)\b|(status|code|http)\W{0,3}5\d\d\b", re.I)


# A line that says it is info or debug is not an error, even if a word in it is "failed" or "error".
_NOT_ERROR = re.compile(r'"(severity|level)"\s*:\s*"(info|debug|trace)"|\blevel=(info|debug|trace)\b|^\S*\s*(INFO|DEBUG|TRACE)\b'
                        r'|\[(info|debug)\]|\t(info|debug)\t', re.I)


def _selects(selector: Dict[str, str], labels: Dict[str, str]) -> bool:
    return bool(selector) and all(labels.get(k) == v for k, v in selector.items())


def service_wiring(services: List[Dict[str, Any]], pods: List[Dict[str, Any]]) -> Dict[str, Any]:
    out, problems = [], []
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
            row["problems"].append("no selector (endpoints are managed by hand)")
        elif not chosen:
            near = sorted({f"{k}={v}" for p in pods for k, v in (p.get("labels") or {}).items()
                           if p["name"].startswith(s["name"]) or v == s["name"]})[:4]
            row["problems"].append(f"selector {sel} matches no pod" + (f"; pods of this app have labels {near}" if near else ""))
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
                elif tp and tp not in names:
                    port["problem"] = f"targetPort name {tp!r} is not a port name of the selected pods ({sorted(names)})"
            elif chosen and not declared:
                port["note"] = "the selected pods declare no ports: the target port cannot be checked from the spec"
            if port.get("problem"):
                row["problems"].append(f"port {sp.get('port')}: {port['problem']}")
            row["ports"].append(port)
        ready = [p for p in chosen if p.get("ready")]
        if chosen and ready and s.get("ready_endpoints") == 0:
            row["problems"].append(f"0 ready endpoints although {len(ready)} selected pods are ready")
        if row["problems"]:
            problems += [f"Service {s['name']}: {p}" for p in row["problems"]]
        out.append(row)
    return {"problems": problems or ["no wiring problem found"], "services": out}


def node_health(nodes: List[Dict[str, Any]], system_pods: List[Dict[str, Any]],
                node_services: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    problems, rows = [], []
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
            row["problems"].append("cordoned (unschedulable): no new pods are placed here")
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
    return {"problems": problems or ["no node problem found"], "control_plane": cp, "nodes": rows}


def resource_usage(pods: List[Dict[str, Any]], near: float = 0.9) -> Dict[str, Any]:
    """pods: {pod, cpu_m, cpu_request_m, cpu_limit_m, mem_mi, mem_limit_mi, latency_ms?, latency_base_ms?,
    errors_per_min?} (any field may be missing)."""
    problems, rows = [], []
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
        if rt is not None and rtb is not None and rt >= 1.5 * max(rtb, 0.01) and rt - rtb >= 0.05:
            flags.append(f"TCP retransmissions {rt:.2f}/s, usually {rtb:.2f}/s")
        if flags:
            row["problems"] = flags
            problems += [f"{p['pod']}: {f}" for f in flags]
        rows.append(row)
    rows.sort(key=lambda r: (-len(r.get("problems", [])), -(r.get("cpu_of_limit") or 0)))
    return {"problems": problems or ["no resource problem found"], "pods": rows[:20]}


def error_summary(logs: Dict[str, str], service_of=None, per_service: int = 3) -> Dict[str, Any]:
    """logs: {pod or service: text}. Error lines per service, counted, with their most common forms."""
    svc = service_of or (lambda pod: re.sub(r"-[a-z0-9]{4,10}-[a-z0-9]{5}$|-[a-z0-9]{5}$", "", pod))
    agg: Dict[str, Dict[str, Any]] = {}
    for pod, text in logs.items():
        lines = str(text or "").splitlines()
        errs = [line for line in lines if _ERROR.search(line) and not _NOT_ERROR.search(line)]
        a = agg.setdefault(svc(pod), {"lines": 0, "error_lines": 0, "forms": Counter(), "exceptions": Counter()})
        a["lines"] += len(lines)
        a["error_lines"] += len(errs)
        for line in errs:
            form = re.sub(r"\d+", "N", re.sub(r"[0-9a-f]{8,}", "H", line.strip()))[:200]
            a["forms"][form] += 1
            a["exceptions"].update(re.findall(r"\b[A-Z][A-Za-z]{2,40}(?:Error|Exception)\b", line))
    rows = []
    for name, a in agg.items():
        if not a["error_lines"]:
            continue
        rows.append({"service": name, "error_lines": a["error_lines"], "of_lines": a["lines"],
                     "exceptions": [e for e, _ in a["exceptions"].most_common(3)],
                     "most_common": [f"x{n} {f}" for f, n in a["forms"].most_common(per_service)]})
    rows.sort(key=lambda r: -r["error_lines"])
    quiet = sorted(n for n, a in agg.items() if not a["error_lines"])
    return {"services_with_errors": rows[:12], "services_without_errors": quiet}
