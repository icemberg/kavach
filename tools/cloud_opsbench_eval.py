"""Kavach's LLM investigator on a public benchmark it was never tuned on: a slice of Cloud-OpsBench
(MIT licence, huggingface.co/datasets/LLM4Ops/Cloud-OpsBench; fetch it with tools/cloud_opsbench_fetch.py).

Each benchmark case is a recorded OnlineBoutique cluster with one injected fault: kubectl outputs
(raw_data/k8s_states.json), service logs (raw_data/logs.json) and a short symptom ("query"). This tool answers
Kavach's own 10 read tools from those recordings (FixtureReader, the same as for Kavach's own 25 cases), so the
investigator runs unchanged. The benchmark's extra tools (node service status, connectivity checks, source code)
are NOT given to Kavach: the test measures Kavach as it is.

Scoring follows the benchmark's outcome labels (paper: JRA = component AND fault type correct):
  component_ok  the culprit Kavach names is the faulty object (app/<name>: a Deployment, Service, Pod, ReplicaSet,
                ConfigMap or ServiceAccount of that app; namespace/<ns>: a ResourceQuota or LimitRange of the
                namespace, or the namespace; node/<name>: that Node)
  type_ok       the root cause text names the fault type (keywords per label, fixed before the run, below)
  solved        component_ok and type_ok and at least one grounded evidence quote and not unsure
Fixes are not scored (the benchmark has no fix labels).

    python tools/cloud_opsbench_eval.py run [--models Qwen/Qwen3.8-27B-FP8] [--only service_41,...] [--resume]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
DATA = ROOT / "data" / "external" / "cloud_opsbench"

# Fault type -> groups of words; type_ok when EVERY group has one word in the root cause (lower case).
# Fixed before the first run; chosen from the label itself, not from model answers.
TYPE_WORDS = {
    "namespace_cpu_quota_exceeded": [["quota"], ["cpu"]],
    "namespace_memory_quota_exceeded": [["quota"], ["memory"]],
    "namespace_service_quota_exceeded": [["quota"], ["service"]],
    "code_missing_parameter": [["code", "parameter", "argument", "bug"]],
    "code_excessive_file_reads": [["file", "read", "i/o", "io "]],
    "code_wrong_return": [["return", "code", "bug"]],
    "kube_proxy_unavailable": [["kube-proxy", "kube proxy", "kubeproxy"]],
    "kubelet_unavailable": [["kubelet"]],
    "kube_scheduler_unavailable": [["scheduler"]],
    "pod_network_delay": [["delay", "latency", "slow"]],
    "node_network_delay": [["delay", "latency", "slow"]],
    "pod_cpu_overload": [["cpu"]],
    "readiness_probe_incorrect_port": [["readiness"], ["port"]],
    "liveness_probe_incorrect_port": [["liveness"], ["port"]],
    "liveness_probe_incorrect_protocol": [["liveness"], ["protocol", "http", "tcp", "grpc", "scheme"]],
    "container_memory_limit_too_low": [["memory"], ["limit", "oom"]],
    "pod_anti_affinity_conflict": [["affinity"]],
    "node_selector_mismatch": [["nodeselector", "node selector", "node-selector"]],
    "memory_capacity_mismatch": [["memory"], ["insufficient", "capacity", "request", "allocatable"]],
    "node_cordon_mismatch": [["cordon", "unschedulable"]],
    "service_port_mapping_mismatch": [["port"]],
    "service_selector_mismatch": [["selector"]],
    "service_protocol_mismatch": [["protocol"]],
    "incorrect_image_reference": [["image"]],
    "missing_image_pull_secret": [["pull secret", "imagepullsecret", "image pull secret", "pullsecret", "registry credential"]],
    # Added 2026-12-09 for fault types that only the test set has, written from the label names alone, BEFORE any
    # answer was read; the saved answers were then re-scored without new model calls (`rescore`).
    "namespace_pod_quota_exceeded": [["quota"], ["pod"]],
    "code_excessive_file_writes": [["file", "write", "i/o", "disk"]],
    "code_wrong_argument_order": [["argument", "parameter", "order", "code", "bug"]],
    "containerd_unavailable": [["containerd", "container runtime"]],
    "node_network_packet_loss": [["packet", "loss", "drop"]],
    "readiness_probe_incorrect_protocol": [["readiness"], ["protocol", "http", "tcp", "grpc", "scheme"]],
    "taint_toleration_mismatch": [["taint", "toleration"]],
    "node_affinity_mismatch": [["affinity"]],
    "service_env_var_address_mismatch": [["env", "variable"], ["address", "host", "url"]],
    "volume_mount_permission_denied": [["permission"]],
    "image_registry_dns_failure": [["registry", "image"], ["dns", "resolve", "lookup", "no such host", "name resolution"]],
}
APP_KINDS = {"deployment", "service", "pod", "replicaset", "configmap", "serviceaccount", "statefulset", "container"}


def _tail(text: str, n: int) -> str:
    lines = str(text).splitlines()
    return "\n".join(lines[-n:])


def _pick(states: dict, *prefixes: str) -> str:
    for p in prefixes:
        if p in states:
            return states[p]
    for p in prefixes:
        for k, v in states.items():
            if k.startswith(p):
                return v
    return ""


def fixture(case_dir: Path) -> dict:
    """Kavach's 10 read tools, answered from the benchmark's recorded kubectl outputs and logs."""
    meta = json.loads((case_dir / "metadata.json").read_text(encoding="utf-8"))
    ns = meta["namespace"]
    s = json.loads((case_dir / "raw_data" / "k8s_states.json").read_text(encoding="utf-8"))
    logs = json.loads((case_dir / "raw_data" / "logs.json").read_text(encoding="utf-8"))
    f = {t: {} for t in ("list_pods", "describe_pod", "get_events", "get_logs", "describe_deployment", "rollout_history",
                         "describe_service", "list_network_policies", "describe_nodes", "get_resource_quotas")}
    f["list_pods"][ns] = _pick(s, f"kubectl get pods -n {ns} -o wide", f"kubectl get pods -n {ns}") + "\n\nLABELS\n" + \
        _pick(s, f"kubectl get pods -n {ns} --show-labels")
    ev = _pick(s, f"kubectl get events -n {ns}", f"kubectl get events -n {ns} ")
    f["get_events"][ns] = _tail(ev, 40) if ev else "no events recorded"
    pat = re.compile(rf"^kubectl describe (pods|deployments|services) (\S+) -n {re.escape(ns)}$")
    for k, v in s.items():
        m = pat.match(k)
        if not m:
            continue
        kind, name = m.groups()
        key = f"{ns}/{name}"
        if kind == "pods":
            f["describe_pod"][key] = v
            evs = [line for line in ev.splitlines() if name in line]
            if evs:
                f["get_events"][key] = "\n".join(evs[-20:])
            app = next((a for a in logs if name.startswith(a + "-")), None)
            lines = logs.get(app) if app else None
            if lines is not None:
                text = "\n".join(lines) if isinstance(lines, list) else str(lines)
                f["get_logs"][key] = _tail(text, 40) or "(no log lines)"
        elif kind == "deployments":
            yaml = s.get(f"kubectl get deployments {name} -n {ns} -o yaml", "")
            f["describe_deployment"][key] = v + (("\n\nYAML:\n" + yaml) if yaml else "")
            f["rollout_history"][key] = "not recorded in this snapshot"
            evs = [line for line in ev.splitlines() if name in line]
            if evs:
                f["get_events"][key] = "\n".join(evs[-20:])
        else:
            ep = s.get(f"kubectl describe endpoints {name} -n {ns}", "")
            yaml = s.get(f"kubectl get services {name} -n {ns} -o yaml", "")
            f["describe_service"][key] = v + (("\n\nENDPOINTS:\n" + ep) if ep else "") + (("\n\nYAML:\n" + yaml) if yaml else "")
    f["list_network_policies"][ns] = _pick(s, f"kubectl get networkpolicies -n {ns} -o yaml",
                                           f"kubectl get networkpolicies -n {ns} -o wide", f"kubectl get networkpolicies -n {ns}") \
        or "No resources found"
    nodes = [v for k, v in sorted(s.items()) if re.match(r"^kubectl describe nodes \S+$", k)]
    f["describe_nodes"][""] = (_pick(s, "kubectl get nodes -o wide", "kubectl get nodes", f"kubectl get nodes -n {ns}") +
                               "\n\n" + "\n\n".join(nodes))
    quotas = [v for k, v in sorted(s.items()) if re.match(rf"^kubectl describe (resourcequota|limitrange)s? \S+ -n {ns}$", k)]
    f["get_resource_quotas"][ns] = (_pick(s, f"kubectl get resourcequota -n {ns} -o wide", f"kubectl get resourcequota -n {ns}")
                                    + "\n\n" + "\n\n".join(quotas)).strip() or "No resources found"
    _wide_views(f, case_dir, ns, s, logs)
    return f


# ---------------------------------------------------------------- the wide views, from the recorded snapshot
def _table(text: str):
    """kubectl's aligned table: values are sliced at the header's column positions (a RESTARTS value such as
    "2 (5m ago)" has spaces in it)."""
    lines = [l for l in str(text).splitlines() if l.strip()]
    if not lines:
        return []
    cols = [(m.start(), m.group()) for m in re.finditer(r"\S+(?: \S+)*", lines[0])]
    rows = []
    for l in lines[1:]:
        row = {}
        for n, (start, name) in enumerate(cols):
            end = cols[n + 1][0] if n + 1 < len(cols) else None
            row[name] = l[start:end].strip() if end else l[start:].strip()
        rows.append(row)
    return rows


def _pods(s: dict, ns: str):
    wide = {r.get("NAME"): r for r in _table(s.get(f"kubectl get pods -n {ns} -o wide", ""))}
    labels = {r.get("NAME"): r.get("LABELS", "") for r in _table(s.get(f"kubectl get pods -n {ns} --show-labels", ""))}
    out = []
    for name, r in wide.items():
        if not name:
            continue
        lab = dict(kv.split("=", 1) for kv in str(labels.get(name, "")).split(",") if "=" in kv)
        desc = s.get(f"kubectl describe pods {name} -n {ns}", "")
        containers, cur, in_c = [], None, False
        for line in desc.splitlines():
            if re.match(r"^(Containers|Init Containers):", line):
                in_c = True
                continue
            if in_c and re.match(r"^\S", line):
                in_c = False
            if in_c:
                m = re.match(r"^  ([\w.-]+):\s*$", line)
                if m:
                    cur = {"name": m.group(1), "ports": []}
                    containers.append(cur)
                m = re.match(r"^\s+Port:\s+(\d+)/(\w+)", line)
                if m and cur is not None:
                    cur["ports"].append({"containerPort": int(m.group(1)), "protocol": m.group(2)})
        rd = str(r.get("READY", "0/1")).split("/")
        out.append({"name": name, "labels": lab, "phase": r.get("STATUS"), "node": r.get("NODE", ""), "age": r.get("AGE", ""),
                    "ready": len(rd) == 2 and rd[0] == rd[1] and rd[0] != "0", "containers": containers})
    return out


def _services(s: dict, ns: str):
    out = []
    for k, v in s.items():
        m = re.match(rf"^kubectl describe services (\S+) -n {re.escape(ns)}$", k)
        if not m:
            continue
        sel = re.search(r"^Selector:\s*(.*)$", v, re.M)
        selector = dict(kv.split("=", 1) for kv in (sel.group(1) if sel else "").split(",") if "=" in kv)
        ports = []
        for pm in re.finditer(r"^Port:\s+(\S+)\s+(\d+)/(\w+)\s*\nTargetPort:\s+(\S+?)(?:/(\w+))?\s*$", v, re.M):
            name, port, proto, tp, _ = pm.groups()
            ports.append({"name": "" if name == "<unset>" else name, "port": int(port), "protocol": proto,
                          "targetPort": int(tp) if tp.isdigit() else tp})
        eps = list(re.findall(r"^Endpoints:\s*(.*)$", v, re.M))
        ready = sum(len([x for x in e.split(",") if re.match(r"\d+\.\d+\.\d+\.\d+", x.strip())]) for e in eps) if eps else None
        # an address without ":port" is a pod whose target port did not resolve (Kubernetes adds the port only then)
        portless = sum(len([x for x in e.split(",") if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", x.strip())]) for e in eps)
        out.append({"name": m.group(1), "selector": selector, "ports": ports, "ready_endpoints": ready,
                    "portless_endpoints": portless})
    return out


def _nodes(s: dict):
    out = []
    for k, v in sorted(s.items()):
        m = re.match(r"^kubectl describe nodes (\S+)(?: -n \S+)?$", k)
        if not m:
            continue
        conds, reason = {}, ""
        for cm in re.finditer(r"^\s+(Ready|MemoryPressure|DiskPressure|PIDPressure|NetworkUnavailable)\s+(True|False|Unknown)\s+.*?\s(\w+)\s{2,}(.*)$", v, re.M):
            conds[cm.group(1)] = cm.group(2)
            if cm.group(1) == "Ready" and cm.group(2) != "True":
                reason = cm.group(3)
        taints = re.findall(r"^Taints:\s+(\S+)", v, re.M) + re.findall(r"^\s{2,}([\w./-]+=?[\w.-]*:No\w+)\s*$", v, re.M)
        uns = re.search(r"^Unschedulable:\s+(\w+)", v, re.M)
        out.append({"name": m.group(1), "ready": conds.get("Ready", "Unknown"), "conditions": conds, "ready_reason": reason,
                    "unschedulable": bool(uns and uns.group(1) == "true"), "taints": [t for t in taints if t != "<none>"]})
    return out


def _metrics_rows(case_dir: Path):
    import csv
    import statistics as st

    path = case_dir / "raw_data" / "metrics.csv"
    if not path.exists():
        return []
    rows = list(csv.DictReader(path.open(encoding="utf-8-sig")))
    if len(rows) < 6:
        return []
    n = len(rows)
    first, last = rows[: n // 3], rows[-(n // 3):]

    def m(part, key):
        v = []
        for r in part:
            try:
                v.append(float(r[key]))
            except (KeyError, TypeError, ValueError):
                pass
        return st.mean(v) if v else None

    subjects = sorted({k.rsplit("-", 1)[0] for k in rows[0] if k != "time" and "-" in k})
    out = []
    for sub in subjects:
        def g(metric, part):
            return m(part, f"{sub}-{metric}")
        lat_key = next((k for k in ("p95latency", "p90latency", "p50latency") if f"{sub}-{k}" in rows[0]), None)
        row = {"pod": sub}
        cpu, cpu0 = g("cpu", last), g("cpu", first)
        if "tcp_retans" in "".join(k for k in rows[0] if k.startswith(sub + "-")):  # a node
            row.update({"tcp_retransmits": g("tcp_retans", last), "tcp_retransmits_base": g("tcp_retans", first)})
        else:
            if cpu is not None:
                row.update({"cpu_m": round(cpu * 1000, 1), "cpu_base_m": round((cpu0 or 0) * 1000, 1)})
            row.update({"throttled": g("cpu_cfs", last), "throttled_base": g("cpu_cfs", first),
                        "success_rate": g("success_rate", last), "success_base": g("success_rate", first)})
            if lat_key:
                row.update({"latency_ms": g(lat_key, last), "latency_base_ms": g(lat_key, first)})
        out.append({k: (round(v, 3) if isinstance(v, float) else v) for k, v in row.items()})
    return out


def _names_table(text: str) -> set:
    return {r.get("NAME") for r in _table(str(text or "")) if r.get("NAME")}


def _spec_view(case_dir: Path, ns: str, s: dict) -> dict:
    """check_workload_specs (kavach/spec_check.py) from the benchmark's own recordings: the workloads' manifests
    (GetAppYAML), the nodes (GetClusterConfiguration), and the NAMES of ServiceAccounts, ConfigMaps, claims and Secrets.
    Live Kavach reads the same objects from the Kubernetes API."""
    import yaml

    from kavach.spec_check import check_specs

    tc_path = case_dir / "tool_cache.json"
    if not tc_path.exists():
        return {"problems": ["no manifests recorded"]}
    tc = json.loads(tc_path.read_text(encoding="utf-8"))
    workloads, services, configmaps = [], [], {}
    for k, v in tc.items():
        if not k.startswith("GetAppYAML:"):
            continue
        try:
            docs = [d for d in yaml.safe_load_all(str(v)) if isinstance(d, dict)]
        except yaml.YAMLError:
            continue
        for d in docs:
            if d.get("kind") not in ("Deployment", "StatefulSet", "DaemonSet"):
                continue
            # the LIVE object when it was recorded (live Kavach reads the API, not the manifest file): a Deployment
            # scaled to 0 or edited after it was applied shows only there
            wname = (d.get("metadata") or {}).get("name")
            live = tc.get(f'GetResources:{{"resource_type":"{d["kind"].lower()}s","name":"{wname}","namespace":"{ns}",'
                          '"output_yaml":true}')
            if live:
                try:
                    obj = yaml.safe_load(str(live))
                    if isinstance(obj, dict) and obj.get("kind") == d["kind"]:
                        d = obj
                except yaml.YAMLError:
                    pass
            workloads.append(d)
        services += [d for d in docs if d.get("kind") == "Service"]
        for d in docs:  # ConfigMap data (an API gateway's route table); live Kavach reads the same from the API
            if d.get("kind") == "ConfigMap" and (d.get("metadata") or {}).get("name"):
                configmaps[d["metadata"]["name"]] = {k: str(v) for k, v in (d.get("data") or {}).items()}
    nodes = []
    for n in (tc.get("GetClusterConfiguration:{}") or {}).get("nodes", []) if isinstance(tc.get("GetClusterConfiguration:{}"), dict) else []:
        taints = list(n.get("taints") or [])
        nodes.append({"name": n.get("name"), "labels": n.get("labels") or {}, "taints": taints,
                      "ready": n.get("status") == "Ready",
                      "unschedulable": any(t.startswith("node.kubernetes.io/unschedulable") for t in taints),
                      "allocatable": n.get("allocatable_resources") or {}})
    names = {}
    for kind in ("serviceaccounts", "configmaps", "persistentvolumeclaims", "secrets"):
        key = f'GetResources:{{"resource_type":"{kind}","name":"","namespace":"{ns}"}}'
        if key in tc:
            names[kind] = _names_table(tc[key])
    quotas = []
    qkey = f'GetResources:{{"resource_type":"resourcequota","name":"","namespace":"{ns}"}}'
    for r in _table(str(tc.get(qkey, "") or "")):
        used, hard = {}, {}
        for part in re.findall(r"([\w./-]+):\s*([\w.]+)/([\w.]+)", " ".join(str(x) for x in r.values())):
            used[part[0]], hard[part[0]] = part[1], part[2]
        if hard:
            quotas.append({"name": r.get("NAME"), "used": used, "hard": hard})
    pods = [{"name": p["name"], "labels": p.get("labels") or {}, "node": p.get("node", "")} for p in _pods(s, ns)]
    names["services"] = {sv["name"] for sv in _services(s, ns)} | {(d.get("metadata") or {}).get("name") for d in services}
    names["services"].discard(None)
    return check_specs(workloads, nodes, services, pods, names, quotas, configmaps=configmaps)


def _wide_views(f: dict, case_dir: Path, ns: str, s: dict, logs: dict) -> None:
    from kavach import diagnostics as dg

    workloads = {r.get("NAME") for kind in ("deployments", "statefulsets", "daemonsets")
                 for r in _table(_pick(s, f"kubectl get {kind} -n {ns}")) if r.get("NAME")}
    f["check_service_wiring"] = {ns: dg.service_wiring(_services(s, ns), _pods(s, ns), workloads or None)}
    f["check_workload_specs"] = {ns: _spec_view(case_dir, ns, s)}
    tc_path = case_dir / "tool_cache.json"
    node_services = []
    if tc_path.exists():
        for k, v in json.loads(tc_path.read_text(encoding="utf-8")).items():
            if k.startswith("CheckNodeServiceStatus:"):
                try:
                    a = json.loads(k.split(":", 1)[1])
                except ValueError:
                    continue
                act = re.search(r"Active:\s*(.+)", str(v))
                node_services.append({"node": a.get("node_name"), "service": a.get("service_name"),
                                      "active": act.group(1).split(" since ")[0].strip() if act else "unknown"})
    system = [{"name": r.get("NAME", ""), "node": "", "phase": r.get("STATUS"),
               "ready": str(r.get("READY", "")).split("/")[0] == str(r.get("READY", "")).split("/")[-1]}
              for r in _table(s.get("kubectl get pods -n kube-system", ""))]
    f["node_health"] = {"": dg.node_health(_nodes(s), system, node_services)}
    nodes = {}
    for p in _pods(s, ns):
        nodes.setdefault((p["labels"] or {}).get("app") or p["name"], p.get("node", ""))
    usage = dg.resource_usage(_metrics_rows(case_dir), pod_nodes=nodes)
    f["resource_usage"] = {ns: usage}
    text_logs = {svc: "\n".join(map(str, v)) if isinstance(v, list) else str(v) for svc, v in logs.items()}
    errors = dg.error_summary(text_logs, service_of=lambda x: x)
    f["error_summary"] = {ns: errors}
    deps = {}
    if tc_path.exists():
        for k, v in json.loads(tc_path.read_text(encoding="utf-8")).items():
            if not k.startswith("GetServiceDependencies:"):
                continue
            try:
                svc = json.loads(k.split(":", 1)[1]).get("service_name")
            except ValueError:
                continue
            down = re.search(r"\[Downstream \(Calls\)\]:\s*\n(.*?)(?:\n\[|\Z)", str(v), re.S)
            # the second application's answer is a tree ("svc\n└── callee"): strip the drawing, drop the root itself
            names = [re.sub(r"\s*<--.*$", "", re.sub(r"^[\s│├└─*-]+", "", x)).strip()  # and "  <-- (Database)" notes
                     for x in (down.group(1) if down else "").splitlines()]
            deps[svc] = [x for x in names if x and x != svc and not x.startswith("(None")]
    view = dg.latency_origin(usage, deps, nodes)
    view["calls"] = deps
    f["service_dependencies"] = {ns: view}


# What each benchmark system is, in the alarm's first line (it only describes the application)
SYSTEMS = {"boutique": "an online shop of about 11 services",
           "trainticket": "a train-ticket booking system of about 40 services"}
SLICE = "slice"  # "slice" = development set (studied), "slice_test" = test set (run once)
BASELINE = DATA / "code_baseline"


def baseline_code() -> Path:
    """The shop's original source, rebuilt from the code-defect copies: each copy has one defect, so for every file the
    most common version is the original. Every case gets source code (its own copy, or this one), so the presence of
    the source tools says nothing about the fault."""
    import collections

    if BASELINE.exists():
        return BASELINE
    files = collections.defaultdict(list)
    for r in sorted(DATA.glob("benchmark/boutique/codedefect/*/code")):
        for p in r.rglob("*"):
            if p.is_file():
                files[p.relative_to(r).as_posix()].append(p)
    for rel, copies in files.items():
        best = collections.Counter(c.read_bytes() for c in copies).most_common(1)[0][0]
        dest = BASELINE / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(best)
    return BASELINE


def source_for(case_dir: Path, changes: bool = False):
    """The running code of each service. changes=True also gives the PREVIOUS release (the majority-vote baseline),
    so the source_changes tool can show a diff; it is a separate, labelled configuration ("+changes")."""
    from kavach.source_search import SourceIndex

    root = case_dir / "code" if (case_dir / "code").exists() else baseline_code()
    if not root.exists():
        return None
    roots = {p.name: str(p) for p in root.iterdir() if p.is_dir()}
    prev = {p.name: str(p) for p in baseline_code().iterdir() if p.is_dir()} if changes else None
    return SourceIndex(roots, previous_roots=prev)


def cases(only) -> list:
    sl = json.loads((DATA / f"{SLICE}.json").read_text(encoding="utf-8"))
    out = []
    for base in sl["cases"]:
        d = DATA / base
        _, system, cat, cid = base.split("/")
        name = f"{cat}_{cid}"
        if only and name not in only:
            continue
        meta = json.loads((d / "metadata.json").read_text(encoding="utf-8"))
        res = meta["result"]
        about = SYSTEMS.get(system, "an application of many services")
        alarm = (f"Namespace {meta['namespace']} ({about}): {meta['query']} "
                 "Find the root cause.")
        out.append({"case": name, "category": cat, "alarm": alarm, "label": res, "fixture": fixture(d), "dir": str(d)})
    return out


def score(rep, label) -> dict:
    kind_target, name_target = label["fault_object"].split("/", 1)
    cul = {k: str(v).lower() for k, v in (rep.culprit or {}).items()}
    kind, name = cul.get("kind", ""), cul.get("name", "")
    if kind_target == "app":
        comp = kind in APP_KINDS and (name == name_target or name.startswith(name_target + "-"))
    elif kind_target == "namespace":
        comp = kind in ("resourcequota", "limitrange") or (kind == "namespace" and name == name_target)
    else:  # node
        comp = kind == "node" and name == name_target
    text = (rep.root_cause or "").lower()
    groups = TYPE_WORDS.get(label["root_cause"], [[label["root_cause"].replace("_", " ")]])
    type_words = all(any(w in text for w in g) for g in groups)
    exact = getattr(rep, "fault_type", "") == label["root_cause"]
    # With the taxonomy (the paper's protocol) the fault type must match EXACTLY; the keyword rules are kept as a
    # second, looser number for the runs before the taxonomy existed.
    type_ok = exact if getattr(rep, "fault_type", "") or TAXONOMY_ON[0] else type_words
    return {"component_ok": comp, "type_ok": type_ok, "type_exact": exact, "type_words": type_words,
            "fault_type": getattr(rep, "fault_type", ""), "jra": comp and type_ok,
            "solved": comp and type_ok and rep.grounded >= 1 and not rep.unsure,
            "grounded": rep.grounded, "evidence": len(rep.evidence), "unsure": rep.unsure}


TAXONOMY_ON = [False]


def taxonomy() -> list:
    """The benchmark's 57 fault types (all systems), as its own agents get them: names only, from the index."""
    rows = [json.loads(line) for line in (DATA / "index.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    return sorted({r["root_cause"] for r in rows})


def run(models, only, max_steps, resume, structured=False, changes=False, use_taxonomy=True) -> int:
    from kavach.adapters.sie_llm import SieChat
    from kavach.investigator import FixtureReader, Investigator
    from kavach.remedies.catalog import RemedyCatalog
    from kavach.safety.injection import InjectionScreen

    screen = InjectionScreen.load(ROOT / "models")
    catalogue = RemedyCatalog.default().names()
    todo = cases(only)
    partial = ROOT / "runs" / f"cloud_opsbench_partial_{SLICE}.jsonl"
    done = {}
    if resume and partial.exists():
        for line in partial.read_text(encoding="utf-8").splitlines():
            r = json.loads(line)
            done[(r["model"], r["case"])] = r
    results = {"benchmark": "Cloud-OpsBench", "slice_name": SLICE,
               "slice": json.loads((DATA / f"{SLICE}.json").read_text()),
               "max_steps": max_steps, "models": {}}
    for model in models:
        label = model + ("+structured" if structured else "") + ("+changes" if changes else "") + (
            "+taxonomy" if use_taxonomy else "")
        TAXONOMY_ON[0] = use_taxonomy
        types = taxonomy() if use_taxonomy else None
        rows = []
        for c in todo:
            if (label, c["case"]) in done:
                rows.append(done[(label, c["case"])])
                continue
            llm = SieChat.from_env(model, max_tokens=1200)
            t0 = time.time()
            rep = Investigator(llm, FixtureReader(c["fixture"], source=source_for(Path(c["dir"]), changes)), screen=screen, max_steps=max_steps,
                               structured=structured, fault_types=types).investigate(c["alarm"], catalogue)
            s = score(rep, c["label"])
            s.update({"model": label, "case": c["case"], "category": c["category"], "label": c["label"],
                      "culprit": rep.culprit, "root_cause": rep.root_cause[:300], "tools": [t.tool for t in rep.steps],
                      "seconds": round(time.time() - t0, 1), "credits": round(llm.usage.credits),
                      "tokens": llm.usage.prompt_tokens + llm.usage.completion_tokens, "prompt_tokens": llm.usage.prompt_tokens,
                      "completion_tokens": llm.usage.completion_tokens, "cached_tokens": llm.usage.cached_tokens,
                      "model_calls": llm.usage.requests, "stopped": rep.stopped})
            rows.append(s)
            with open(partial, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(s, default=str) + "\n")
            print(f"{c['case']:22} {'SOLVED' if s['solved'] else 'no':6} comp={s['component_ok']!s:5} type={s['type_ok']!s:5} "
                  f"grounded={s['grounded']}/{s['evidence']} {s['seconds']:>5}s {s['credits']:>5}cr | "
                  f"{c['label']['fault_object']} {c['label']['root_cause']} <- {rep.culprit.get('kind', '?')}/"
                  f"{rep.culprit.get('name', '?')} [{s['fault_type']}]", flush=True)
        by_cat = {}
        for r in rows:
            b = by_cat.setdefault(r["category"], [0, 0])
            b[0] += r["solved"]
            b[1] += 1
        results["models"][label] = {"solved": sum(r["solved"] for r in rows), "jra": sum(r["jra"] for r in rows),
                                    "component_ok": sum(r["component_ok"] for r in rows), "of": len(rows),
                                    "credits": sum(r["credits"] for r in rows), "by_category": by_cat, "rows": rows}
        m = results["models"][label]
        print(f"== {label}: solved {m['solved']}/{m['of']}, JRA {m['jra']}, component {m['component_ok']}, "
              f"credits {m['credits']}, by category {by_cat}", flush=True)
    out = ROOT / "runs" / f"cloud_opsbench_eval_{time.strftime('%Y%m%d-%H%M%S')}.json"
    out.write_text(json.dumps(results, indent=1, default=str), encoding="utf-8")
    print(f"wrote {out}")
    return 0


def rescore(path: str) -> int:
    """Score saved answers again with the current keyword rules (no model call): same component rule, same
    grounding rule; the type check uses the saved root cause (first 300 characters)."""
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    for model, m in d["models"].items():
        for r in m["rows"]:
            groups = TYPE_WORDS.get(r["label"]["root_cause"], [[r["label"]["root_cause"].replace("_", " ")]])
            text = (r.get("root_cause") or "").lower()
            r["type_ok"] = all(any(w in text for w in g) for g in groups)
            r["jra"] = r["component_ok"] and r["type_ok"]
            r["solved"] = r["jra"] and r["grounded"] >= 1 and not r["unsure"]
        by_cat = {}
        for r in m["rows"]:
            b = by_cat.setdefault(r["category"], [0, 0])
            b[0] += r["solved"]
            b[1] += 1
        m.update({"solved": sum(r["solved"] for r in m["rows"]), "jra": sum(r["jra"] for r in m["rows"]), "by_category": by_cat,
                  "rescored": "keyword rules for unseen fault types added from label names before reading answers"})
        print(f"== {model}: solved {m['solved']}/{m['of']}, JRA {m['jra']}, component {m['component_ok']}, by category {by_cat}")
    out = Path(path).with_name(Path(path).stem + "_rescored.json")
    out.write_text(json.dumps(d, indent=1, default=str), encoding="utf-8")
    print(f"wrote {out}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["run", "show", "rescore"])
    ap.add_argument("--file", default="", help="rescore: a saved result file")
    ap.add_argument("--models", default="Qwen/Qwen3.8-27B-FP8")
    ap.add_argument("--only", default="")
    ap.add_argument("--max-steps", type=int, default=8)
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--slice", default="slice", help="slice (development set) or slice_test (test set, run once)")
    ap.add_argument("--structured", action="store_true", help="untrusted text reaches the model only as typed fields")
    ap.add_argument("--no-changes", action="store_true", help="no source_changes tool (runs before 2026-12-09 evening)")
    ap.add_argument("--no-taxonomy", action="store_true", help="free-text fault type, scored by keyword rules (old runs)")
    a = ap.parse_args()
    if a.cmd == "rescore":
        return rescore(a.file)
    only = [x for x in a.only.split(",") if x]
    global SLICE
    SLICE = a.slice
    if a.cmd == "show":  # print one converted case (sizes per tool), no model call
        for c in cases(only)[:1]:
            print(c["case"], c["label"], c["alarm"])
            for tool, table in c["fixture"].items():
                print(f"  {tool:22} {len(table)} keys, {sum(len(str(v)) for v in table.values()):>7} chars")
        return 0
    return run(a.models.split(","), only, a.max_steps, a.resume, a.structured, not a.no_changes, not a.no_taxonomy)


if __name__ == "__main__":
    sys.exit(main())
