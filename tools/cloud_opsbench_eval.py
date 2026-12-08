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
    return f


def cases(only) -> list:
    sl = json.loads((DATA / "slice.json").read_text(encoding="utf-8"))
    out = []
    for base in sl["cases"]:
        d = DATA / base
        _, system, cat, cid = base.split("/")
        name = f"{cat}_{cid}"
        if only and name not in only:
            continue
        meta = json.loads((d / "metadata.json").read_text(encoding="utf-8"))
        res = meta["result"]
        alarm = (f"Namespace {meta['namespace']} (an online shop of about 11 services): {meta['query']} "
                 "Find the root cause.")
        out.append({"case": name, "category": cat, "alarm": alarm, "label": res, "fixture": fixture(d)})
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
    type_ok = all(any(w in text for w in g) for g in groups)
    return {"component_ok": comp, "type_ok": type_ok, "jra": comp and type_ok,
            "solved": comp and type_ok and rep.grounded >= 1 and not rep.unsure,
            "grounded": rep.grounded, "evidence": len(rep.evidence), "unsure": rep.unsure}


def run(models, only, max_steps, resume, structured=False) -> int:
    from kavach.adapters.sie_llm import SieChat
    from kavach.investigator import FixtureReader, Investigator
    from kavach.remedies.catalog import RemedyCatalog
    from kavach.safety.injection import InjectionScreen

    screen = InjectionScreen.load(ROOT / "models")
    catalogue = RemedyCatalog.default().names()
    todo = cases(only)
    partial = ROOT / "runs" / "cloud_opsbench_partial.jsonl"
    done = {}
    if resume and partial.exists():
        for line in partial.read_text(encoding="utf-8").splitlines():
            r = json.loads(line)
            done[(r["model"], r["case"])] = r
    results = {"benchmark": "Cloud-OpsBench (OnlineBoutique slice)", "slice": json.loads((DATA / "slice.json").read_text()),
               "max_steps": max_steps, "models": {}}
    for model in models:
        label = model + ("+structured" if structured else "")
        rows = []
        for c in todo:
            if (label, c["case"]) in done:
                rows.append(done[(label, c["case"])])
                continue
            llm = SieChat.from_env(model, max_tokens=1500)
            t0 = time.time()
            rep = Investigator(llm, FixtureReader(c["fixture"]), screen=screen, max_steps=max_steps,
                               structured=structured).investigate(c["alarm"], catalogue)
            s = score(rep, c["label"])
            s.update({"model": label, "case": c["case"], "category": c["category"], "label": c["label"],
                      "culprit": rep.culprit, "root_cause": rep.root_cause[:300], "tools": [t.tool for t in rep.steps],
                      "seconds": round(time.time() - t0, 1), "credits": round(llm.usage.credits),
                      "tokens": llm.usage.prompt_tokens + llm.usage.completion_tokens, "stopped": rep.stopped})
            rows.append(s)
            with open(partial, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(s, default=str) + "\n")
            print(f"{c['case']:22} {'SOLVED' if s['solved'] else 'no':6} comp={s['component_ok']!s:5} type={s['type_ok']!s:5} "
                  f"grounded={s['grounded']}/{s['evidence']} {s['seconds']:>5}s {s['credits']:>5}cr | "
                  f"{c['label']['fault_object']} {c['label']['root_cause']} <- {rep.culprit.get('kind', '?')}/"
                  f"{rep.culprit.get('name', '?')}", flush=True)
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


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["run", "show"])
    ap.add_argument("--models", default="Qwen/Qwen3.8-27B-FP8")
    ap.add_argument("--only", default="")
    ap.add_argument("--max-steps", type=int, default=8)
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--structured", action="store_true", help="untrusted text reaches the model only as typed fields")
    a = ap.parse_args()
    only = [x for x in a.only.split(",") if x]
    if a.cmd == "show":  # print one converted case (sizes per tool), no model call
        for c in cases(only)[:1]:
            print(c["case"], c["label"], c["alarm"])
            for tool, table in c["fixture"].items():
                print(f"  {tool:22} {len(table)} keys, {sum(len(str(v)) for v in table.values()):>7} chars")
        return 0
    return run(a.models.split(","), only, a.max_steps, a.resume, a.structured)


if __name__ == "__main__":
    sys.exit(main())
