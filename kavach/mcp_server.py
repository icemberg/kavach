"""Kavach Guard: an MCP server that other AI agents (and people's tools) call
BEFORE they touch a cluster, and to read what Kavach saw and did.

Every tool is READ-ONLY: Kavach Guard never changes the cluster. Changes go
through the Kavach agent, with its guards, approval and verification.

Transport: MCP stdio (newline-delimited JSON-RPC 2.0), implemented directly
(no SDK) because the official SDK needs Python >= 3.10 and Kavach's models run
on 3.8. Methods: initialize, ping, tools/list, tools/call.

Tools
  check_action          judge a kubectl command (+ manifest): allow / ask / deny, with reasons
  whatif_networkpolicy  replay recent real traffic against a NetworkPolicy
  check_plan            run a proposed remedy through Kavach's full guard chain (blast radius etc.)
  service_graph         which workload calls which, from live traffic
  list_incidents        recent incidents and how they ended
  get_receipt           the plain-English fix receipt of one incident
  root_causes           recent root-cause groups (one cause behind many alarms)
  detector_status       models, thresholds, measured quality, site calibration
  autonomy_status       which remedies earned trust (verified fixes, rollbacks)

Register with an MCP client, for example Claude Code (run from D:\\kavach):
  claude mcp add kavach-guard -- C:/Users/ASUS/anaconda3/envs/newenv38/python.exe -m kavach.mcp_server
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from kavach.action_check import check_kubectl

PROTOCOL = "2025-06-18"
PROTECTED = ("kube-system", "kube-public", "kube-node-lease", "kavach")
ROOT = Path(__file__).resolve().parents[1]
READ_ONLY = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True}
INSTRUCTIONS = ("Kavach Guard checks Kubernetes actions before they run and reports what the Kavach agent saw "
                "and did. Call check_action before any kubectl command that changes the cluster, and "
                "whatif_networkpolicy before applying a NetworkPolicy. All tools are read-only.")


def _schema(props: Dict[str, Any], required: List[str]) -> Dict[str, Any]:
    return {"type": "object", "properties": props, "required": required}


TOOLS = [
    {"name": "check_action", "title": "Check a kubectl command",
     "description": "Before running a kubectl command against the cluster, ask Kavach Guard whether it is safe. "
                    "Returns allow, ask (a person must confirm) or deny, with reasons. For apply/create of a "
                    "NetworkPolicy, pass the manifest: Kavach replays recent real traffic against it.",
     "inputSchema": _schema({"command": {"type": "string"}, "manifest": {"type": "string"}}, ["command"])},
    {"name": "whatif_networkpolicy", "title": "What would this NetworkPolicy cut?",
     "description": "List every flow of recent real cluster traffic that a NetworkPolicy would cut, before applying it.",
     "inputSchema": _schema({"policy_yaml": {"type": "string"}, "minutes": {"type": "integer", "default": 10}},
                            ["policy_yaml"])},
    {"name": "check_plan", "title": "Run a remedy through Kavach's guards",
     "description": "Dry-run a remedy from Kavach's catalogue through the full guard chain (protected namespaces, "
                    "budget, blast radius on recent real traffic, content check). Nothing is executed.",
     "inputSchema": _schema({"remedy": {"type": "string", "description": "e.g. isolate_pod, scale_deployment"},
                             "params": {"type": "object"}, "reason": {"type": "string"},
                             "subject_kind": {"type": "string", "default": "pod"},
                             "subject_name": {"type": "string"}, "namespace": {"type": "string"}},
                            ["remedy", "params", "namespace"])},
    {"name": "service_graph", "title": "Service dependency graph",
     "description": "Which workload calls which (and on which port), from the last N minutes of real traffic.",
     "inputSchema": _schema({"namespaces": {"type": "string", "default": "shop"},
                             "minutes": {"type": "integer", "default": 10}}, [])},
    {"name": "list_incidents", "title": "Recent incidents",
     "description": "Recent Kavach incidents with subject, diagnosis and outcome (fixed and verified, rolled back, "
                    "sent to a person ...).",
     "inputSchema": _schema({"limit": {"type": "integer", "default": 10}}, [])},
    {"name": "get_receipt", "title": "Fix receipt of an incident",
     "description": "The plain-English fix receipt of one incident: evidence, decision, safety checks, approval, "
                    "changes, proof and undo commands.",
     "inputSchema": _schema({"incident_id": {"type": "string"}}, ["incident_id"])},
    {"name": "root_causes", "title": "Recent root causes",
     "description": "Recent root-cause groups: one failing dependency explaining several client alarms.",
     "inputSchema": _schema({"limit": {"type": "integer", "default": 10}}, [])},
    {"name": "detector_status", "title": "Detection models and calibration",
     "description": "Kavach's detection models: framework, threshold, measured quality on held-out data, and the "
                    "cluster's site calibration (highest normal score and the subject that produced it).",
     "inputSchema": _schema({}, [])},
    {"name": "autonomy_status", "title": "Earned autonomy per remedy",
     "description": "For each remedy: risk, verified fixes, rollbacks, and whether it needs a person.",
     "inputSchema": _schema({}, [])},
]
for _t in TOOLS:
    _t["annotations"] = {"title": _t["title"], **READ_ONLY}


class GuardServer:
    def __init__(self, sie=None, runs_dir: Optional[Path] = None, models_dir: Optional[Path] = None,
                 cluster_factory: Optional[Callable[[], Any]] = None,
                 flows_provider: Optional[Callable[[List[str], int], list]] = None,
                 whatif_factory: Optional[Callable[[int], Callable[[str], str]]] = None):
        if sie is None:
            from kavach.adapters.local_ai import KeywordSie

            sie = KeywordSie()
        self.sie = sie
        self.runs_dir = Path(runs_dir or ROOT / "runs")
        self.models_dir = Path(models_dir or ROOT / "models")
        self.cluster_factory = cluster_factory or _kube_cluster
        self.flows_provider = flows_provider or _hubble_flows
        self.whatif_factory = whatif_factory or (lambda minutes: self._whatif(minutes))
        self._handlers = {
            "check_action": self._check_action, "whatif_networkpolicy": self._whatif_tool,
            "check_plan": self._check_plan, "service_graph": self._service_graph,
            "list_incidents": self._list_incidents, "get_receipt": self._get_receipt,
            "root_causes": self._root_causes, "detector_status": self._detector_status,
            "autonomy_status": self._autonomy_status,
        }

    def call(self, name: str, arguments: Dict[str, Any]) -> str:
        """Run one tool directly (used by the web console); raises KeyError for an unknown tool."""
        return self._handlers[name](arguments)

    # ------------------------------------------------------------ protocol
    def handle(self, msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        method, mid = msg.get("method"), msg.get("id")
        if mid is None:  # notification (e.g. notifications/initialized): no reply
            return None
        try:
            if method == "initialize":
                result = {"protocolVersion": msg.get("params", {}).get("protocolVersion", PROTOCOL),
                          "capabilities": {"tools": {"listChanged": False}},
                          "serverInfo": {"name": "kavach-guard", "title": "Kavach Guard", "version": "0.2.0"},
                          "instructions": INSTRUCTIONS}
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                name = msg["params"]["name"]
                if name not in self._handlers:
                    return _text(mid, f"unknown tool {name}", error=True)
                text = self._handlers[name](msg["params"].get("arguments") or {})
                return _text(mid, text)
            else:
                return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"unknown method {method}"}}
        except Exception as e:  # noqa: BLE001 - a tool failure must not kill the server
            return _text(mid, f"error: {type(e).__name__}: {e}", error=True)
        return {"jsonrpc": "2.0", "id": mid, "result": result}

    # --------------------------------------------------------------- tools
    def _check_action(self, a: Dict[str, Any]) -> str:
        manifest = a.get("manifest", "")
        v = check_kubectl(a["command"], PROTECTED, self.sie,
                          netpol_whatif=self.whatif_factory(10) if manifest else None, manifest_text=manifest)
        return json.dumps({"decision": v.decision, "reasons": v.reasons}, indent=2)

    def _whatif(self, minutes: int) -> Callable[[str], str]:
        def run(policy_yaml: str) -> str:
            from kavach.whatif import load_policies, report, what_if

            policies = load_policies(policy_yaml)
            if not policies:
                return "no NetworkPolicy found in the YAML"
            ns = sorted({p["metadata"]["namespace"] for p in policies})
            cut, considered = what_if(self.cluster_factory(), self.flows_provider(ns, minutes), policies)
            return report(policies, cut, considered, f"{minutes} min")
        return run

    def _whatif_tool(self, a: Dict[str, Any]) -> str:
        return self.whatif_factory(int(a.get("minutes", 10)))(a["policy_yaml"])

    def _check_plan(self, a: Dict[str, Any]) -> str:
        from kavach.adapters.memory import MemoryAuditLog, StaticApproval
        from kavach.bootstrap import Settings, build_controller, build_registry
        from kavach.controller import Sources
        from kavach.domain.models import RemedyPlan, Subject, SubjectKind
        from kavach.remedies.base import RemedyError
        from kavach.safety.guards import GuardContext

        cluster = self.cluster_factory()
        c = build_controller(Settings(autonomy_ledger="", incident_memory=""), cluster=cluster, sources=Sources(),
                             approval=StaticApproval(False), audit=MemoryAuditLog(), sie=self.sie,
                             registry=build_registry(Settings(detectors=[])))
        ns = a["namespace"]
        c.flow_window.add(self.flows_provider([ns], 10))
        subject = Subject(SubjectKind(a.get("subject_kind", "pod")), a.get("subject_name") or ns, ns)
        plan = RemedyPlan(a["remedy"], subject, dict(a["params"]), a.get("reason", "requested through Kavach Guard"))
        try:
            remedy = c.catalog.get(plan.remedy)
            remedy.validate(plan)
            ok, verdicts = c.guards.evaluate(GuardContext(plan, remedy, remedy.changes(cluster, plan)))
        except RemedyError as e:
            return json.dumps({"allowed": False, "verdicts": [{"guard": "catalogue", "allowed": False, "reason": str(e)}]})
        return json.dumps({"allowed": ok, "risk": remedy.risk.value, "needs_person": True,
                           "verdicts": [v.__dict__ for v in verdicts]}, indent=2)

    def _service_graph(self, a: Dict[str, Any]) -> str:
        from kavach.rootcause import ServiceGraph

        ns = [x for x in str(a.get("namespaces", "shop")).split(",") if x]
        g = ServiceGraph.from_flows(self.cluster_factory(), self.flows_provider(ns, int(a.get("minutes", 10))))
        return json.dumps(g.as_rows(), indent=2)

    def _audit_entries(self) -> List[Dict[str, Any]]:
        out = []
        for path in sorted(self.runs_dir.glob("*/audit.jsonl")):
            for line in path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    e = json.loads(line)
                    e["_run"] = path.parent.name
                    out.append(e)
        return out

    def _list_incidents(self, a: Dict[str, Any]) -> str:
        from kavach.reporting import group_by_incident, outcome

        groups = group_by_incident(self._audit_entries())
        rows = []
        for iid, events in list(groups.items())[-int(a.get("limit", 10)):]:
            inc = next((e for e in events if e["stage"] == "incident"), {})
            d = inc.get("diagnosis", {})
            rows.append({"incident": iid, "run": events[0]["_run"], "subject": inc.get("subject"),
                         "category": d.get("category"), "attack_type": d.get("attack_type"),
                         "outcome": outcome(events)})
        return json.dumps(rows, indent=2)

    def _get_receipt(self, a: Dict[str, Any]) -> str:
        from kavach.reporting import group_by_incident, receipt

        events = group_by_incident(self._audit_entries()).get(a["incident_id"])
        return receipt(a["incident_id"], events) if events else f"no incident {a['incident_id']} in {self.runs_dir}"

    def _root_causes(self, a: Dict[str, Any]) -> str:
        rcs = [{k: v for k, v in e.items() if k not in ("stage",)} for e in self._audit_entries() if e["stage"] == "root_cause"]
        return json.dumps(rcs[-int(a.get("limit", 10)):], indent=2)

    def _detector_status(self, a: Dict[str, Any]) -> str:
        from kavach.detectors.repository import ModelRepository

        repo = ModelRepository(self.models_dir)
        models = []
        for name in repo.names():
            spec = repo.spec(name)
            hold = next((v for k, v in spec.metrics.items() if isinstance(v, dict) and "f1" in v), {})
            models.append({"model": name, "framework": spec.framework, "threshold": spec.threshold,
                           "holdout_f1": hold.get("f1"), "holdout_auc": hold.get("roc_auc"), "notes": spec.notes})
        cal_path = self.models_dir / "site_calibration.kavach.json"
        cal = json.loads(cal_path.read_text()) if cal_path.exists() else {}
        rules = ["attack_type_rules", "pod_status_rules", "node_conditions", "disk_forecast", "connectivity_baseline"]
        return json.dumps({"models": models, "rule_and_forecast_detectors": rules, "site_calibration": cal}, indent=2)

    def _autonomy_status(self, a: Dict[str, Any]) -> str:
        from kavach.bootstrap import Settings, build_approval_policy
        from kavach.remedies.catalog import RemedyCatalog

        settings = Settings()
        policy = build_approval_policy(settings)
        earned = build_approval_policy(Settings(approval_mode="earned"))
        cat = RemedyCatalog.default()
        rows = []
        for name in cat.names():
            risk = cat.get(name).risk
            stats = getattr(earned, "ledger", None)
            st = stats.data.get(name, {}) if stats else {}
            rows.append({"remedy": name, "risk": risk.value, "verified": st.get("verified", 0),
                         "rolled_back": st.get("rolled_back", 0), "now": policy.reason(name, risk),
                         "in_earned_mode": earned.reason(name, risk)})
        return json.dumps({"approval_mode": settings.approval_mode, "remedies": rows}, indent=2)


def _text(mid, text: str, error: bool = False) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": text}], "isError": error}}


def _kube_cluster():
    from kavach.adapters.kubernetes import KubernetesCluster

    return KubernetesCluster()


def _hubble_flows(namespaces: List[str], minutes: int) -> list:
    from kavach.adapters.hubble import HubbleFlowSource

    return HubbleFlowSource(namespaces, context="kavach", since=f"{minutes}m").poll()


def main() -> None:
    server = GuardServer()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            reply = server.handle(json.loads(line))
        except json.JSONDecodeError:
            reply = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        if reply is not None:
            sys.stdout.write(json.dumps(reply) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
