"""Read-only cluster views for the LLM investigator (kavach/investigator.py).

Every method only lists or reads (never creates, patches or deletes) and returns a compact summary,
so the model gets the facts that matter in few tokens. Secret VALUES are never read: Kavach's RBAC has
no access to Secrets, and env variables are listed by NAME only (values can hold credentials).
"""
from __future__ import annotations

import logging
import re
from typing import Any

log = logging.getLogger(__name__)


def _age(ts) -> str:
    return ts.isoformat() if ts is not None else ""


_SECRET_ARG = re.compile(r"(?i)((?:password|passwd|secret|token|api[_-]?key|credential)[^=:\s]*[=:]\s*)\S+")


def _command(c) -> str:
    """The command line of a container, with values that look like secrets masked (this text goes to the LLM)."""
    text = " ".join(list(c.command or []) + list(c.args or []))
    return _SECRET_ARG.sub(r"\1***", text)[:300]


def _init_containers(p) -> list[dict[str, Any]]:
    """Init containers run before the app: a pod stuck in one never starts (found by the benchmark, 2026-12-05:
    describe_pod did not show them, so the investigator could not see why the pod waited)."""
    states = {s.name: s for s in (p.status.init_container_statuses or [])}
    out = []
    for c in p.spec.init_containers or []:
        st = states.get(c.name)
        state = "not started"
        if st is not None and st.state:
            if st.state.running:
                state = "running (has not finished)"
            elif st.state.waiting:
                state = f"waiting: {st.state.waiting.reason}"
            elif st.state.terminated:
                t = st.state.terminated
                state = f"terminated: {t.reason} exit {t.exit_code}"
        out.append({"name": c.name, "image": c.image, "command": _command(c), "state": state,
                    "restarts": st.restart_count if st is not None else 0})
    return out


def _placement(spec) -> dict[str, Any]:
    """Where the pod may run, and how it runs: a pod that cannot be scheduled, or that a read-only filesystem stops,
    is explained here (found by the 25-case benchmark, 2026-12-05: the models saw "didn't match the node selector"
    but could not see the selector)."""
    out: dict[str, Any] = {}
    if spec.node_selector:
        out["node_selector"] = dict(spec.node_selector)
    if spec.affinity:
        a = spec.affinity
        kinds = [k for k, v in (("node_affinity", a.node_affinity), ("pod_affinity", a.pod_affinity),
                                ("pod_anti_affinity", a.pod_anti_affinity)) if v]
        out["affinity"] = kinds
        na = a.node_affinity
        req = na.required_during_scheduling_ignored_during_execution if na else None
        if req:
            out["required_node_terms"] = [
                [f"{e.key} {e.operator} {','.join(e.values or [])}" for e in (t.match_expressions or [])]
                for t in req.node_selector_terms or []]
    if spec.tolerations:
        out["tolerations"] = [" ".join(x for x in (t.key or "*", t.operator or "Equal", t.value, t.effect) if x)
                              for t in spec.tolerations if not (t.key or "").startswith("node.kubernetes.io/")]
    if spec.service_account_name and spec.service_account_name != "default":
        out["service_account"] = spec.service_account_name
    if spec.priority_class_name:
        out["priority_class"] = spec.priority_class_name
    return out


def _container_spec(c) -> dict[str, Any]:
    def probe(p):
        if p is None:
            return None
        if p.http_get:
            return f"http GET {p.http_get.path} port {p.http_get.port}"
        if p.tcp_socket:
            return f"tcp port {p.tcp_socket.port}"
        if p._exec:
            return "exec " + " ".join(p._exec.command or [])
        return "probe"
    res = c.resources
    # The command too (found live, 2026-12-06: without it the investigator guessed that a busybox httpd "ran nothing").
    return {"name": c.name, "image": c.image, "command": _command(c),
            "requests": dict(res.requests or {}) if res else {}, "limits": dict(res.limits or {}) if res else {},
            "readiness": probe(c.readiness_probe), "liveness": probe(c.liveness_probe),
            "ports": [p.container_port for p in (c.ports or [])],
            "env_names": [e.name for e in (c.env or [])],
            "env_from": [(ef.secret_ref.name if ef.secret_ref else ef.config_map_ref.name if ef.config_map_ref else "")
                         for ef in (c.env_from or [])],
            "volume_mounts": [m.mount_path for m in (c.volume_mounts or [])],
            "read_only_root": bool(c.security_context and c.security_context.read_only_root_filesystem)}


def _volumes(spec) -> list[str]:
    out = []
    for v in spec.volumes or []:
        if v.secret:
            out.append(f"{v.name}: Secret {v.secret.secret_name}")
        elif v.config_map:
            out.append(f"{v.name}: ConfigMap {v.config_map.name}")
        elif v.persistent_volume_claim:
            out.append(f"{v.name}: PVC {v.persistent_volume_claim.claim_name}")
    return out


def _age_s(ts) -> int | None:
    """Seconds since a Kubernetes timestamp (a datetime from the client), or None."""
    import datetime as _dt

    if ts is None:
        return None
    return int((_dt.datetime.now(_dt.timezone.utc) - ts).total_seconds())


class LiveReader:
    def __init__(self, in_cluster: bool = False, source_roots: dict[str, str] | None = None,
                 previous_source_roots: dict[str, str] | None = None):
        from kubernetes import client, config

        (config.load_incluster_config if in_cluster else config.load_kube_config)()
        self.core, self.apps, self.net = client.CoreV1Api(), client.AppsV1Api(), client.NetworkingV1Api()
        # who calls whom: set by the composition root from the service-contract detector's learned edges
        self.dependencies = None
        # server IP -> (handshake ms now, usual ms): set by the composition root from the tcp_handshake detector
        self.latency = None
        self.history = None  # kavach.metric_history.MetricHistory when Prometheus is configured
        self.pairs = None  # (client IP, server IP) -> handshake ms: set by the composition root
        self.source = None
        if source_roots:
            from kavach.source_search import SourceIndex

            self.source = SourceIndex(source_roots, previous_roots=previous_source_roots)

    def has_source(self) -> bool:
        return self.source is not None

    def list_source_files(self, service: str) -> dict[str, Any]:
        return self.source.files(service)

    def search_source(self, service: str, query: str) -> dict[str, Any]:
        return self.source.search(service, query)

    def read_source(self, service: str, path: str, start: int = 1) -> dict[str, Any]:
        return self.source.read(service, path, start)

    def has_changes(self) -> bool:
        return self.source is not None and self.source.has_changes()

    def source_changes(self, service: str | None = None) -> dict[str, Any]:
        return self.source.changes(service) if service else self.source.changes_all()

    def service_dependencies(self, namespace: str) -> dict[str, Any]:
        """Who calls whom (learned from Hubble flows by the service contract) and where slowness starts."""
        from kavach.diagnostics import latency_origin

        edges = self.dependencies() if callable(self.dependencies) else {}
        deps = {}
        for src, dsts in (edges or {}).items():
            if src.startswith(f"{namespace}/"):
                deps[src.split("/", 1)[1]] = sorted({str(d[0] if isinstance(d, (list, tuple)) else d).split("/", 1)[-1]
                                                     for d in dsts})
        usage = self.resource_usage(namespace)
        nodes = {}
        for p in self.core.list_namespaced_pod(namespace).items:
            owner = (p.metadata.labels or {}).get("app") or p.metadata.name
            nodes.setdefault(owner, p.spec.node_name or "")
        out = latency_origin(usage, deps, nodes)
        if callable(self.latency) and callable(self.pairs):
            from kavach.diagnostics import node_paths

            ip_node = {p.status.pod_ip: p.spec.node_name or "" for p in self.core.list_pod_for_all_namespaces().items
                       if p.status.pod_ip}
            paths = node_paths(self.latency(), self.pairs(), ip_node)
            out["network_paths"] = paths
            out["problems"] = [x for x in paths["problems"] if not x.startswith("no node-level")] + out["problems"]
        out["calls"] = deps or "not learned yet (the service contract learns it from Hubble flows)"
        return out

    # ------------------------------------------------------------------ pods
    def list_pods(self, namespace: str) -> list[dict[str, Any]]:
        out = []
        for p in self.core.list_namespaced_pod(namespace).items:
            sts = p.status.container_statuses or []
            why = [s.state.waiting.reason for s in sts if s.state and s.state.waiting]
            out.append({"pod": p.metadata.name, "phase": p.status.phase,
                        "ready": f"{sum(1 for s in sts if s.ready)}/{len(sts)}",
                        "restarts": sum(s.restart_count for s in sts), "waiting": why,
                        "owner": (p.metadata.owner_references or [None])[0].name if p.metadata.owner_references else ""})
        return out

    def describe_pod(self, namespace: str, name: str) -> dict[str, Any]:
        p = self.core.read_namespaced_pod(name, namespace)
        statuses = []
        for s in p.status.container_statuses or []:
            st = {"name": s.name, "ready": s.ready, "restarts": s.restart_count}
            if s.state.waiting:
                st["waiting"] = f"{s.state.waiting.reason}: {(s.state.waiting.message or '')[:300]}"
            if s.state.running:
                st["running_since"] = _age(s.state.running.started_at)
            lt = s.last_state.terminated if s.last_state else None
            if lt:
                st["last_terminated"] = f"{lt.reason} exit {lt.exit_code} {(lt.message or '')[:200]}"
            statuses.append(st)
        return {"pod": name, "namespace": namespace, "phase": p.status.phase, "node": p.spec.node_name,
                "labels": dict(p.metadata.labels or {}),
                "conditions": [f"{c.type}={c.status}" + (f" ({c.reason})" if c.reason else "") for c in p.status.conditions or []],
                "init_containers": _init_containers(p),
                "containers": [_container_spec(c) for c in p.spec.containers], "statuses": statuses,
                "volumes": _volumes(p.spec), "placement": _placement(p.spec),
                "events": self.get_events(namespace, name)[-8:]}

    def get_events(self, namespace: str, object_name: str | None = None) -> list[str]:
        evs = self.core.list_namespaced_event(namespace).items
        evs = [e for e in evs if not object_name or e.involved_object.name == object_name]
        evs.sort(key=lambda e: (e.last_timestamp or e.event_time or e.first_timestamp or 0).timestamp()
                 if (e.last_timestamp or e.event_time or e.first_timestamp) else 0)
        return [f"{e.type} {e.reason} {e.involved_object.kind}/{e.involved_object.name} (x{e.count or 1}): {(e.message or '')[:250]}"
                for e in evs[-25:]]

    def get_logs(self, namespace: str, pod: str, container: str | None = None, previous: bool = False) -> str:
        try:
            return self.core.read_namespaced_pod_log(pod, namespace, container=container, previous=bool(previous),
                                                     tail_lines=40, limit_bytes=6000)
        except Exception as e:
            missing = f"no logs: {getattr(e, 'reason', '') or str(e)[:120]}"
        if container is None and not previous:  # the app has not started: an init container may be the reason
            try:
                p = self.core.read_namespaced_pod(pod, namespace)
                for c in _init_containers(p):
                    if not c["state"].startswith("terminated: Completed"):
                        logs = self.core.read_namespaced_pod_log(pod, namespace, container=c["name"], tail_lines=40,
                                                                 limit_bytes=6000)
                        return f"[init container {c['name']}, {c['state']}]\n{logs}"
            except Exception:
                log.debug("ignored a failed best-effort step", exc_info=True)
        return missing

    # ------------------------------------------------------------- workloads
    def describe_deployment(self, namespace: str, name: str) -> dict[str, Any]:
        d = self.apps.read_namespaced_deployment(name, namespace)
        st = d.status
        return {"deployment": name, "namespace": namespace,
                "revision": (d.metadata.annotations or {}).get("deployment.kubernetes.io/revision"),
                "replicas": {"desired": d.spec.replicas, "ready": st.ready_replicas or 0, "updated": st.updated_replicas or 0,
                             "available": st.available_replicas or 0, "unavailable": st.unavailable_replicas or 0},
                "selector": dict(d.spec.selector.match_labels or {}),
                "conditions": [f"{c.type}={c.status} {c.reason}: {(c.message or '')[:200]}" for c in st.conditions or []],
                "containers": [_container_spec(c) for c in d.spec.template.spec.containers],
                "volumes": _volumes(d.spec.template.spec), "placement": _placement(d.spec.template.spec)}

    def rollout_history(self, namespace: str, name: str) -> list[dict[str, Any]]:
        rs = [r for r in self.apps.list_namespaced_replica_set(namespace).items
              if any(o.name == name for o in (r.metadata.owner_references or []))]
        rs.sort(key=lambda r: int((r.metadata.annotations or {}).get("deployment.kubernetes.io/revision", 0)))
        out = []
        for r in rs:
            c = [_container_spec(x) for x in r.spec.template.spec.containers]
            out.append({"revision": (r.metadata.annotations or {}).get("deployment.kubernetes.io/revision"),
                        "replicaset": r.metadata.name, "pods_ready": r.status.ready_replicas or 0,
                        "created": _age(r.metadata.creation_timestamp),
                        "containers": [{k: x[k] for k in ("image", "limits", "readiness", "liveness", "env_names")} for x in c]})
        return out

    def describe_service(self, namespace: str, name: str) -> dict[str, Any]:
        s = self.core.read_namespaced_service(name, namespace)
        sel = dict(s.spec.selector or {})
        ready, not_ready = [], []
        try:
            ep = self.core.read_namespaced_endpoints(name, namespace)
            for sub in ep.subsets or []:
                ready += [a.target_ref.name if a.target_ref else a.ip for a in sub.addresses or []]
                not_ready += [a.target_ref.name if a.target_ref else a.ip for a in sub.not_ready_addresses or []]
        except Exception:
            log.debug("ignored a failed best-effort step", exc_info=True)
        matching = [p.metadata.name for p in self.core.list_namespaced_pod(namespace).items
                    if sel and all((p.metadata.labels or {}).get(k) == v for k, v in sel.items())]
        return {"service": name, "selector": sel,
                "ports": [f"{p.port}->{p.target_port}/{p.protocol}" for p in s.spec.ports or []],
                "ready_endpoints": ready, "not_ready_endpoints": not_ready, "pods_matching_selector": matching}

    # ------------------------------------------------------------- policies
    def list_network_policies(self, namespace: str) -> list[dict[str, Any]]:
        out = []
        for np in self.net.list_namespaced_network_policy(namespace).items:
            sp = np.spec
            out.append({"policy": np.metadata.name, "selects": dict(sp.pod_selector.match_labels or {}) or "all pods",
                        "types": sp.policy_types, "ingress_rules": len(sp.ingress or []), "egress_rules": len(sp.egress or []),
                        "managed_by_kavach": (np.metadata.labels or {}).get("app.kubernetes.io/managed-by") == "kavach",
                        "ingress_from": [str([f.to_dict() for f in (r._from or [])])[:200] for r in sp.ingress or []],
                        "ingress_ports": [str([p.port for p in (r.ports or [])]) for r in sp.ingress or []]})
        return out

    def describe_nodes(self) -> list[dict[str, Any]]:
        return [{"node": n.metadata.name, "unschedulable": bool(n.spec.unschedulable),
                 "taints": [f"{t.key}={t.value}:{t.effect}" for t in n.spec.taints or []],
                 "conditions": [f"{c.type}={c.status}" for c in n.status.conditions or []],
                 "allocatable": {k: v for k, v in (n.status.allocatable or {}).items() if k in ("cpu", "memory", "pods")}}
                for n in self.core.list_node().items]

    def get_resource_quotas(self, namespace: str) -> dict[str, Any]:
        q = [{"quota": r.metadata.name, "hard": dict(r.status.hard or {}), "used": dict(r.status.used or {})}
             for r in self.core.list_namespaced_resource_quota(namespace).items]
        lr = [{"limitrange": r.metadata.name, "limits": [x.to_dict() for x in r.spec.limits or []]}
              for r in self.core.list_namespaced_limit_range(namespace).items]
        return {"resource_quotas": q, "limit_ranges": lr}

    # ------------------------------------------------------------------ wide views (kavach/diagnostics.py)
    def _pod_rows(self, namespace: str) -> list[dict[str, Any]]:
        rows = []
        for p in self.core.list_namespaced_pod(namespace).items:
            sts = p.status.container_statuses or []
            waiting = [s.state.waiting.reason for s in sts if s.state and s.state.waiting and s.state.waiting.reason]
            rows.append({"name": p.metadata.name, "labels": dict(p.metadata.labels or {}), "phase": p.status.phase,
                         "reason": waiting[0] if waiting else "", "age": _age_s(p.metadata.creation_timestamp),
                         "ready": bool(sts) and all(s.ready for s in sts), "node": p.spec.node_name or "",
                         "containers": [{"name": c.name, "ports": [{"name": cp.name, "containerPort": cp.container_port,
                                                                    "protocol": cp.protocol} for cp in c.ports or []]}
                                        for c in p.spec.containers]})
        return rows

    def connect(self, *, dependencies=None, latency=None, pairs=None, history=None) -> None:
        """Inputs from the rest of Kavach (set by the composition root, kavach/bootstrap.py):
        dependencies  () -> who calls whom, learned by the service-contract detector from Hubble flows
        latency       () -> server IP -> (handshake ms now, usual ms), from the tcp_handshake detector
        pairs         () -> (client IP, server IP) -> handshake ms, from the tcp_handshake detector
        history       a kavach.metric_history.MetricHistory, when Prometheus is configured"""
        if dependencies is not None:
            self.dependencies = dependencies
        if latency is not None:
            self.latency = latency
        if pairs is not None:
            self.pairs = pairs
        if history is not None:
            self.history = history

    def has_history(self) -> bool:
        return self.history is not None

    def metric_history(self, namespace: str, metric: str, workload: str | None = None, minutes: int = 60) -> dict[str, Any]:
        return self.history.history(namespace, metric, workload, minutes)

    def recent_changes(self, namespace: str, minutes: int = 60) -> dict[str, Any]:
        """Changes in time order (kavach/changes.py): field managers of the namespace's objects and the pod-template
        diff of each new Deployment revision. Secrets are not read."""
        from kavach.changes import recent_changes

        ser = self.apps.api_client.sanitize_for_serialization
        objs = []
        for kind, fn in (("Deployment", self.apps.list_namespaced_deployment), ("Service", self.core.list_namespaced_service),
                         ("ConfigMap", self.core.list_namespaced_config_map),
                         ("NetworkPolicy", self.net.list_namespaced_network_policy),
                         ("ResourceQuota", self.core.list_namespaced_resource_quota)):
            try:
                for o in fn(namespace).items:
                    d = ser(o)
                    d["kind"] = kind
                    d.pop("data", None)
                    objs.append(d)
            except Exception:
                log.debug("ignored a failed best-effort step", exc_info=True)
                continue
        rsets = [ser(r) for r in self.apps.list_namespaced_replica_set(namespace).items]
        from kubernetes import client as _c

        from kavach.changes import deploys

        custom = _c.CustomObjectsApi()
        found = {}
        for key, (group, version, plural) in {"argo": ("argoproj.io", "v1alpha1", "applications"),
                                              "flux": ("kustomize.toolkit.fluxcd.io", "v1", "kustomizations")}.items():
            try:  # GitOps tools are optional: no CRD or no right to read it means no rows
                found[key] = custom.list_cluster_custom_object(group, version, plural).get("items", [])
            except Exception:
                found[key] = []
        window = max(1, int(minutes or 60)) * 60
        return recent_changes(objs, rsets, window_s=window,
                              gitops=deploys(found["argo"], found["flux"], namespace, window_s=window))

    def check_workload_specs(self, namespace: str) -> dict[str, Any]:
        """Each workload's spec against the live cluster (kavach/spec_check.py). Secrets are not listed: Kavach
        does not read them, so a missing Secret is found from the events instead."""
        from kavach.spec_check import check_specs

        ser = self.apps.api_client.sanitize_for_serialization
        workloads = []
        for kind, fn in (("Deployment", self.apps.list_namespaced_deployment),
                         ("StatefulSet", self.apps.list_namespaced_stateful_set),
                         ("DaemonSet", self.apps.list_namespaced_daemon_set)):
            for o in fn(namespace).items:
                d = ser(o)
                d["kind"] = kind
                workloads.append(d)
        nodes = []
        for n in self.core.list_node().items:
            conds = {c.type: c.status for c in n.status.conditions or []}
            nodes.append({"name": n.metadata.name, "labels": dict(n.metadata.labels or {}),
                          "taints": [f"{t.key}{'=' + t.value if t.value else ''}:{t.effect}" for t in n.spec.taints or []],
                          "ready": conds.get("Ready") == "True", "unschedulable": bool(n.spec.unschedulable),
                          "allocatable": dict(n.status.allocatable or {})})
        services = [ser(s) for s in self.core.list_namespaced_service(namespace).items]
        pods = [{"name": p.metadata.name, "labels": dict(p.metadata.labels or {}), "node": p.spec.node_name or ""}
                for p in self.core.list_namespaced_pod(namespace).items]
        names = {}
        for kind, fn in (("serviceaccounts", self.core.list_namespaced_service_account),
                         ("configmaps", self.core.list_namespaced_config_map),
                         ("persistentvolumeclaims", self.core.list_namespaced_persistent_volume_claim)):
            try:
                names[kind] = {o.metadata.name for o in fn(namespace).items}
            except Exception:
                log.debug("ignored a failed best-effort step", exc_info=True)
                continue
        quotas = []
        try:
            for q in self.core.list_namespaced_resource_quota(namespace).items:
                quotas.append({"name": q.metadata.name, "hard": dict(q.status.hard or {}), "used": dict(q.status.used or {})})
        except Exception:
            log.debug("ignored a failed best-effort step", exc_info=True)
        names["services"] = {(s.get("metadata") or {}).get("name") for s in services} - {None}
        # the data of the ConfigMaps the workloads mount (an API gateway's route table); never Secrets
        mounted = {(v.get("configMap") or {}).get("name") for w in workloads
                   for v in (((w.get("spec") or {}).get("template") or {}).get("spec") or {}).get("volumes") or []} - {None}
        configmaps = {}
        for cm in sorted(mounted)[:20]:
            try:
                configmaps[cm] = dict(self.core.read_namespaced_config_map(cm, namespace).data or {})
            except Exception:
                log.debug("ignored a failed best-effort step", exc_info=True)
        cluster_dns = []
        try:
            ip = self.core.read_namespaced_service("kube-dns", "kube-system").spec.cluster_ip
            cluster_dns = [ip] if ip else []
        except Exception:
            log.debug("ignored a failed best-effort step", exc_info=True)
        return check_specs(workloads, nodes, services, pods, names, quotas, configmaps=configmaps,
                           cluster_dns=cluster_dns or None)

    def check_service_wiring(self, namespace: str) -> dict[str, Any]:
        from kavach.diagnostics import service_wiring

        services = []
        for s in self.core.list_namespaced_service(namespace).items:
            ready, portless = None, 0
            try:
                ep = self.core.read_namespaced_endpoints(s.metadata.name, namespace)
                ready = sum(len(sub.addresses or []) for sub in ep.subsets or [])
                portless = sum(len(sub.addresses or []) for sub in ep.subsets or [] if not sub.ports)
            except Exception:
                log.debug("ignored a failed best-effort step", exc_info=True)
            services.append({"name": s.metadata.name, "selector": dict(s.spec.selector or {}), "ready_endpoints": ready,
                             "portless_endpoints": portless,
                             "changed": _age_s(max((m.time for m in s.metadata.managed_fields or [] if m.time),
                                                   default=s.metadata.creation_timestamp)),
                             "ports": [{"name": sp.name or "", "port": sp.port, "protocol": sp.protocol,
                                        "targetPort": sp.target_port if sp.target_port is not None else sp.port}
                                       for sp in s.spec.ports or []]})
        names: set[str] = set()
        known = True
        try:
            for fn in (self.apps.list_namespaced_deployment, self.apps.list_namespaced_stateful_set,
                       self.apps.list_namespaced_daemon_set):
                names |= {o.metadata.name for o in fn(namespace).items}
        except Exception:
            log.debug("ignored a failed best-effort step", exc_info=True)
            known = False  # unknown: no "unused Service" claim
        return service_wiring(services, self._pod_rows(namespace), names if known else None)

    def node_health(self) -> dict[str, Any]:
        import datetime as _dt

        from kavach.diagnostics import node_health

        leases = {}
        try:
            from kubernetes import client as _c

            for lease in _c.CoordinationV1Api().list_namespaced_lease("kube-node-lease").items:
                if lease.spec.renew_time:
                    leases[lease.metadata.name] = int((_dt.datetime.now(_dt.timezone.utc) - lease.spec.renew_time).total_seconds())
        except Exception:
            log.debug("ignored a failed best-effort step", exc_info=True)
        nodes = []
        for n in self.core.list_node().items:
            conds = {c.type: c.status for c in n.status.conditions or []}
            ready = next((c for c in n.status.conditions or [] if c.type == "Ready"), None)
            nodes.append({"name": n.metadata.name, "ready": conds.get("Ready", "Unknown"), "conditions": conds,
                          "ready_reason": (ready.reason if ready is not None and ready.status != "True" else ""),
                          "unschedulable": bool(n.spec.unschedulable), "heartbeat_age_s": leases.get(n.metadata.name),
                          "taints": [f"{t.key}={t.value}:{t.effect}" for t in n.spec.taints or []]})
        system = []
        for p in self.core.list_namespaced_pod("kube-system").items:
            sts = p.status.container_statuses or []
            system.append({"name": p.metadata.name, "node": p.spec.node_name or "", "phase": p.status.phase,
                           "ready": bool(sts) and all(s.ready for s in sts)})
        return node_health(nodes, system)

    def resource_usage(self, namespace: str) -> dict[str, Any]:
        from kubernetes import client as _c

        from kavach.adapters.k8s_sources import cpu_cores, memory_mib
        from kavach.diagnostics import resource_usage

        usage = {}
        try:
            for item in _c.CustomObjectsApi().list_namespaced_custom_object("metrics.k8s.io", "v1beta1", namespace, "pods")["items"]:
                cs = item.get("containers", [])
                usage[item["metadata"]["name"]] = (sum(cpu_cores(c["usage"]["cpu"]) for c in cs) * 1000,
                                                   sum(memory_mib(c["usage"]["memory"]) for c in cs))
        except Exception:
            log.debug("ignored a failed best-effort step", exc_info=True)
        rows = []
        # handshake times per server IP from Hubble (the tcp_handshake detector), set by the composition root
        lat = self.latency() if callable(getattr(self, "latency", None)) else {}
        for p in self.core.list_namespaced_pod(namespace).items:
            req = [c.resources.requests or {} for c in p.spec.containers]
            lim = [c.resources.limits or {} for c in p.spec.containers]
            cpu, mem = usage.get(p.metadata.name, (None, None))
            rows.append({"pod": p.metadata.name, "cpu_m": round(cpu) if cpu is not None else None,
                         "cpu_request_m": round(sum(cpu_cores(r.get("cpu")) for r in req) * 1000) or None,
                         "cpu_limit_m": round(sum(cpu_cores(x.get("cpu")) for x in lim) * 1000) or None,
                         "mem_mi": round(mem, 1) if mem is not None else None,
                         "mem_limit_mi": round(sum(memory_mib(x.get("memory")) for x in lim), 1) or None,
                         "service": (p.metadata.labels or {}).get("app") or None})
            hs = lat.get(p.status.pod_ip or "")
            if hs:
                rows[-1]["latency_ms"], rows[-1]["latency_base_ms"] = hs
        return resource_usage(rows)

    def error_summary(self, namespace: str) -> dict[str, Any]:
        from kavach.diagnostics import error_summary

        logs = {}
        for p in self.core.list_namespaced_pod(namespace).items[:40]:
            try:
                logs[p.metadata.name] = self.core.read_namespaced_pod_log(p.metadata.name, namespace, tail_lines=200,
                                                                          container=p.spec.containers[0].name)
            except Exception:
                log.debug("ignored a failed best-effort step", exc_info=True)
                continue
        return error_summary(logs)
