"""A taxonomy of Kubernetes fault types, each with a one-line meaning the investigator uses to name the fault.

The names are the 57 fault types of the public Cloud-OpsBench benchmark (arXiv 2603.00468), which cover the faults a
cluster operator meets most: admission, scheduling, start-up, runtime, service routing, performance, node components
and code defects. The meanings are Kavach's own, written so that two near names can be told apart from the evidence.
A report that names one of these types can be routed and counted (eval §36).
"""
from __future__ import annotations

from typing import Iterable

GROUPS: dict[str, dict[str, str]] = {
    "admission (refused)": {
        "namespace_cpu_quota_exceeded": "CPU quota full", "namespace_memory_quota_exceeded": "memory quota full",
        "namespace_pod_quota_exceeded": "pod-count quota full", "namespace_service_quota_exceeded": "Service quota full",
        "namespace_storage_quota_exceeded": "storage quota full", "missing_service_account": "ServiceAccount missing",
    },
    "scheduling (Pending)": {
        "node_selector_mismatch": "nodeSelector fits no node", "node_affinity_mismatch": "node affinity fits no node",
        "node_cordon_mismatch": "fitting nodes cordoned", "taint_toleration_mismatch": "fitting nodes tainted",
        "pod_anti_affinity_conflict": "anti-affinity leaves no node", "cpu_capacity_mismatch": "CPU request > node",
        "memory_capacity_mismatch": "memory request > node", "pvc_selector_mismatch": "claim selector fits no volume",
        "pvc_storage_class_mismatch": "claim storage class wrong", "pvc_access_mode_mismatch": "claim access mode wrong",
        "pvc_capacity_mismatch": "claim bigger than volume", "pv_binding_occupied": "volume bound elsewhere",
    },
    "start-up": {
        "incorrect_image_reference": "image name/tag not found", "image_registry_dns_failure": "registry host does not resolve",
        "missing_image_pull_secret": "registry refuses pull (401/403)", "missing_secret_binding": "mounted Secret missing",
        "volume_mount_permission_denied": "volume write denied", "deployment_zero_replicas": "scaled to 0",
    },
    "runtime": {
        "liveness_probe_incorrect_port": "liveness on wrong port", "liveness_probe_incorrect_protocol": "liveness wrong protocol",
        "liveness_probe_incorrect_timing": "liveness too early/short", "readiness_probe_incorrect_port": "readiness on wrong port",
        "readiness_probe_incorrect_protocol": "readiness wrong protocol", "container_memory_limit_too_low": "OOMKilled",
        "db_connection_exhaustion": "the DATABASE has no free connections (Too many connections); culprit: the database",
        "db_readonly_mode": "the DATABASE is read-only; culprit: the database",
        "mysql_invalid_credentials": "a CLIENT's DB login is wrong (Access denied); culprit: that client",
        "mysql_invalid_port": "a CLIENT's DB address/port is wrong (link failure, refused); culprit: that client",
    },
    "routing": {
        "service_selector_mismatch": "Service selector fits no pod", "service_port_mapping_mismatch": "Service targetPort wrong",
        "service_protocol_mismatch": "Service protocol wrong", "service_env_var_address_mismatch": "a CALLER's address variable wrong",
        "service_dns_resolution_failure": "a pod's DNS settings (dnsPolicy None) stop Service names resolving", "service_sidecar_port_conflict": "sidecar takes the port",
        "gateway_misrouted": "an API gateway's route sends a path to the wrong backend; culprit: the gateway",
    },
    "performance (code unchanged)": {
        "pod_cpu_overload": "one pod's CPU far above usual", "pod_network_delay": "one pod slow, CPU normal",
        "node_network_delay": "services on one node slow", "node_network_packet_loss": "one node loses packets",
    },
    "node components": {
        "kubelet_unavailable": "kubelet down (NotReady)", "kube_proxy_unavailable": "kube-proxy down",
        "containerd_unavailable": "container runtime down", "kube_scheduler_unavailable": "scheduler down",
    },
    "code (only if the source diff shows it)": {
        "code_artificial_delay": "new sleep", "code_busy_loop": "new busy loop", "code_excessive_file_reads": "new repeated file reads",
        "code_excessive_file_writes": "new repeated file writes", "code_memory_leak": "new memory leak",
        "code_missing_parameter": "new code drops or blanks a needed parameter or field (left out, or set to \"\")",
        "code_wrong_argument_order": "new code passes two arguments in swapped order",
        "code_wrong_return": "new code returns a wrong value or a false error after the work",
    },
}

ALL: dict[str, str] = {k: v for g in GROUPS.values() for k, v in g.items()}


def prompt(names: Iterable[str] | None = None) -> str:
    """The taxonomy as compact text for the system prompt (only the given names, if any; unknown names are listed
    without a meaning)."""
    keep = set(names) if names is not None else set(ALL)
    lines: list[str] = []
    for group, items in GROUPS.items():
        part = [f"{k}={v}" for k, v in items.items() if k in keep]
        if part:
            lines.append(f"- {group}: " + "; ".join(part))
    extra = sorted(keep - set(ALL))
    if extra:
        lines.append("- other: " + ", ".join(extra))
    return "\n".join(lines)
