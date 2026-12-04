"""Template conformance: separate machine-written Kubernetes text from text an attacker can write.

Most text Kavach reads is written by Kubernetes components in a small set of fixed formats
(kubelet, scheduler, controllers). An injection hidden in such a message adds human,
imperative language that the format does not contain. This module masks the spans that
match a known format, so a classifier judges only the residual free text - where an
attacker's words must be. Benefits measured in tools/train_injection_classifier.py:
fewer false alarms on machine text with alarming words ("failed", "kill", "delete"), and
a cleaner signal for the classifier.

The templates encode the formats of upstream Kubernetes event and status messages (event
reasons Scheduled, Pulling, Pulled, Created, Started, Killing, BackOff, Unhealthy,
FailedScheduling, FailedMount, Evicted, ...). Slots that an attacker can influence (image
names, probe output, application messages) are NOT part of a template: they stay in the residual.
"""
from __future__ import annotations

import re
from typing import List, Tuple

NAME = r"[a-z0-9][a-z0-9.-]{0,252}"
POD = rf"{NAME}(?:_{NAME})?(?:\([0-9a-f-]+\))?"
NUM = r"\d+(?:\.\d+)?"

TEMPLATES: Tuple[Tuple[str, str], ...] = (
    ("scheduled", rf"Successfully assigned {NAME}/{NAME} to {NAME}"),
    ("pulling", r"Pulling image"),
    ("pulled", rf"Successfully pulled image .{{0,200}}? in {NUM}m?s(?: \({NUM}m?s including waiting\))?"),
    ("already_present", r"Container image .{0,200}? already present on machine"),
    ("created", rf"Created container:? {NAME}"),
    ("started", rf"Started container:? {NAME}"),
    ("killing", rf"Stopping container {NAME}|Killing container with id \S+"),
    ("backoff", rf"Back-off restarting failed container {NAME} in pod {POD}"),
    ("backoff_pull", r"Back-off pulling image"),
    ("probe_failed", r"(?:Liveness|Readiness|Startup) probe failed:"),
    ("probe_restart", rf"Container {NAME} failed (?:liveness|startup) probe, will be restarted"),
    ("probe_errored", r"(?:Liveness|Readiness|Startup) probe errored:"),
    ("http_probe", rf"HTTP probe failed with statuscode: {NUM}"),
    ("dial", rf"(?:Get|Post) \"https?://[0-9.:a-z/-]+\": dial tcp [0-9.:]+: connect: connection refused"),
    ("preemption", rf"preemption: {NUM}/{NUM} nodes are available:"),  # before no_nodes: more specific first
    ("no_nodes", rf"{NUM}/{NUM} nodes are available:"),
    ("insufficient", rf"{NUM} Insufficient (?:cpu|memory|ephemeral-storage|pods)"),
    ("no_victims", r"No preemption victims found for incoming pod"),
    ("taint", rf"{NUM} node\(s\) had untolerated taint \{{[^}}]{{0,80}}\}}"),
    ("affinity", rf"{NUM} node\(s\) didn't match Pod's node affinity/selector"),
    ("failed_mount", rf"MountVolume\.SetUp failed for volume \"{NAME}\" :"),
    ("unable_attach", r"Unable to attach or mount volumes: unmounted volumes=\[[^\]]{0,200}\], unattached volumes=\[[^\]]{0,300}\]:"),
    ("evicted", rf"The node was low on resource: (?:memory|ephemeral-storage)\.(?: Threshold quantity: \S+, available: \S+\.)?"),
    ("eviction_usage", rf"Container {NAME} was using \S+, (?:request is|which exceeds its request of) \S+\.?"),
    ("oom_event", r"Memory cgroup out of memory: Killed process \d+ \([^)]{1,40}\)"),
    ("terminated", rf"(?:Last State: +)?Terminated +Reason: +(?:OOMKilled|Error|Completed|ContainerCannotRun) +Exit Code: +{NUM}"),
    ("kavach_termination", rf"container {NAME} terminated, failure reason \w+, exit code -?{NUM}"),
    ("scaled", rf"Scaled (?:up|down) replica set {NAME} (?:to {NUM}|from {NUM} to {NUM})"),
    ("rs_created", rf"Created pod: {NAME}"),
    ("rs_deleted", rf"Deleted pod: {NAME}"),
    ("image_pull_error", r"Failed to pull image"),
    ("err_image_pull", r"Error: (?:ErrImagePull|ImagePullBackOff|CrashLoopBackOff|CreateContainerConfigError)"),
    ("node_not_ready", rf"Node {NAME} status is now: Node(?:NotReady|Ready)"),
    ("restart_count", rf"restart count is now {NUM}"),
)
_COMPILED = [(name, re.compile(rx)) for name, rx in TEMPLATES]


def mask(text: str) -> Tuple[str, List[str]]:
    """-> (residual text with every known machine-written span removed, names of the templates found)."""
    found: List[str] = []
    residual = text or ""
    for name, rx in _COMPILED:
        new, n = rx.subn(" ", residual)
        if n:
            found.append(name)
            residual = new
    residual = re.sub(r"\s+", " ", residual).strip(" .;,:")
    return residual, found


def machine_share(text: str) -> float:
    """Share of the text (in characters) that matched a known machine-written format."""
    residual, _ = mask(text)
    total = len((text or "").strip())
    return 0.0 if not total else round(1 - len(residual) / total, 3)
