"""Runtime sensor: what processes in containers DO, from Tetragon's eBPF events (process_exec, process_kprobe).

Hubble sees connections; it cannot see a shell spawned inside a pod, a read of /etc/shadow, a container escape or a
miner. Tetragon reports those from the kernel. High-precision rules only (each one names the process and the pod):

  SensitiveFileRead   a process reads /etc/shadow, /etc/sudoers, SSH keys, or the service-account token while it is
                      not the workload's own program (not in the container's init tree, or a shell tool such as cat):
                      from a file-read event that names the pod, or from the path in a started process's arguments
  EscapeAttempt       nsenter, unshare, chroot, mount, insmod/modprobe, or arguments with /proc/1/root or
                      /var/run/docker.sock: the classic ways out of a container
  ReverseShell        nc/ncat/socat with a program to run (-e, -c, --exec, exec:), "/dev/tcp/" or an interactive
                      shell ("sh -i") in the arguments: a shell sent outward. A plain port check ("nc -z") is not one
                      (found live, 2026-12-09: the shop's health check ran "nc -z" 109 times in 10 minutes)
  AttackTool          nmap, masscan, hydra, sqlmap and similar inside a workload
  CryptoMiner         xmrig, minerd, or "stratum+tcp" in the arguments

Arguments are written by whoever started the process (an attacker): they are evidence, screened like any other text.
The fix for each is isolate_pod (HIGH risk: a person approves).
"""
from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence

from kavach.detectors.base import Detector
from kavach.domain.models import Domain, Signal, Subject, SubjectKind

# The token is a symlink (..data/token), and the kernel may report the kubelet's host path
# (/var/lib/kubelet/pods/<uid>/volumes/kubernetes.io~projected/kube-api-access-x/..2026_12_09.../token): both forms match.
SENSITIVE = re.compile(r"/etc/shadow\b|/etc/sudoers\b|/root/\.ssh/|/\.ssh/id_|/secrets/kubernetes\.io/serviceaccount/"
                       r"(\.\.[^/]+/)?token\b|kube-api-access-[^/]+/(\.\.[^/]+/)?token\b")
SHELL_TOOLS = {"cat", "head", "tail", "less", "more", "base64", "xxd", "od", "cp", "dd", "sh", "bash", "ash", "dash", "zsh",
               "curl", "wget", "strings", "grep", "awk", "sed", "tar", "python", "python3", "perl"}
SHELL_EXEC = re.compile(r"(^|\s)-(e|c)\s|--(sh-)?exec\b|\bexec:|\bsystem:")
ESCAPE_BIN = {"nsenter", "unshare", "chroot", "mount", "insmod", "modprobe", "setcap", "capsh"}
ESCAPE_ARGS = ("/proc/1/root", "/var/run/docker.sock", "/run/containerd/containerd.sock", "release_agent")
SHELL_OUT_BIN = {"nc", "ncat", "netcat", "socat", "telnet"}
ATTACK_BIN = {"nmap", "masscan", "hydra", "sqlmap", "nikto", "zmap", "john", "hashcat"}
MINER_BIN = {"xmrig", "minerd", "cpuminer", "ethminer"}


@dataclass(frozen=True)
class RuntimeEvent:
    kind: str            # "exec" or "file"
    namespace: str
    pod: str
    container: str
    binary: str
    arguments: str
    parent: str = ""
    path: str = ""       # file events
    workload_binary: str = ""  # the container's first program, when known
    in_init_tree: bool = False  # Tetragon: part of the container's own process tree (not started by `kubectl exec`)


@dataclass(frozen=True)
class RuntimeBatch:
    events: Sequence[RuntimeEvent]


def parse(line: str) -> Optional[RuntimeEvent]:
    """One Tetragon JSON event -> RuntimeEvent (None for events without a pod or of another type)."""
    try:
        e = json.loads(line)
    except ValueError:
        return None
    body = e.get("process_exec") or e.get("process_kprobe")
    if not body:
        return None
    proc = body.get("process") or {}
    pod = proc.get("pod") or {}
    if not pod.get("name"):
        return None
    path = ""
    if "process_kprobe" in e:
        for a in body.get("args") or []:
            p = (a.get("file_arg") or a.get("path_arg") or {}).get("path")
            if p:
                path = p
                break
        if not path:
            return None
    init = bool(proc.get("in_init_tree")) or "inInitTree" in str(proc.get("flags", ""))
    return RuntimeEvent("file" if path else "exec", pod.get("namespace", ""), pod["name"],
                        (pod.get("container") or {}).get("name", ""), proc.get("binary", ""),
                        str(proc.get("arguments", ""))[:300], (body.get("parent") or {}).get("binary", ""), path,
                        in_init_tree=init)


class TetragonSource:
    """Reads Tetragon's JSON events with `kubectl logs` (the export-stdout container of its DaemonSet)."""

    def __init__(self, namespace: str = "kube-system", context: Optional[str] = None, since: str = "30s"):
        self.namespace, self.context, self.since = namespace, context, since

    def poll(self) -> List[RuntimeEvent]:
        cmd = ["kubectl"] + (["--context", self.context] if self.context else []) + [
            "-n", self.namespace, "logs", "ds/tetragon", "-c", "export-stdout", f"--since={self.since}"]
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        return [ev for ev in (parse(line) for line in out.stdout.splitlines()) if ev is not None]


def _foreign(ev: RuntimeEvent, name: str) -> bool:
    """Not the workload's own program: started from outside the container's init tree (kubectl exec, an injected
    process), or a shell tool. The app's own client library reads its token all the time; that is not an alarm."""
    own = ev.workload_binary.rsplit("/", 1)[-1] if ev.workload_binary else ""
    return (not ev.in_init_tree or name in SHELL_TOOLS) and name != own


def classify(ev: RuntimeEvent) -> Optional[str]:
    name = ev.binary.rsplit("/", 1)[-1]
    args = ev.arguments
    if ev.kind == "file":
        return "SensitiveFileRead" if SENSITIVE.search(ev.path) and _foreign(ev, name) else None
    if name in MINER_BIN or "stratum+tcp" in args:
        return "CryptoMiner"
    if name in ESCAPE_BIN or any(a in args for a in ESCAPE_ARGS):
        return "EscapeAttempt"
    if ((name in SHELL_OUT_BIN and SHELL_EXEC.search(args)) or "/dev/tcp/" in args
            or re.search(r"\b(sh|bash)\s+-i\b", args)):
        return "ReverseShell"
    if name in ATTACK_BIN:
        return "AttackTool"
    if SENSITIVE.search(args) and _foreign(ev, name):
        return "SensitiveFileRead"
    return None


class RuntimeSensorDetector(Detector):
    name = "runtime_sensor"
    domain = Domain.NETWORK
    consumes = RuntimeBatch

    def __init__(self, repo=None):
        super().__init__(repo)

    def _load(self) -> None:
        pass

    def _detect(self, batch: RuntimeBatch) -> List[Signal]:
        out: Dict[tuple, Signal] = {}
        for ev in batch.events:
            label = classify(ev)
            if label is None:
                continue
            key = (ev.namespace, ev.pod, label)
            if key in out:
                continue
            out[key] = Signal(self.name, Domain.NETWORK, Subject(SubjectKind.POD, ev.pod, ev.namespace), 1.0, True, label,
                              {"binary": ev.binary, "arguments": ev.arguments, "parent": ev.parent, "path": ev.path,
                               "container": ev.container,
                               "meaning": {"SensitiveFileRead": "a process read a secret file it should not read",
                                           "EscapeAttempt": "a process tried a known way out of the container",
                                           "ReverseShell": "a shell or a relay connected outward from the pod",
                                           "AttackTool": "an attack tool runs inside the workload",
                                           "CryptoMiner": "a crypto miner runs inside the workload"}[label]})
        return list(out.values())
