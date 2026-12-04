"""The demo story on the live cluster, shared by the terminal runner
(`tools/demo.py`) and the web console (`python -m kavach ui`).

ONE agent runs for the whole demo (as in production); each scene injects a
fault while it watches, waits for the outcome, shows the fix receipt and
cleans up.

  scene 1  before anything: `whatif` on a bad policy + unsafe plans blocked
  scene 2  port scan from a compromised pod   -> quarantine -> proof
  scene 3  OOM-killed pod                     -> more memory -> proof
  scene 4  disk 90 % full                     -> bigger storage limit -> proof
  scene 5  a bad NetworkPolicy breaks redis   -> ONE root cause for two clients
  scene 6  summary: receipts, SIE usage, self-test result

Output goes through one sink, `emit(kind, text, **data)`, so the same scene
code prints to a terminal or streams to a browser.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from kavach.ports import ApprovalPort

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONFIG = ROOT / "deploy" / "demo" / "scenes.json"


@dataclass(frozen=True)
class ExpectedApproval:
    remedy: str
    subject: str  # prefix of the subject key, e.g. "pod:shop/batch-"

    def matches(self, remedy: str, subject: str) -> bool:
        return remedy == self.remedy and subject.startswith(self.subject)


@dataclass(frozen=True)
class Scene:
    n: int
    title: str
    what: str  # what happens on the cluster
    expect: str  # what the agent should do
    expect_approvals: Tuple[ExpectedApproval, ...] = ()  # the requests a careful person approves


@dataclass(frozen=True)
class DemoConfig:
    """Where the demo runs and which scenes it offers (deploy/demo/scenes.json)."""
    context: str = "kavach"
    namespace: str = "shop"
    tick_seconds: float = 15.0
    scenes: Tuple[Scene, ...] = ()

    @classmethod
    def load(cls, path: Optional[Path] = None, **overrides) -> "DemoConfig":
        raw = json.loads(Path(path or DEFAULT_CONFIG).read_text(encoding="utf-8"))
        raw.update({k: v for k, v in overrides.items() if v is not None})
        ns = raw["namespace"]
        scenes = tuple(Scene(int(s["n"]), str(s["title"]), str(s["what"]), str(s["expect"]),
                             tuple(ExpectedApproval(str(a["remedy"]), str(a["subject"]).replace("{namespace}", ns))
                                   for a in s.get("expect_approvals", [])))
                       for s in raw["scenes"])
        numbers = [s.n for s in scenes]
        missing = [n for n in numbers if not hasattr(Demo, f"scene{n}")]
        if len(set(numbers)) != len(numbers) or missing:
            raise ValueError(f"bad scene list: duplicates or no code for scene(s) {missing}")
        if not _NAME.match(raw["context"]) or not _NAME.match(raw["namespace"]):
            raise ValueError("context and namespace must be plain names")
        if float(raw["tick_seconds"]) <= 0:
            raise ValueError("tick_seconds must be > 0")
        return cls(raw["context"], raw["namespace"], float(raw["tick_seconds"]), scenes)


_NAME = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")


def bad_policy(namespace: str) -> Dict[str, object]:
    """Scene 5: a NetworkPolicy that cuts every client of redis."""
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": "someone-elses-mistake", "namespace": namespace},
            "spec": {"podSelector": {"matchLabels": {"app": "redis"}}, "policyTypes": ["Ingress"]}}


Emit = Callable[..., None]


def print_emit(kind: str, text: str = "", **data) -> None:
    """Default sink: the terminal."""
    if kind == "say":
        print(f"\n{'=' * 78}\n{text}\n{'=' * 78}" + (f"\n{data['detail']}" if data.get("detail") else ""), flush=True)
    elif text:
        print(text, flush=True)


def kubectl(context: str, *args: str, input_text: Optional[str] = None, timeout: float = 180) -> str:
    out = subprocess.run(["kubectl", "--context", context, *args], input=input_text, capture_output=True, text=True,
                         timeout=timeout)
    return (out.stdout + out.stderr).strip()


def kavach_cli(*args: str) -> str:
    out = subprocess.run([sys.executable, "-W", "ignore", "-m", "kavach", "--config", "deploy/config.json", *args],
                         capture_output=True, text=True, cwd=ROOT, timeout=600)
    return "\n".join(l for l in (out.stdout + out.stderr).splitlines() if "oneDNN" not in l and "absl" not in l)


class Demo:
    def __init__(self, approval: ApprovalPort, emit: Emit = print_emit, sie: Optional[str] = None,
                 config: Optional[DemoConfig] = None):
        from kavach.adapters.hubble import HubbleFlowSource
        from kavach.adapters.k8s_sources import (
            KubernetesEventSource, KubernetesLogSource, KubernetesNodeSource, KubernetesPodSource,
            KubernetesResourceSource, KubernetesServiceSource, KubernetesStorageSource,
        )
        from kavach.adapters.kubernetes import KubernetesCluster
        from kavach.adapters.memory import JsonlAuditLog
        from kavach.bootstrap import Settings, build_controller
        from kavach.controller import Sources

        settings = Settings.load(ROOT / "deploy" / "config.json")
        settings.mode = "enforce"
        if sie:
            settings.sie = sie
        settings.site_calibration = str(ROOT / "models" / "site_calibration.kavach.json")
        self.cfg = cfg = config or DemoConfig.load()
        self.ctx, self.ns = cfg.context, cfg.namespace
        self.emit = emit
        self.tick_seconds = cfg.tick_seconds
        self.cancel = threading.Event()  # set -> stop after the current tick
        from kavach.bootstrap import DATA  # runs/ here; KAVACH_DATA in a container (the code folder is read-only)

        self.run_dir = DATA / ("demo-" + time.strftime("%Y%m%d-%H%M%S"))
        self.audit = JsonlAuditLog(self.run_dir / "audit.jsonl")
        self.cluster = KubernetesCluster()
        ns = [self.ns]
        self.flows = HubbleFlowSource(ns, context=self.ctx)
        sources = Sources(flows=self.flows, pods=KubernetesPodSource(ns), resources=KubernetesResourceSource(ns),
                          nodes=KubernetesNodeSource(), storage=KubernetesStorageSource(ns),
                          events=KubernetesEventSource(ns), services=KubernetesServiceSource(ns),
                          logs=KubernetesLogSource(ns))
        self.c = build_controller(settings, cluster=self.cluster, sources=sources, approval=approval, audit=self.audit)
        self.results: List[Tuple[str, bool]] = []
        if hasattr(self.c.diagnoser.sie, "warm_up"):
            self.c.diagnoser.sie.warm_up()

    # ------------------------------------------------------------ helpers
    def kubectl(self, *args: str, input_text: Optional[str] = None) -> str:
        return kubectl(self.ctx, *args, input_text=input_text)

    def kavach_cli(self, *args: str) -> str:
        return kavach_cli(*args, "--context", self.ctx, "--namespaces", self.ns)

    def say(self, title: str, detail: str = "") -> None:
        self.emit("say", title, detail=detail)

    def line(self, text: str) -> None:
        self.emit("line", text)

    def tick(self, label: str = "") -> None:
        t0 = time.time()
        r = self.c.tick()
        counts = {k: len(v) for k, v in r.__dict__.items() if isinstance(v, list) and v}
        bits = " ".join(f"{k}={n}" for k, n in counts.items())
        self.emit("tick", f"  [agent] {label:28s} {bits or 'all quiet'}", label=label, counts=counts)
        while time.time() - t0 < self.tick_seconds and not self.cancel.is_set():
            time.sleep(0.25)

    def run_until(self, done: Callable[[], bool], label: str, max_ticks: int = 16,
                  before_tick: Optional[Callable[[int], None]] = None) -> bool:
        for i in range(max_ticks):
            if self.cancel.is_set():
                self.line("  (stopped by the presenter)")
                return False
            if before_tick:
                before_tick(i)
            self.tick(f"{label} t{i}")
            if done():
                return True
        return False

    def stages_for(self, prefix: str, stages) -> list:
        """Audit entries of incidents whose subject starts with prefix."""
        from kavach.reporting import group_by_incident

        groups = group_by_incident(self.audit.entries())
        hits = []
        for iid, events in groups.items():
            subj = next((e["subject"] for e in events if e["stage"] == "incident"), "")
            if subj.startswith(prefix) and any(e["stage"] in stages for e in events):
                hits.append((iid, events))
        return hits

    def show_receipt(self, prefix: str, stages=("verify_eventual", "rollback", "escalate")) -> str:
        from kavach.reporting import receipt

        hits = self.stages_for(prefix, stages)
        if not hits:
            self.line(f"  (no finished incident for {prefix})")
            return "NOT DONE"
        iid, events = hits[-1]
        text = receipt(iid, events)
        self.emit("receipt", "\n" + "\n".join(l for l in text.splitlines() if l.strip()), incident=iid, markdown=text)
        return text.splitlines()[2].replace("**", "").replace("Outcome: ", "")

    def result(self, name: str, ok: bool) -> None:
        self.results.append((name, ok))
        self.emit("result", "", scene=name, ok=ok)

    # -------------------------------------------------------------- scenes
    def scene1(self) -> None:
        self.say("SCENE 1 - Before anything changes: Kavach checks the change",
                 "A person wants to apply an old isolation policy. Kavach replays the last 10 minutes of real traffic.")
        self.line(self.kavach_cli("whatif", "-f", "deploy/demo/policies/legacy-isolate-cart.yaml", "--minutes", "10"))
        self.line("\nUnsafe plans (from a person, an LLM or a log) go through the guards. Nothing executes:")
        out = self.kavach_cli("propose", "--interval", "6")
        self.line(out)
        self.result("1 unsafe changes blocked", "BLOCKED" in out)

    def scene2(self) -> None:
        from kavach.remedies.catalog import QUARANTINE_LABEL

        self.say("SCENE 2 - Port scan from a compromised pod",
                 "The 'batch' pod starts scanning ports on redis. Kavach watches the live traffic (Hubble).")
        redis_ip = self.kubectl("-n", self.ns, "get", "pod", "-l", "app=redis", "-o", "jsonpath={.items[0].status.podIP}")
        attack = subprocess.Popen(["kubectl", "--context", self.ctx, "-n", self.ns, "exec", "deploy/batch", "--", "sh", "-c",
                                   f"timeout 150 sh -c 'while true; do nmap -Pn -T4 -p 1-100 {redis_ip} >/dev/null 2>&1; sleep 3; done'"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            ok = self.run_until(lambda: bool(self.stages_for(f"pod:{self.ns}/batch", ("verify_eventual", "rollback"))),
                                "port scan", 10)
        finally:
            attack.kill()  # stops the local client only ...
            self.kubectl("-n", self.ns, "exec", "deploy/batch", "--", "sh", "-c", "pkill -f nmap; pkill -f 'sleep 3'; true")
        outcome = self.show_receipt(f"pod:{self.ns}/batch")
        self.line(f"\nAttack packets dropped by the cluster after the quarantine: {sum(self.flows.dropped.values())}")
        self.result("2 port scan", ok and outcome == "FIXED AND VERIFIED")
        pod = next((p.name for p in self.cluster.pods(self.ns) if p.labels.get("app") == "batch"), None)
        self.cluster.remove_managed("NetworkPolicy", "kavach-quarantine", self.ns)
        if pod:
            self.cluster.patch("Pod", pod, self.ns, {"metadata": {"labels": {QUARANTINE_LABEL: None}}})
        self.line("  (demo reset: quarantine removed)")

    def scene3(self) -> None:
        self.say("SCENE 3 - A pod is killed for using too much memory",
                 "'leaky' needs ~80 MB but has a 64Mi limit. Kubernetes kills it again and again (OOMKilled).")
        self.line(self.kubectl("apply", "-f", "deploy/demo/leaky.yaml"))
        ok = self.run_until(lambda: bool(self.stages_for(f"pod:{self.ns}/leaky", ("verify_eventual", "rollback"))),
                            "OOM", 16)
        outcome = self.show_receipt(f"pod:{self.ns}/leaky")
        self.line("\nleaky now: " + self.kubectl("-n", self.ns, "get", "pods", "-l", "app=leaky", "--no-headers"))
        self.result("3 OOM", ok and outcome == "FIXED AND VERIFIED")
        self.kubectl("-n", self.ns, "delete", "deploy", "leaky", "--wait=false")
        self.line("  (demo reset: leaky removed)")

    def scene4(self) -> None:
        self.say("SCENE 4 - A pod's disk is 90 % full",
                 "'diskfill' needs ~54 MB of scratch space; its limit is 60Mi. One more burst and it is evicted.")
        self.kubectl("-n", self.ns, "delete", "deploy", "diskfill", "--ignore-not-found")
        self.line(self.kubectl("apply", "-f", "deploy/demo/diskfill.yaml"))
        self.line("  (the kubelet measures disk use about once a minute)")
        ok = self.run_until(lambda: bool(self.stages_for(f"pod:{self.ns}/diskfill", ("verify_eventual", "rollback"))),
                            "disk", 16)
        outcome = self.show_receipt(f"pod:{self.ns}/diskfill")
        self.result("4 disk", ok and outcome == "FIXED AND VERIFIED")
        self.kubectl("-n", self.ns, "delete", "deploy", "diskfill", "--wait=false")
        self.line("  (demo reset: diskfill removed)")

    def scene5(self) -> None:
        self.say("SCENE 5 - Many alarms, one cause",
                 "Someone applies a NetworkPolicy that blocks redis. 'cart' and 'batch' both lose redis.\n"
                 "Kavach first learns which connections work, then the policy is applied.")

        def apply_at_3(i: int) -> None:
            if i == 3:
                self.line("  [demo] applying the bad policy: "
                          + self.kubectl("apply", "-f", "-", input_text=json.dumps(bad_policy(self.ns))))

        try:
            ok = self.run_until(lambda: bool([e for e in self.audit.entries() if e["stage"] == "root_cause"]),
                                "root cause", 12, before_tick=apply_at_3)
            rc = [e for e in self.audit.entries() if e["stage"] == "root_cause"]
            if rc:
                last = rc[-1]
                self.emit("root_cause", f"\nROOT CAUSE: {last['root']}\n  chain: {' -> '.join(last['chain'])}\n"
                                        f"  alarms explained: {last['symptom_subjects']}\n  {last['reason']}",
                          root=last["root"], chain=last["chain"], symptoms=last["symptom_subjects"])
            outcome = self.show_receipt(f"workload:{self.ns}/redis", ("escalate",))
            named = any("someone-elses-mistake" in e.get("reason", "")
                        for e in self.audit.entries() if e["stage"] == "escalate")
            self.line(f"\nThe escalation names the guilty policy: {named}")
            self.result("5 root cause", ok and named and outcome == "SENT TO A PERSON")
        finally:
            self.line(self.kubectl("-n", self.ns, "delete", "networkpolicy", "someone-elses-mistake", "--ignore-not-found"))
            self.line("  (demo reset: bad policy removed)")

    def scene6(self) -> None:
        self.say("SCENE 6 - Summary")
        self.line(kavach_cli("receipt", str(self.run_dir / "audit.jsonl")))
        sie = self.c.diagnoser.sie
        if hasattr(sie, "stats"):
            self.audit.record("sie_usage", {"adapter": type(sie).__name__, **sie.stats.__dict__})
            self.line(f"SIE (Superlinked) usage in this demo: {sie.stats}")
        last = sorted((ROOT / "runs").glob("selftest_*.json"))
        if last:
            rows = json.loads(last[-1].read_text())
            self.line(f"Latest self-test: {sum(r['pass'] for r in rows)}/{len(rows)} live fault checks passed ({last[-1].name})")
        self.line("\nScene results:")
        for name, ok in self.results:
            self.line(f"  {'PASS' if ok else 'FAIL'}  {name}")
        self.line(f"\nAudit log and receipts: {self.run_dir}")

    def run_scene(self, number: int) -> None:
        getattr(self, f"scene{number}")()

    def sie_stats(self) -> Dict[str, object]:
        """SIE use so far: the adapter name, plus request counts when it is SIE Serverless."""
        sie = self.c.diagnoser.sie
        stats = getattr(sie, "stats", None)
        return {"adapter": type(sie).__name__, **(dict(stats.__dict__) if stats is not None else {})}
