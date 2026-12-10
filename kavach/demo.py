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
from typing import Callable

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
    expect_approvals: tuple[ExpectedApproval, ...] = ()  # the requests a careful person approves


@dataclass(frozen=True)
class DemoConfig:
    """Where the demo runs and which scenes it offers (deploy/demo/scenes.json)."""
    context: str = "kavach"
    namespace: str = "shop"
    tick_seconds: float = 15.0
    scenes: tuple[Scene, ...] = ()

    @classmethod
    def load(cls, path: Path | None = None, **overrides) -> DemoConfig:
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


def bad_policy(namespace: str) -> dict[str, object]:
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


def kubectl(context: str, *args: str, input_text: str | None = None, timeout: float = 180) -> str:
    out = subprocess.run(["kubectl", "--context", context, *args], input=input_text, capture_output=True, text=True,
                         timeout=timeout)
    return (out.stdout + out.stderr).strip()


def kavach_cli(*args: str) -> str:
    out = subprocess.run([sys.executable, "-W", "ignore", "-m", "kavach", "--config", "deploy/config.json", *args],
                         capture_output=True, text=True, cwd=ROOT, timeout=600)
    return "\n".join(l for l in (out.stdout + out.stderr).splitlines() if "oneDNN" not in l and "absl" not in l)


SYN_FLOOD = chr(10).join([  # random source ports, about 2,000 SYN per second (the rule needs 200 in a 15 s poll)
    "import sys, time",
    "from scapy.all import IP, TCP, RandShort, send",
    "while True:",
    "    send(IP(dst=sys.argv[1]) / TCP(sport=RandShort(), dport=6379, flags='S'), count=50, verbose=0)",
    "    time.sleep(0.02)",
])


def web_app(name: str, ns: str, service: bool = False) -> str:
    """A tiny HTTP server (busybox httpd), with a Service when asked."""
    out = f"""
apiVersion: apps/v1
kind: Deployment
metadata: {{name: {name}, namespace: {ns}}}
spec:
  replicas: 1
  selector: {{matchLabels: {{app: {name}}}}}
  template:
    metadata: {{labels: {{app: {name}}}}}
    spec:
      containers:
      - name: app
        image: busybox:1.36
        command: ["sh", "-c", "mkdir -p /www && echo ok > /www/index.html && httpd -f -p 8080 -h /www"]
        resources: {{requests: {{cpu: 10m, memory: 16Mi}}, limits: {{cpu: 100m, memory: 64Mi}}}}
"""
    if service:
        out += f"""---
apiVersion: v1
kind: Service
metadata: {{name: {name}, namespace: {ns}}}
spec: {{selector: {{app: {name}}}, ports: [{{port: 8080, targetPort: 8080}}]}}
"""
    return out


def rising_app(ns: str) -> str:
    """'web' (httpd + a sidecar that may change iptables in the pod's own network) and a client that calls it."""
    return f"""
apiVersion: apps/v1
kind: Deployment
metadata: {{name: web, namespace: {ns}}}
spec:
  replicas: 1
  selector: {{matchLabels: {{app: web}}}}
  template:
    metadata: {{labels: {{app: web}}}}
    spec:
      containers:
      - name: httpd
        image: busybox:1.36
        command: ["sh", "-c", "mkdir -p /www && echo ok > /www/index.html && httpd -f -p 8080 -h /www"]
        resources: {{requests: {{cpu: 10m, memory: 16Mi}}, limits: {{cpu: 100m, memory: 64Mi}}}}
      - name: net
        image: nicolaka/netshoot:v0.13
        command: ["sleep", "infinity"]
        securityContext: {{capabilities: {{add: ["NET_ADMIN"]}}}}
        resources: {{requests: {{cpu: 10m, memory: 16Mi}}, limits: {{cpu: 100m, memory: 64Mi}}}}
---
apiVersion: v1
kind: Service
metadata: {{name: web, namespace: {ns}}}
spec: {{selector: {{app: web}}, ports: [{{port: 8080, targetPort: 8080}}]}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {{name: webclient, namespace: {ns}}}
spec:
  replicas: 1
  selector: {{matchLabels: {{app: webclient}}}}
  template:
    metadata: {{labels: {{app: webclient}}}}
    spec:
      containers:
      - name: curl
        image: curlimages/curl:8.10.1
        # about 30 calls per 15 s poll: enough to measure a failure share, not so many that the flow mix changes
        command: ["sh", "-c", "while true; do curl -s -m 2 -o /dev/null http://web:8080/; sleep 0.5; done"]
        resources: {{requests: {{cpu: 50m, memory: 16Mi}}, limits: {{cpu: 200m, memory: 64Mi}}}}
"""


class Demo:
    def __init__(self, approval: ApprovalPort, emit: Emit = print_emit, sie: str | None = None,
                 config: DemoConfig | None = None):
        from kavach.adapters.hubble import HubbleFlowSource
        from kavach.adapters.k8s_sources import (
            KubernetesEventSource,
            KubernetesLogSource,
            KubernetesNodeSource,
            KubernetesPodSource,
            KubernetesResourceSource,
            KubernetesServiceSource,
            KubernetesStorageSource,
        )
        from kavach.adapters.kubernetes import KubernetesCluster
        from kavach.adapters.memory import JsonlAuditLog
        from kavach.bootstrap import Settings, build_controller
        from kavach.controller import Sources

        settings = Settings.load(ROOT / "deploy" / "config.json")
        settings.mode = "enforce"
        # A 10-scene demo runs about 10 investigations within one hour; the production default (6 per hour) would
        # leave the later scenes with only the rules' guess (found live, 2026-12-06).
        settings.investigations_per_hour = max(settings.investigations_per_hour, 20)
        # The same for SIE requests: 10 scenes used about 330 in one hour (the default 120 sent the rest to the
        # local keyword stand-in).
        settings.sie_max_requests_per_hour = max(settings.sie_max_requests_per_hour, 600)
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
        self.results: list[tuple[str, bool]] = []
        self.scene_started = 0.0  # run_scene sets it
        if hasattr(self.c.diagnoser.sie, "warm_up"):
            self.c.diagnoser.sie.warm_up()

    # ------------------------------------------------------------ helpers
    def kubectl(self, *args: str, input_text: str | None = None) -> str:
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
                  before_tick: Callable[[int], None] | None = None) -> bool:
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
        """Audit entries of incidents (opened in this scene) whose subject starts with prefix."""
        from kavach.reporting import group_by_incident

        groups = group_by_incident(self.audit.entries())
        hits = []
        for iid, events in groups.items():
            opened = next((e for e in events if e["stage"] == "incident"), None)
            if opened is None or float(opened["ts"]) < self.scene_started:  # found live: scene 8 took scene 2's fix
                continue
            if opened["subject"].startswith(prefix) and any(e["stage"] in stages for e in events):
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
        self.say("SCENE 6 - A bad rollout",
                 "'payments' gets a new version whose image tag does not exist. The new pod never starts.\n"
                 "No rule names the cause: the LLM investigator reads the cluster and finds it.")
        ns = self.ns
        self.kubectl("-n", ns, "delete", "deploy", "payments", "--ignore-not-found")
        self.line(self.kubectl("apply", "-f", "-", input_text=web_app("payments", ns)))
        self.kubectl("-n", ns, "rollout", "status", "deploy/payments", "--timeout=120s")
        self.line("  [demo] new version: " + self.kubectl("-n", ns, "set", "image", "deploy/payments",
                                                          "app=busybox:9.99-doesnotexist"))
        ok = self.run_until(lambda: bool(self.stages_for(f"pod:{ns}/payments", ("verify_eventual", "rollback", "escalate"))),
                            "bad rollout", 16)
        outcome = self.show_receipt(f"pod:{ns}/payments")
        image = self.kubectl("-n", ns, "get", "deploy", "payments", "-o", "jsonpath={.spec.template.spec.containers[0].image}")
        self.line(f"\npayments now runs: {image}")
        if self.c.investigator is None:  # no SIE key: the rules send it to a person with the next check
            self.result("6 bad rollout", ok and outcome == "SENT TO A PERSON")
        else:
            self.result("6 bad rollout", ok and outcome == "FIXED AND VERIFIED" and "9.99" not in image)
        self.kubectl("-n", ns, "delete", "deploy", "payments", "--wait=false")
        self.line("  (demo reset: payments removed)")

    def scene7(self) -> None:
        self.say("SCENE 7 - A Service stops answering",
                 "'catalog' serves fine; then someone edits its Service selector with a typo. Restarting would not help.")
        ns = self.ns
        for kind in ("svc", "deploy"):
            self.kubectl("-n", ns, "delete", kind, "catalog", "--ignore-not-found")
        self.line(self.kubectl("apply", "-f", "-", input_text=web_app("catalog", ns, service=True)))
        self.kubectl("-n", ns, "rollout", "status", "deploy/catalog", "--timeout=120s")

        def typo_at_2(i: int) -> None:
            if i == 2:
                self.line("  [demo] someone edits the Service: " + self.kubectl(
                    "-n", ns, "patch", "svc", "catalog", "--type=merge", "-p", '{"spec":{"selector":{"app":"catalgo"}}}'))

        try:
            ok = self.run_until(lambda: bool(self.stages_for(f"workload:{ns}/catalog", ("escalate",))),
                                "selector typo", 12, before_tick=typo_at_2)
            outcome = self.show_receipt(f"workload:{ns}/catalog", ("escalate",))
            named = any("catalgo" in e.get("reason", "") for e in self.audit.entries() if e["stage"] == "escalate")
            self.line(f"\nThe person gets the exact edit (the typo is named): {named}")
            self.result("7 selector typo", ok and outcome == "SENT TO A PERSON" and (named or self.c.investigator is None))
        finally:
            for kind in ("svc", "deploy"):
                self.kubectl("-n", ns, "delete", kind, "catalog", "--ignore-not-found", "--wait=false")
            self.line("  (demo reset: catalog removed)")

    def scene8(self) -> None:
        from kavach.remedies.catalog import QUARANTINE_LABEL

        self.say("SCENE 8 - A SYN flood",
                 "The compromised 'batch' pod floods redis with TCP SYN packets (scapy). Flow logs barely show a flood;\n"
                 "Kavach also reads the kernel's packet counters.")
        ns = self.ns
        redis_ip = self.kubectl("-n", ns, "get", "pod", "-l", "app=redis", "-o", "jsonpath={.items[0].status.podIP}")
        attack = subprocess.Popen(["kubectl", "--context", self.ctx, "-n", ns, "exec", "deploy/batch", "--", "timeout", "50",
                                   "python3", "-c", SYN_FLOOD, redis_ip], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            ok = self.run_until(lambda: bool(self.stages_for(f"pod:{ns}/batch", ("verify_eventual", "rollback"))),
                                "SYN flood", 12)
        finally:
            attack.kill()
            self.kubectl("-n", ns, "exec", "deploy/batch", "--", "sh", "-c", "pkill -f scapy; true")
        outcome = self.show_receipt(f"pod:{ns}/batch", ("verify_eventual", "rollback"))  # the fixed incident
        self.result("8 SYN flood", ok and outcome == "FIXED AND VERIFIED")
        pod = next((p.name for p in self.cluster.pods(ns) if p.labels.get("app") == "batch"), None)
        self.cluster.remove_managed("NetworkPolicy", "kavach-quarantine", ns)
        if pod:
            self.cluster.patch("Pod", pod, ns, {"metadata": {"labels": {QUARANTINE_LABEL: None}}})
        self.line("  (demo reset: quarantine removed)")

    def scene9(self) -> None:
        self.say("SCENE 9 - Connections fail more and more",
                 "A growing share of new connections to 'web' is refused: 10 %, then 25 %, then 40 %.\n"
                 "Kavach must warn BEFORE the outage (50 %), with the next check for a person.")
        ns = self.ns
        for kind, name in (("deploy", "web"), ("svc", "web"), ("deploy", "webclient")):
            self.kubectl("-n", ns, "delete", kind, name, "--ignore-not-found")
        self.line(self.kubectl("apply", "-f", "-", input_text=rising_app(ns)))
        self.kubectl("-n", ns, "rollout", "status", "deploy/web", "--timeout=120s")
        self.kubectl("-n", ns, "rollout", "status", "deploy/webclient", "--timeout=120s")
        web = self.kubectl("-n", ns, "get", "pod", "-l", "app=web", "-o", "jsonpath={.items[0].metadata.name}")

        def iptables(cmd: str) -> str:
            return self.kubectl("-n", ns, "exec", web, "-c", "net", "--", "sh", "-c", cmd)

        iptables("iptables -N KV-RISE 2>/dev/null; iptables -F KV-RISE; "
                 "iptables -C INPUT -p tcp --syn --dport 8080 -j KV-RISE 2>/dev/null || "
                 "iptables -I INPUT -p tcp --syn --dport 8080 -j KV-RISE")
        steps = {4: 0.10, 5: 0.25, 6: 0.40}  # the first ticks learn what works
        started = time.time()

        def degrade(i: int) -> None:
            if i in steps:
                iptables("iptables -F KV-RISE; iptables -A KV-RISE -p tcp -m statistic --mode random "
                         f"--probability {steps[i]} -j REJECT --reject-with tcp-reset")
                self.line(f"  [demo] {int(steps[i] * 100)} % of new connections to web are now refused")

        try:
            def warned_now() -> list:  # the alarm, sent to a person with the next check (no fix exists yet)
                return [e for e in self.audit.entries() if e["stage"] == "escalate" and float(e["ts"]) >= started
                        and "rising" in e.get("reason", "").lower()]

            ok = self.run_until(lambda: bool(warned_now()), "failures rising", 12, before_tick=degrade)
            warned = warned_now()
            if warned:
                self.show_receipt(f"pod:{ns}/web-", ("escalate",))  # the receipt of this incident (it can be opened)
                reason = warned[-1].get("reason", "")
                rule = reason.split("| rule check: ", 1)[-1]  # the rule's warning and next check, not the LLM's guess
                self.line("\nWARNED BEFORE THE OUTAGE: " + rule[:400])
            self.result("9 failures rising", ok and bool(warned))
        finally:
            iptables("iptables -D INPUT -p tcp --syn --dport 8080 -j KV-RISE; iptables -F KV-RISE; iptables -X KV-RISE; true")
            for kind, name in (("deploy", "webclient"), ("svc", "web"), ("deploy", "web")):
                self.kubectl("-n", ns, "delete", kind, name, "--ignore-not-found", "--wait=false")
            self.line("  (demo reset: web and webclient removed)")

    def scene10(self) -> None:
        self.say("SCENE 10 - Summary")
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
        self.scene_started = time.time()  # a scene looks only at its own incidents
        getattr(self, f"scene{number}")()

    def sie_stats(self) -> dict[str, object]:
        """SIE use so far: the adapter name, plus request counts when it is SIE Serverless."""
        sie = self.c.diagnoser.sie
        stats = getattr(sie, "stats", None)
        return {"adapter": type(sie).__name__, **(dict(stats.__dict__) if stats is not None else {})}
