"""State behind the web console: one demo agent, its event stream, and the
approval that a person gives in the browser.

The agent loop is blocking (one tick every few seconds), so scenes run in one
worker thread. HTTP threads only read state, answer an approval, change the
mode or ask the worker to stop after the current tick. Every change bumps a
version and wakes the live stream (Server-Sent Events).

The approval gate itself stays in the controller: the browser only answers a
question the controller asks. A page that is closed, or never answers, cannot
approve anything (no answer in time = rejected).
"""
from __future__ import annotations

import json
import re
import subprocess
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from kavach.demo import ROOT, DemoConfig
from kavach.ports import ApprovalPort

MAX_EVENTS = 5000
RUN_NAME = re.compile(r"^[\w.-]+$")
WHO = re.compile(r"[^\w .@()-]")


class WebApproval(ApprovalPort):
    """Blocks the agent until a person answers in the browser.
    No answer in `timeout_s` = rejected: silence is never consent."""

    def __init__(self, timeout_s: float = 300.0, context: Optional[Callable[[], Dict[str, Any]]] = None,
                 on_change: Optional[Callable[[], None]] = None):
        if timeout_s <= 0:
            raise ValueError("timeout_s must be > 0")
        self.timeout_s = timeout_s
        self.context = context or (lambda: {})
        self.on_change = on_change or (lambda: None)
        self.who = "a person in the Kavach console"
        self.note = ""  # optional reason from the approver, recorded in the audit log
        self._lock = threading.Lock()
        self._pending: Optional[Dict[str, Any]] = None
        self._event = threading.Event()
        self._answer = False

    @property
    def pending(self) -> Optional[Dict[str, Any]]:
        with self._lock:
            return dict(self._pending) if self._pending else None

    def request(self, plan, summary: str) -> bool:
        first = summary.splitlines()[0] if summary else ""
        risk = re.search(r"\[(\w+)\]", first)
        req: Dict[str, Any] = {
            "id": uuid.uuid4().hex[:12], "remedy": plan.remedy, "subject": plan.subject.key(),
            "risk": risk.group(1) if risk else "", "why": plan.rationale,
            "params": json.loads(json.dumps(plan.params, default=str)), "summary": summary,
            "asked_at": time.time(), "timeout_s": self.timeout_s,
        }
        try:
            req.update(self.context())
        except Exception:  # noqa: BLE001 - extra context is optional, the question is not
            pass
        with self._lock:
            self._pending, self._answer = req, False
            self._event.clear()
        self.on_change()
        answered = self._event.wait(self.timeout_s)
        with self._lock:
            self._pending = None
            if not answered:
                self.who = f"nobody answered within {int(self.timeout_s)} s: rejected for safety"
                self.note = ""
            result = self._answer if answered else False
        self.on_change()
        return result

    def cancel(self, reason: str) -> bool:
        """Reject the open request at once (the presenter pressed Stop). True if one was open."""
        with self._lock:
            if not self._pending or self._event.is_set():
                return False
            self._answer = False
            self.who, self.note = reason, ""
            self._event.set()
            return True

    def answer(self, request_id: str, approve: bool, who: str, note: str = "") -> bool:
        """True when this answer closed the open request; False when it is stale or unknown.
        `who` comes from the signed-in account, never from free text in the request."""
        with self._lock:
            if not self._pending or self._pending["id"] != request_id or self._event.is_set():
                return False
            name = WHO.sub("", who or "").strip()[:60] or "a person"
            self._answer = bool(approve)
            self.who = f"{name} (Kavach console)"
            self.note = " ".join(str(note or "").split())[:300]
            self._event.set()
            return True


def kubectl_probe(context: str, namespace: str) -> Dict[str, Any]:
    """Is the demo cluster reachable, and is it kubectl's current context?
    (The agent's Kubernetes client follows the current context.)"""
    try:
        cur = subprocess.run(["kubectl", "config", "current-context"], capture_output=True, text=True, timeout=10)
        current = cur.stdout.strip()
        if current != context:
            return {"reachable": False, "pods": [],
                    "detail": f"kubectl's current context is '{current or 'none'}'; the agent needs '{context}'. "
                              f"Run: kubectl config use-context {context}"}
        out = subprocess.run(["kubectl", "--context", context, "-n", namespace, "get", "pods", "-o", "json",
                              "--request-timeout=6s"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"reachable": False, "detail": f"kubectl did not answer ({type(e).__name__})", "pods": []}
    if out.returncode != 0:
        last = (out.stderr.strip().splitlines() or ["kubectl failed"])[-1][:200]
        return {"reachable": False, "detail": last, "pods": []}
    return {"reachable": True, "detail": f"context {context}, namespace {namespace}",
            "pods": pods_from_json(json.loads(out.stdout))}


def pods_from_json(doc: Dict[str, Any]) -> List[Dict[str, Any]]:
    pods = []
    for p in doc.get("items", []):
        meta, status = p.get("metadata", {}), p.get("status", {})
        cs = status.get("containerStatuses", []) or []
        waiting = next((c["state"]["waiting"].get("reason") for c in cs if "waiting" in c.get("state", {})), None)
        labels = meta.get("labels", {}) or {}
        pods.append({"name": meta.get("name", "?"), "app": labels.get("app", ""),
                     "phase": waiting or status.get("phase", "?"),
                     "ready": f"{sum(1 for c in cs if c.get('ready'))}/{len(cs)}",
                     "restarts": sum(c.get("restartCount", 0) for c in cs),
                     "quarantined": labels.get("kavach.io/quarantine") == "true"})
    return pods


class ClusterWatch:
    """Refreshes cluster reachability and the demo pods in the background,
    so a stopped cluster never blocks a page load."""

    def __init__(self, probe: Optional[Callable[[], Dict[str, Any]]] = None, every_s: float = 10.0,
                 context: str = "kavach", namespace: str = "shop"):
        self.probe = probe or (lambda: kubectl_probe(context, namespace))
        self.every_s = every_s
        self.state: Dict[str, Any] = {"reachable": None, "detail": "checking the cluster...", "pods": []}
        self.on_change: Callable[[], None] = lambda: None
        self._stop = threading.Event()

    def start(self) -> "ClusterWatch":
        threading.Thread(target=self._loop, name="cluster-watch", daemon=True).start()
        return self

    def refresh(self) -> None:
        try:
            new = self.probe()
        except Exception as e:  # noqa: BLE001 - a probe failure is a state, not a crash
            new = {"reachable": False, "detail": f"{type(e).__name__}: {e}", "pods": []}
        changed, self.state = new != self.state, new
        if changed:
            self.on_change()

    def _loop(self) -> None:
        while not self._stop.is_set():
            self.refresh()
            self._stop.wait(self.every_s)

    def stop(self) -> None:
        self._stop.set()


class ConsoleSession:
    def __init__(self, demo_factory: Callable[..., Any], config: DemoConfig, cluster: Optional[ClusterWatch] = None,
                 runs_dir: Optional[Path] = None, approval_timeout_s: float = 300.0):
        self.demo_factory = demo_factory  # (approval, emit) -> Demo
        self.config = config
        self.changed = threading.Condition()  # notified on every change (live stream)
        self.version = 0
        self.cluster = cluster or ClusterWatch(probe=lambda: {"reachable": None, "detail": "not checked", "pods": []})
        self.cluster.on_change = self._bump
        if runs_dir is None:
            from kavach.bootstrap import DATA  # runs/ here; KAVACH_DATA in a container

            runs_dir = DATA
        self.runs_dir = Path(runs_dir)
        self.approval = WebApproval(approval_timeout_s, context=self._guard_context, on_change=self._bump)
        self.demo = None
        self.mode = "enforce"
        self._lock = threading.Lock()
        self._events: List[Dict[str, Any]] = []
        self._seq = 0
        self._worker: Optional[threading.Thread] = None
        self._cancel = threading.Event()
        self.current: Optional[int] = None
        self.phase = "idle"  # idle | starting | running
        self.scene_status: Dict[int, str] = {sc.n: "idle" for sc in config.scenes}

    # ------------------------------------------------------------ events
    def _bump(self) -> None:
        with self.changed:
            self.version += 1
            self.changed.notify_all()

    def emit(self, kind: str, text: str = "", **data: Any) -> None:
        with self._lock:
            self._seq += 1
            self._events.append({"seq": self._seq, "t": time.time(), "kind": kind, "text": text, "data": data})
            del self._events[:-MAX_EVENTS]
        self._bump()

    def events_since(self, seq: int) -> List[Dict[str, Any]]:
        with self._lock:
            return [e for e in self._events if e["seq"] > seq]

    def wait_change(self, version: int, timeout: float) -> int:
        """Block until something changed after `version` (or timeout); returns the current version."""
        with self.changed:
            if self.version == version:
                self.changed.wait(timeout)
            return self.version

    # ----------------------------------------------------------- control
    @property
    def busy(self) -> bool:
        return self._worker is not None and self._worker.is_alive()

    def start(self, scenes: List[Any]) -> Dict[str, Any]:
        try:
            chosen = [int(s) for s in scenes]
        except (TypeError, ValueError):
            return {"ok": False, "message": "scenes must be numbers"}
        chosen = [s for s in chosen if s in self.scene_status]
        if not chosen:
            return {"ok": False, "message": "no valid scene chosen"}
        if self.busy:
            return {"ok": False, "message": "a scene is already running; stop it first"}
        if self.cluster.state.get("reachable") is False:
            return {"ok": False, "message": f"the cluster is not ready: {self.cluster.state.get('detail', '')}"}
        self._cancel.clear()
        self._worker = threading.Thread(target=self._run, args=(chosen,), name="kavach-demo", daemon=True)
        self._worker.start()
        self._bump()
        return {"ok": True, "message": f"running scene(s) {', '.join(map(str, chosen))}"}

    def stop(self) -> Dict[str, Any]:
        self._cancel.set()
        if self.demo is not None:
            self.demo.cancel.set()
        if self.approval.cancel("the presenter stopped the demo: rejected"):
            self.emit("line", "  [console] the open approval was rejected because the demo was stopped")
        self._bump()
        return {"ok": True, "message": "stopping after the current agent tick"}

    def set_mode(self, mode: str) -> Dict[str, Any]:
        from kavach.controller import Mode

        try:
            m = Mode(mode)
        except ValueError:
            return {"ok": False, "message": f"unknown mode {mode!r}"}
        self.mode = m.value
        if self.demo is not None:
            self.demo.c.mode = m
        self.emit("mode", f"  [console] agent mode is now {m.value.upper()}", mode=m.value)
        return {"ok": True, "message": f"mode {m.value}"}

    def wait_idle(self, timeout: float) -> bool:
        if self._worker is not None:
            self._worker.join(timeout)
        return not self.busy

    def _run(self, scenes: List[int]) -> None:
        try:
            if self.demo is None:
                self.phase = "starting"
                self.emit("say", "Starting the agent", detail="Loading the detectors and connecting to the cluster. "
                                                              "The first start takes about a minute.")
                self.demo = self.demo_factory(self.approval, self.emit)
                from kavach.controller import Mode

                self.demo.c.mode = Mode(self.mode)
                self.emit("line", f"  agent ready: {', '.join(self.demo.c.registry.names)}")
            self.demo.cancel.clear()
            self.phase = "running"
            for n in scenes:
                if self._cancel.is_set():
                    break
                self.current = n
                self.scene_status[n] = "running"
                self._bump()
                before = len(self.demo.results)
                try:
                    self.demo.run_scene(n)
                except Exception as e:  # noqa: BLE001 - one broken scene must not kill the console
                    self.emit("error", f"  scene {n} failed: {type(e).__name__}: {e}")
                    self.scene_status[n] = "error"
                    continue
                new = self.demo.results[before:]
                if self._cancel.is_set() and not new:
                    self.scene_status[n] = "stopped"
                elif not new:
                    self.scene_status[n] = "done"
                else:
                    self.scene_status[n] = "pass" if all(ok for _, ok in new) else "fail"
        except Exception as e:  # noqa: BLE001
            self.emit("error", f"  the agent could not start: {type(e).__name__}: {e}")
        finally:
            self.current, self.phase = None, "idle"
            self.emit("idle", "")

    # ------------------------------------------------------------- views
    def _guard_context(self) -> Dict[str, Any]:
        """Guard verdicts and diagnosis of the incident that waits for approval."""
        if self.demo is None:
            return {}
        entries = list(self.demo.audit.entries())
        guards = next((e for e in reversed(entries) if e["stage"] == "guards"), None)
        if not guards:
            return {}
        inc = next((e for e in reversed(entries)
                    if e["stage"] == "incident" and e.get("incident") == guards["incident"]), {})
        d = inc.get("diagnosis", {})
        return {"incident": guards["incident"], "guards": guards.get("verdicts", []),
                "diagnosis": {"category": d.get("category"), "attack_type": d.get("attack_type"),
                              "rationale": d.get("rationale"), "runbook": d.get("runbook")},
                "detectors": inc.get("detectors", []), "similar": inc.get("similar", [])}

    def state(self) -> Dict[str, Any]:
        run = self.demo.run_dir.name if self.demo is not None else None
        return {
            "phase": self.phase, "busy": self.busy, "current": self.current, "mode": self.mode,
            "scenes": [{"n": sc.n, "title": sc.title, "what": sc.what, "expect": sc.expect,
                        "expect_approvals": [{"remedy": a.remedy, "subject": a.subject} for a in sc.expect_approvals],
                        "status": self.scene_status[sc.n]} for sc in self.config.scenes],
            "target": {"context": self.config.context, "namespace": self.config.namespace,
                       "tick_seconds": self.config.tick_seconds},
            "approval": self.approval.pending, "cluster": self.cluster.state,
            "sie": self.demo.sie_stats() if self.demo is not None else None,
            "run": run, "incidents": self.incidents(run) if run else [], "now": time.time(),
            "seq": self._seq,
        }

    # ---------------------------------------------------------- evidence
    def _run_dir(self, name: str) -> Optional[Path]:
        if not RUN_NAME.match(name or ""):
            return None
        if self.demo is not None and name == self.demo.run_dir.name and (self.demo.run_dir / "audit.jsonl").is_file():
            return self.demo.run_dir  # the current run (may live outside runs/, e.g. in preview)
        p = (self.runs_dir / name).resolve()
        if p.parent != self.runs_dir.resolve() or not (p / "audit.jsonl").is_file():
            return None
        return p

    def runs(self) -> List[Dict[str, Any]]:
        from kavach.reporting import group_by_incident

        rows = []
        for f in sorted(self.runs_dir.glob("*/audit.jsonl"), reverse=True):
            try:
                n = len(group_by_incident(_entries(f)))
            except (OSError, ValueError):
                continue
            if n:
                rows.append({"run": f.parent.name, "incidents": n})
        return rows

    def incidents(self, run: str) -> List[Dict[str, Any]]:
        from kavach.console.views import incident_row
        from kavach.reporting import group_by_incident

        d = self._run_dir(run)
        if d is None:
            return []
        pending = self.approval.pending
        waiting = pending.get("incident") if pending else None
        return [incident_row(iid, events, waiting)
                for iid, events in group_by_incident(_entries(d / "audit.jsonl")).items()]

    def receipt(self, run: str, incident: str) -> Optional[str]:
        from kavach.reporting import group_by_incident, receipt

        d = self._run_dir(run)
        if d is None:
            return None
        events = group_by_incident(_entries(d / "audit.jsonl")).get(incident)
        return receipt(incident, events) if events else None

    def selftest(self) -> Dict[str, Any]:
        last = sorted(self.runs_dir.glob("selftest_*.json"))
        if not last:
            return {"file": None, "rows": []}
        return {"file": last[-1].name, "rows": json.loads(last[-1].read_text(encoding="utf-8"))}


def _entries(path: Path) -> List[Dict[str, Any]]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]
