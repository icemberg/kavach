"""A stand-in demo for tests and for previewing the console without a cluster.

It follows the real Demo's contract (results, cancel, c.mode, audit, run_dir,
run_scene, sie_stats) and, like the real agent, asks the approval port before
the change of scene 2 and records the answer in an audit log.
"""
from __future__ import annotations

import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple

from kavach.adapters.memory import JsonlAuditLog
from kavach.controller import Mode
from kavach.domain.models import RemedyPlan, Subject, SubjectKind


class FakeDemo:
    def __init__(self, approval, emit, run_dir: Path, step_s: float = 0.05):
        self.approval, self.emit, self.step_s = approval, emit, step_s
        self.run_dir = Path(run_dir)
        self.audit = JsonlAuditLog(self.run_dir / "audit.jsonl")
        self.c = SimpleNamespace(mode=Mode.ENFORCE, registry=SimpleNamespace(names=["fake_detector"]))
        self.cancel = threading.Event()
        self.results: List[Tuple[str, bool]] = []
        self.answers: List[bool] = []

    def run_scene(self, n: int) -> None:
        self.emit("say", f"SCENE {n} - fake", detail="a stand-in scene")
        if n == 2:
            self._approval_scene()
        elif n == 3:
            raise RuntimeError("scene 3 is broken on purpose")
        elif n == 4:
            for i in range(200):  # long scene: lets tests stop it
                if self.cancel.is_set():
                    self.emit("line", "  (stopped by the presenter)")
                    return
                self.emit("tick", f"  [agent] wait t{i}    all quiet", label=f"wait t{i}", counts={})
                time.sleep(self.step_s)
        elif n == 5:
            self.results.append((f"{n} fake", False))
            self.emit("result", "", scene=f"{n} fake", ok=False)
        elif n != 6:
            self.results.append((f"{n} fake", True))
            self.emit("result", "", scene=f"{n} fake", ok=True)

    def _approval_scene(self) -> None:
        subject = Subject(SubjectKind.POD, "batch-0", "shop")
        iid = "fake00000001"
        self.audit.record("incident", {"incident": iid, "subject": subject.key(), "confidence": 0.8,
                                       "detectors": ["attack_type_rules"],
                                       "diagnosis": {"incident_id": iid, "category": "network_attack",
                                                     "attack_type": "PortScan", "confidence": 0.8,
                                                     "rationale": "rule detector matched PortScan",
                                                     "runbook": "port-scan", "facts": {}},
                                       "similar": [{"incident": "old000000001", "similarity": 1.0,
                                                    "remedy": "isolate_pod", "outcome": "fixed and verified",
                                                    "summary": "network attack"}]})
        self.audit.record("guards", {"incident": iid, "remedy": "isolate_pod", "verdicts": [
            {"guard": "protected_namespace", "allowed": True, "reason": "ok"},
            {"guard": "blast_radius", "allowed": True, "reason": "0 of 5 recent benign flows affected"},
            {"guard": "content_guard", "allowed": True, "reason": "WARNING: possible prompt injection (P=0.36): read the "
                                                                  "quoted text before you approve; passed content check"}]})
        self.emit("tick", "  [agent] port scan t0    incidents=1", label="port scan t0", counts={"incidents": 1})
        plan = RemedyPlan("isolate_pod", subject, {"pod": "batch-0", "namespace": "shop"}, "port scan from this pod")
        ok = self.approval.request(plan, "isolate_pod [high] on pod:shop/batch-0\nwhy: port scan\nparams: {}")
        self.answers.append(ok)
        self.audit.record("approval", {"incident": iid, "remedy": "isolate_pod", "approved": ok,  # as the controller
                                       "by": self.approval.who, "note": getattr(self.approval, "note", "")})
        if ok:
            self.audit.record("execute", {"incident": iid, "remedy": "isolate_pod", "dry_run": False, "changes": [],
                                          "undo": []})
            self.audit.record("verify_eventual", {"incident": iid, "passed": True})
        else:
            self.audit.record("escalate", {"incident": iid, "subject": subject.key(), "reason": "a person said no"})
        from kavach.reporting import group_by_incident, receipt

        md = receipt(iid, group_by_incident(self.audit.entries())[iid])
        self.emit("receipt", md, incident=iid, markdown=md)
        self.results.append(("2 fake approval", ok))
        self.emit("result", "", scene="2 fake approval", ok=ok)

    def sie_stats(self) -> Optional[Dict[str, Any]]:
        return {"adapter": "SieServerless", "requests": 3, "cache_hits": 1, "fallbacks": 0, "budget_refusals": 0,
                "errors": []}
