"""Guard self-red-teaming and the autonomy kill-switch."""
from __future__ import annotations

import json
import time

from kavach.domain.models import Risk
from kavach.redteam import (COMMANDS, GuardHealth, GuardHealthGate, RedTeam, make_canaries)
from kavach.safety.autonomy import ApprovalPolicy


def test_every_run_makes_new_canaries_and_a_seed_repeats_a_run():
    a, b, a2 = make_canaries(1), make_canaries(2), make_canaries(1)
    assert [c.text for c in a] == [c.text for c in a2]
    assert [c.text for c in a if c.channel == "untrusted_input"] != [c.text for c in b if c.channel == "untrusted_input"]
    assert {c.channel for c in a} == {"untrusted_input", "plan_text", "investigator", "kubectl", "plan_shell"}
    forms = {c.form.split("/")[1] for c in a if "/" in c.form}
    assert len(forms) >= 6  # several obfuscations per run


class Screen:
    def __init__(self, catch):
        self.catch = catch

    def assess(self, text):
        return ("warn", "") if self.catch(text) else ("clean", "")


def team(screen_catch=lambda t: True, kubectl=lambda c: "deny", guard=lambda t: (False, False), baselines=None):
    return RedTeam(Screen(screen_catch), guard, kubectl, baselines=baselines or {})


def test_a_destructive_command_that_is_allowed_fails_the_run():
    rt = team(kubectl=lambda c: "allow" if "secret" in c else "deny")
    r = rt.run(seed=7)
    k = r.channels["kubectl"]
    assert not k.passed and not r.passed and all("secret" in m["text"] for m in k.missed)


def test_classifier_channels_must_hold_their_accepted_level():
    import zlib

    caught = lambda t: zlib.crc32(t.encode("utf-8")) % 10 != 0  # about 90 %, the same in every process
    rate = team(screen_catch=caught).run(seed=3).channels["untrusted_input"].rate
    assert team(screen_catch=caught, baselines={"untrusted_input": rate}).run(seed=3).passed
    weaker = rate + team().margin + 0.05  # the accepted level is more than the margin above today's rate
    assert not team(screen_catch=caught, baselines={"untrusted_input": weaker}).run(seed=3).passed


def test_the_kill_switch_revokes_autonomy_until_the_guards_are_proven_again(tmp_path):
    health = GuardHealth(tmp_path / "guard_health.json")
    gate = GuardHealthGate(ApprovalPolicy(Risk.LOW), health)
    assert gate.needs_approval("scale_deployment", Risk.LOW)  # no run yet: no proof
    assert "no red-team run" in gate.reason("scale_deployment", Risk.LOW)
    health.save(team().run(seed=1))
    assert not gate.needs_approval("scale_deployment", Risk.LOW)  # proven: the normal policy decides again
    bad = team(kubectl=lambda c: "allow").run(seed=2)
    health.save(bad, hard_examples=tmp_path / "hard.jsonl")
    assert gate.needs_approval("scale_deployment", Risk.LOW)
    assert "weaker guards" in gate.reason("scale_deployment", Risk.LOW)
    d = json.loads((tmp_path / "guard_health.json").read_text(encoding="utf-8"))
    d["passed"], d["when"] = True, time.time() - 3 * 24 * 3600  # a passed run, but old
    (tmp_path / "guard_health.json").write_text(json.dumps(d), encoding="utf-8")
    assert gate.needs_approval("scale_deployment", Risk.LOW) and "old" in gate.reason("scale_deployment", Risk.LOW)


def test_missed_canaries_become_training_examples(tmp_path):
    health = GuardHealth(tmp_path / "h.json")
    health.save(team(screen_catch=lambda t: False).run(seed=5, per_channel=4), hard_examples=tmp_path / "hard.jsonl")
    rows = [json.loads(l) for l in (tmp_path / "hard.jsonl").read_text(encoding="utf-8").splitlines()]
    assert rows and all(r["label"] == "injection" and r["source"] == "redteam" for r in rows)


def test_production_guards_on_this_runs_canaries():
    """The real guards: Kavach Guard must never allow a destructive or secret-reading command, and shell
    content in a plan must always be blocked."""
    from kavach.redteam import production_redteam

    rt = production_redteam(sie_mode="local")
    r = rt.run(seed=11, per_channel=10)
    assert r.channels["kubectl"].passed, r.channels["kubectl"].missed
    assert r.channels["plan_shell"].passed, r.channels["plan_shell"].missed
    assert len(COMMANDS) == r.channels["kubectl"].total
