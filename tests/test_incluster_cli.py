"""`kavach live --in-cluster`: no kubectl context check, every source and the cluster use the ServiceAccount."""
from __future__ import annotations

import kavach.__main__ as cli
import kavach.cli.run as run_cmds


def test_in_cluster_flag_is_parsed_and_ticks_zero_means_forever(monkeypatch):
    seen = {}

    def fake_live(args):
        seen.update(vars(args))
        return 0

    monkeypatch.setattr(cli, "cmd_live", fake_live)
    assert cli.main(["live", "--in-cluster", "--ticks", "0", "--namespaces", "shop,api"]) == 0
    assert seen.get("in_cluster") is True and seen.get("ticks") == 0


def test_in_cluster_live_skips_the_context_check_and_passes_in_cluster(monkeypatch, tmp_path):
    import types

    calls = {"subprocess": 0, "in_cluster": []}

    class Src:
        def __init__(self, *a, **kw):
            calls["in_cluster"].append(kw.get("in_cluster"))
            self.dropped = {}

    fake = types.SimpleNamespace(**{n: Src for n in ("KubernetesEventSource", "KubernetesLogSource", "KubernetesNodeSource",
                                                     "KubernetesPodSource", "KubernetesResourceSource",
                                                     "KubernetesServiceSource", "KubernetesStorageSource")})
    monkeypatch.setitem(__import__("sys").modules, "kavach.adapters.k8s_sources", fake)

    class Cluster:
        def __init__(self, in_cluster=False):
            calls["cluster"] = in_cluster

    monkeypatch.setitem(__import__("sys").modules, "kavach.adapters.kubernetes", types.SimpleNamespace(KubernetesCluster=Cluster))

    class Hubble:
        def __init__(self, ns, context=None, **kw):
            calls["hubble_context"] = context
            self.dropped = {}

    monkeypatch.setitem(__import__("sys").modules, "kavach.adapters.hubble", types.SimpleNamespace(HubbleFlowSource=Hubble))

    def no_subprocess(*a, **kw):
        calls["subprocess"] += 1
        raise AssertionError("the kubectl context check must not run in the cluster")

    monkeypatch.setattr("subprocess.run", no_subprocess)
    monkeypatch.setattr(run_cmds, "DATA", tmp_path)  # cmd_live lives in kavach/cli/run.py

    class Stop(Exception):
        pass

    def fake_build(settings, **kw):
        raise Stop()  # stop before the loop: only the wiring is under test

    monkeypatch.setattr(run_cmds, "build_controller", fake_build)
    args = cli.argparse.Namespace(config=None, mode="suggest", sie="local", calibration=None, namespaces="shop", context="kavach",
                                  in_cluster=True, ticks=0, interval=1.0, approve=False, deny_all=True)
    try:
        cli.cmd_live(args)
    except Stop:
        pass
    assert calls["subprocess"] == 0 and calls["hubble_context"] is None
    assert calls["in_cluster"] and all(calls["in_cluster"])


def test_the_heartbeat_of_an_old_container_is_removed_and_each_step_writes_a_new_one(monkeypatch, tmp_path):
    """Found in the cluster (kavach:0.6, 2026-12-03): the heartbeat file is on the persistent volume, and it
    was written only after a tick. A slow start (red team 2 min, then an investigation) was killed by the
    liveness probe. Now the old file goes first, and start-up, each red team and each tick write it."""
    import os
    import time
    import types

    hb = tmp_path / "heartbeat"
    hb.write_text("0")
    os.utime(hb, (time.time() - 3600, time.time() - 3600))  # the last container's heartbeat
    seen = {}

    class Src:
        def __init__(self, *a, **kw):
            self.dropped = {}

    names = ("KubernetesEventSource", "KubernetesLogSource", "KubernetesNodeSource", "KubernetesPodSource",
             "KubernetesResourceSource", "KubernetesServiceSource", "KubernetesStorageSource")
    monkeypatch.setitem(__import__("sys").modules, "kavach.adapters.k8s_sources", types.SimpleNamespace(**{n: Src for n in names}))
    monkeypatch.setitem(__import__("sys").modules, "kavach.adapters.kubernetes",
                        types.SimpleNamespace(KubernetesCluster=lambda in_cluster=False: None))
    monkeypatch.setitem(__import__("sys").modules, "kavach.adapters.hubble", types.SimpleNamespace(HubbleFlowSource=Src))
    monkeypatch.setattr(run_cmds, "DATA", tmp_path)  # cmd_live lives in kavach/cli/run.py
    report = types.SimpleNamespace(signals=0, incidents=[], executed=[], blocked=[], escalated=[], verified=[], rolled_back=[])

    def fake_build(settings, **kw):
        seen["at_build"] = hb.exists()  # removed before anything slow starts

        def tick():
            seen["before_tick"] = hb.exists() and time.time() - hb.stat().st_mtime < 60  # written after start-up
            return report

        return types.SimpleNamespace(diagnoser=types.SimpleNamespace(sie=object()), registry=types.SimpleNamespace(
            names=[], unavailable={}), tick=tick, health=types.SimpleNamespace(drifting=lambda: []))

    monkeypatch.setattr(run_cmds, "build_controller", fake_build)
    args = cli.argparse.Namespace(config=None, mode="suggest", sie="local", calibration=None, namespaces="shop",
                                  context="kavach", in_cluster=True, ticks=1, interval=0.0, approve=False, deny_all=True)
    assert cli.cmd_live(args) == 0
    assert seen == {"at_build": False, "before_tick": True}
    assert time.time() - hb.stat().st_mtime < 60


def test_the_manifest_gives_start_up_its_own_probe():
    from pathlib import Path

    text = (Path(__file__).resolve().parents[1] / "deploy" / "kavach.yaml").read_text(encoding="utf-8")
    assert "startupProbe:" in text and "livenessProbe:" in text and "initialDelaySeconds: 120" not in text
