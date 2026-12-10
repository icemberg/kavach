"""The product deck (PowerPoint): docs/deck/kavach-deck.pptx.

Every number comes from the run files (the same readers as the videos), the icons are drawn here and rendered with
Edge, and tools/make_deck.js lays out the slides with pptxgenjs.

    python tools/make_deck.py            # needs node and pptxgenjs (PPTXGENJS = path to its folder, if not global)
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import make_video as mv

ROOT = mv.ROOT
sys.path.insert(0, str(ROOT))
OUT = ROOT / "docs" / "deck"
ICONS = OUT / "icons"
BRONZE, TINT = "#D99C55", "#2b2116"

PATHS = {  # simple line icons, 48 x 48
    "eye": "<path d='M3 24s8-13 21-13 21 13 21 13-8 13-21 13S3 24 3 24z'/><circle cx='24' cy='24' r='6'/>",
    "search": "<circle cx='21' cy='21' r='12'/><path d='M30 30l12 12'/>",
    "shield": "<path d='M24 4l17 6v12c0 11-7 18-17 22C14 40 7 33 7 22V10z'/><path d='M16 24l6 6 11-12'/>",
    "check": "<circle cx='24' cy='24' r='18'/><path d='M15 25l6 6 12-13'/>",
    "person": "<circle cx='24' cy='15' r='8'/><path d='M8 43c2-10 8-15 16-15s14 5 16 15'/>",
    "undo": "<path d='M14 18H31a10 10 0 010 20H18'/><path d='M20 11l-7 7 7 7'/>",
    "target": "<circle cx='24' cy='24' r='18'/><circle cx='24' cy='24' r='10'/><circle cx='24' cy='24' r='2'/>",
    "moon": "<path d='M33 6a18 18 0 1 0 9 26A15 15 0 0 1 33 6z'/>",
    "bolt": "<path d='M27 4L9 28h14l-3 16 19-25H25z'/>",
    "disk": "<ellipse cx='24' cy='12' rx='15' ry='6'/><path d='M9 12v24c0 3 7 6 15 6s15-3 15-6V12'/><path d='M9 24c0 3 7 6 15 6s15-3 15-6'/>",
    "memory": "<rect x='8' y='14' width='32' height='20' rx='3'/><path d='M14 14v-5M20 14v-5M26 14v-5M32 14v-5M14 39v-5M20 39v-5M26 39v-5M32 39v-5'/>",
    "rollback": "<path d='M10 24a14 14 0 1 0 4-10'/><path d='M10 8v8h8'/>",
    "typo": "<path d='M8 36L22 10l14 26'/><path d='M13 27h18'/><path d='M34 40c3-3 6 3 9 0'/>",
    "chart": "<path d='M6 40h36'/><path d='M10 34l9-10 7 6 12-16'/><path d='M33 14h5v5'/>",
    "tree": "<circle cx='24' cy='10' r='5'/><circle cx='11' cy='38' r='5'/><circle cx='37' cy='38' r='5'/><path d='M22 15l-9 18M26 15l9 18'/>",
    "node": "<rect x='8' y='8' width='32' height='12' rx='2'/><rect x='8' y='28' width='32' height='12' rx='2'/><circle cx='14' cy='14' r='1.5'/><circle cx='14' cy='34' r='1.5'/>",
    "file": "<path d='M12 4h17l9 9v31H12z'/><path d='M29 4v9h9'/><path d='M18 26l5 5 8-9'/>",
    "radar": "<circle cx='24' cy='24' r='18'/><circle cx='24' cy='24' r='9'/><path d='M24 24L37 11'/>",
    "lock": "<rect x='10' y='21' width='28' height='21' rx='3'/><path d='M16 21v-6a8 8 0 0116 0v6'/>",
    "stack": "<path d='M24 6l18 9-18 9-18-9z'/><path d='M6 24l18 9 18-9'/><path d='M6 33l18 9 18-9'/>",
    "play": "<circle cx='24' cy='24' r='18'/><path d='M20 16l12 8-12 8z'/>",
    "brain": "<path d='M18 8a7 7 0 00-7 7 7 7 0 00-3 12 7 7 0 006 11 6 6 0 0010 2V8a6 6 0 00-6 0z'/><path d='M30 8a7 7 0 017 7 7 7 0 013 12 7 7 0 01-6 11 6 6 0 01-10 2'/>",
}


def render_icons() -> None:
    ICONS.mkdir(parents=True, exist_ok=True)
    for name, path in PATHS.items():
        html = ICONS / f"{name}.html"
        html.write_text(
            "<html><body style='margin:0;background:transparent'><svg width='256' height='256' viewBox='0 0 256 256'>"
            f"<circle cx='128' cy='128' r='124' fill='{TINT}'/><g transform='translate(56 56) scale(3)' fill='none' "
            f"stroke='{BRONZE}' stroke-width='2.6' stroke-linecap='round' stroke-linejoin='round'>{path}</g></svg></body></html>",
            encoding="utf-8")
        png = ICONS / f"{name}.png"
        png.unlink(missing_ok=True)
        subprocess.run([mv.EDGE, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--default-background-color=00000000",
                        "--window-size=256,256", f"--screenshot={png}", html.as_uri()], capture_output=True, timeout=60)
        html.unlink()
        if not png.exists():
            raise SystemExit(f"icon {name} was not rendered")
    # The agent loop, as in the product video
    loop = ICONS / "loop.html"
    loop.write_text(
        "<html><body style='margin:0;background:transparent'><svg width='1000' height='660' viewBox='0 0 1000 660'>"
        "<defs><marker id='ah' markerWidth='12' markerHeight='12' refX='6' refY='6' orient='auto'><path d='M0,0 L12,6 L0,12 z' fill='#d99c55'/></marker></defs>"
        "<circle cx='470' cy='330' r='230' fill='none' stroke='#2a323c' stroke-width='6'/>"
        "<path d='M 560 118 A 230 230 0 0 1 682 240' fill='none' stroke='#d99c55' stroke-width='7' marker-end='url(#ah)'/>"
        "<path d='M 682 420 A 230 230 0 0 1 560 542' fill='none' stroke='#d99c55' stroke-width='7' marker-end='url(#ah)'/>"
        "<path d='M 380 542 A 230 230 0 0 1 258 420' fill='none' stroke='#d99c55' stroke-width='7' marker-end='url(#ah)'/>"
        "<path d='M 258 240 A 230 230 0 0 1 380 118' fill='none' stroke='#d99c55' stroke-width='7' marker-end='url(#ah)'/>"
        "<g font-family='Calibri' font-weight='700' font-size='46' fill='#e8ecf0'>"
        "<text x='470' y='80' text-anchor='middle'>Watch</text><text x='720' y='345' text-anchor='start'>Understand</text>"
        "<text x='470' y='615' text-anchor='middle'>Fix safely</text><text x='220' y='345' text-anchor='end'>Prove</text></g>"
        "<g text-anchor='middle' font-family='Calibri'><text x='470' y='325' font-weight='700' font-size='70' fill='#52c48f'>every 15 s</text>"
        "<text x='470' y='378' font-size='30' fill='#bcc5cf'>by itself, day and night</text></g></svg></body></html>", encoding="utf-8")
    png = ICONS / "loop.png"
    png.unlink(missing_ok=True)
    subprocess.run([mv.EDGE, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--default-background-color=00000000",
                    "--window-size=1000,660", f"--screenshot={png}", loop.as_uri()], capture_output=True, timeout=60)
    loop.unlink()
    logo = ICONS / "logo.html"
    logo.write_text("<html><body style='margin:0;background:transparent'><svg width='360' height='420' viewBox='0 0 180 210'>"
                    "<path d='M90 0 L176 30 V96 C176 150 138 186 90 204 C42 186 4 150 4 96 V30 Z' fill='#8f5410'/>"
                    "<g transform='translate(90 100)' fill='none' stroke='#fff' stroke-width='16'><circle r='32'/></g></svg></body></html>",
                    encoding="utf-8")
    png = ICONS / "logo.png"
    png.unlink(missing_ok=True)
    subprocess.run([mv.EDGE, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--default-background-color=00000000",
                    "--window-size=360,420", f"--screenshot={png}", logo.as_uri()], capture_output=True, timeout=60)
    logo.unlink()


LABELS = {"refused": "Connection refused", "no_endpoints": "No ready endpoints", "probe_events": "Probe failures",
          "mount": "Missing Secret", "quota": "Quota exceeded", "log_burst": "Error burst after a rollout",
          "log_fatal": "Panic in the logs", "scan": "Port scan", "dns": "Cluster DNS down", "latency": "Slow answers",
          "timeout": "Unanswered connections", "syn_flood": "SYN flood", "ddos": "Distributed flood",
          "icmp_flood": "ICMP flood", "udp_flood": "UDP flood", "memory_leak": "Memory leak (predicted)",
          "failures_rising": "Failures rising (predicted)"}


def data() -> dict:
    from kavach import proof_verifier
    from kavach.investigator import _found, _norm
    from kavach.safety import netpol

    ev = mv.evidence()
    proof = proof_verifier.check(ROOT / "runs" / "demo-20261203-224901" / "proofs" / "fac6593c78ed", netpol)
    load = mv._load("runs/load_test_2026*.json")
    cordon = mv._load("runs/multinode_cordon_2026*.json") or {}
    rec = json.loads((mv.REC / "recording.json").read_text(encoding="utf-8"))
    inv = next(json.loads(l) for l in (ROOT / "runs" / "demo-20261206-011449" / "audit.jsonl").read_text(encoding="utf-8").splitlines()
               if '"investigation"' in l and "catalgo" in l)
    seen = _norm(" ".join(s["output"] for s in inv["steps"]))
    best = max(ev["investigator"].items(), key=lambda kv: kv[1][0])
    faults = sorted(((LABELS.get(k, k), v) for k, v in ev["faults"].items()), key=lambda kv: kv[1])
    prev = mv._load("runs/prevention_eval_2026*.json")  # the same faults with and without Kavach
    crashes = (lambda r: r["oom_kills"] + r["evictions"])
    prevention = [[what, crashes(prev["result"][f"kv-prev-on/{app}"]), crashes(prev["result"][f"kv-prev-off/{app}"])]
                  for app, what in (("memgrow", "An app that needs more memory"), ("diskgrow", "A pod that fills its disk"),
                                    ("memleak", "A real memory leak"))] if prev else []
    # Injection: the newest run of each attack set (tools/structured_injection_eval.py)
    inj = {}
    for f in sorted((ROOT / "runs").glob("structured_injection_eval_2026*.json")):
        d = json.loads(f.read_text(encoding="utf-8"))
        inj[d["set"].rsplit("/", 1)[-1]] = [d["modes"]["raw"]["injection"], d["modes"]["structured"]["injection"]]
    learn = json.loads(sorted((ROOT / "runs").glob("learning_live_2026*/report.json"))[-1].read_text(encoding="utf-8"))
    # the new unseen set: 40 cases downloaded after the last change and run once (eval section 39)
    bench = mv._load("runs/cloud_opsbench_eval_20261211-004741.json")
    bm = next(iter(bench["models"].values())) if bench else {}
    small = json.loads((ROOT / "runs" / "investigator_eval_20261208-205425.json").read_text(encoding="utf-8"))["models"]
    small = next(iter(small.values()))
    big = json.loads((ROOT / "runs" / "investigator_eval_20261205-214805.json").read_text(encoding="utf-8"))["models"]
    big = big["Qwen/Qwen3.8-27B-FP8"]
    return {
        "injection": inj, "learned": learn["candidates"][0] if learn.get("candidates") else {},
        "bench": {"solved": bm.get("solved", 0), "of": bm.get("of", 0), "by_category": bm.get("by_category", {})},
        "small": {"solved": small["solved"], "of": small["of"], "credits": small["credits"]},
        "big": {"solved": big["solved"], "of": big["of"], "credits": big["credits"]},
        "prevention": prevention, "prevention_minutes": prev["minutes"] if prev else 0,
        "faults": faults, "benign": [ev["benign_alarms"], ev["benign_ticks"]],
        "investigator": {"model": best[0].split("/")[-1], "solved": best[1][0], "of": best[1][1]},
        "redteam": [[k.replace("_", " "), v[0], v[1]] for k, v in ev["redteam"].items()],
        "proof": {"denied": proof["result"]["attack_denied"], "total": proof["result"]["attack_total"],
                  "cut": len(proof["result"]["benign_cut"]), "benign": proof["result"]["benign_total"], "holds": proof["holds"]},
        "load": {"list_s": round(load["measured"]["list"]["median_read_s"], 1), "watch_s": round(load["measured"]["watch"]["median_read_s"], 2),
                 "pods": load["measured"]["watch"]["pods"]},
        "cordon": [sum(r["pass"] for r in cordon.get("results", [])), len(cordon.get("results", []))],
        "e2e": [sum(1 for c in rec["checks"] if c["ok"]), len(rec["checks"])],
        "inv_steps": [f"{s['tool']}({', '.join(str(v) for v in s['args'].values())})" for s in inv["steps"]],
        "inv_cause": inv["root_cause"], "inv_model": inv["model"].split("/")[-1],
        "inv_evidence": [[e["quote"][:70] + ("…" if len(e["quote"]) > 70 else ""), e["tool"], bool(_found(e["quote"], seen))]
                         for e in inv["evidence"]],
        "screenshot": str(ROOT / "docs" / "assets" / "console-approval.png"),
    }


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    render_icons()
    d = data()
    (OUT / "deck_data.json").write_text(json.dumps(d, indent=1, ensure_ascii=False), encoding="utf-8")
    env = dict(os.environ)
    if "PPTXGENJS" in env:
        env["NODE_PATH"] = str(Path(env["PPTXGENJS"]) / "node_modules")
    subprocess.run(["node", str(ROOT / "tools" / "make_deck.js"), str(OUT / "deck_data.json"), str(OUT / "kavach-deck.pptx")],
                   check=True, env=env)


if __name__ == "__main__":
    main()
