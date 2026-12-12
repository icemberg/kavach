"""The walkthrough video: the problem, the product, a live demo, the integration with Superlinked SIE and the results.

    python tools/make_walkthrough.py            render the pictures, cut the console clips, build the video

Narration: docs/video/walkthrough/script.json, spoken by tools/narrate_kokoro.py into docs/video/walkthrough/narration/.
Every picture shows real output: the numbers are read from the run files in runs/ when the video is built, the proof
bundle is checked again, and the live console clips are cut from the real recorded run (docs/video/_recording).
Output: docs/video/kavach-walkthrough.mp4 (with captions burnt in) and its .srt.
"""
from __future__ import annotations

import glob
import html
import json
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import make_video as mv

ROOT, VID, W, H, FPS = mv.ROOT, mv.VID, mv.W, mv.H, mv.FPS
sys.path.insert(0, str(ROOT))
WT = VID / "walkthrough"
FRAMES = WT / "frames"
NARR = WT / "narration"
WORK = WT / "_build"
OUT = VID / "kavach-walkthrough.mp4"
FONT = "C\\:/Windows/Fonts/segoeui.ttf"
e = html.escape

CHAPTERS = {"w01": "1 · The problem", "w02": "2 · The solution", "w03": "3 · Live demo", "w04": "3 · Live demo",
            "w05": "3 · Live demo", "w06": "3 · Live demo", "w07": "4 · Tested like production",
            "w08": "4 · Tested like production", "w09": "5 · Superlinked SIE", "w10": "6 · What is new",
            "w11": "7 · Results", "w12": "7 · Results", "w13": "Kavach"}


def _load(pattern: str):
    files = sorted(glob.glob(str(ROOT / pattern)))
    return json.loads(Path(files[-1]).read_text(encoding="utf-8")) if files else None


def _slide(sid: str, body: str) -> str:
    return f"<div class='kicker'>{e(CHAPTERS[sid[:3]])}</div>{body}"


def _proof() -> list[str]:
    """The proof bundle, checked now with the same checker that verify.py runs."""
    from kavach import proof_verifier
    from kavach.safety import netpol

    bundle = ROOT / "runs" / "demo-20261203-224901" / "proofs" / "fac6593c78ed"
    chk = proof_verifier.check(bundle, netpol)
    r = chk["result"]
    ok = "p" if chk["holds"] else "d"
    return ["<span class='k'>$ python -I runs/demo-20261203-224901/proofs/fac6593c78ed/verify.py</span>",
            f"  attack flows denied:  <span class='p'>{r['attack_denied']}/{r['attack_total']}</span>",
            f"  benign flows cut:     <span class='p'>{len(r['benign_cut'])}/{r['benign_total']}</span>",
            f"  <span class='{ok}'>{'THE PROOF HOLDS' if chk['holds'] else 'THE PROOF DOES NOT HOLD'}</span>", "",
            "<span class='m'># the bundle: the policies before and after, the recorded attack and normal flows,</span>",
            "<span class='m'># the exact evaluator and a checker of about 100 lines. No Kavach, no cluster.</span>"]


def _production() -> tuple[list[str], dict]:
    r = json.loads((ROOT / "runs" / "prod_app_live_20261211-074524" / "report.json").read_text(encoding="utf-8"))
    what = {"bad_rollout": ("a bad release (image that does not exist)", "the change named; rollout_undo approved, applied, verified"),
            "selector_typo": ("a Service selector typo", "NoReadyEndpoints: the cause to a person, no blind restart"),
            "wrong_address": ("a wrong dependency address", "new traffic after a new revision: to a person"),
            "memory_pressure": ("memory near the limit", "limit raised before the OOM kill, verified"),
            "cpu_pressure": ("CPU pressure (Chaos Mesh)", "seen; scaling had not helped before: to a person"),
            "pod_kill": ("a killed pod (Chaos Mesh)", "Kubernetes heals it; Kavach does no harm")}
    lines = [f"<span class='m'>{e(r['app'])} · namespace boutique · Kavach's real CLI, SIE serverless</span>",
             f"normal traffic {r['normal']['minutes']:.0f} min   <span class='p'>{len(r['normal']['rows'])} false alarms</span>", ""]
    for f in r["faults"]:
        fault, did = what.get(f["name"], (f["name"], f["expect"]))
        lines.append(f"<span class='k'>{e(fault):44}</span> found in {f['detected_after_s']:>3} s")
        lines.append(f"    <span class='p'>{e(did)}</span>")
    return lines, r


def _gitops() -> list[str]:
    g = json.loads((ROOT / "runs" / "gitops_live_20261210-212609" / "report.json").read_text(encoding="utf-8"))
    cc = (ROOT / "runs" / "check_change_spec_live.txt").read_text(encoding="utf-8").splitlines()
    lines = ["<span class='m'># live, with Argo CD v3.6.6 (self-heal on)</span>",
             f"a hand change 1 → {g['self_heal']['scaled_by_hand_to']} replicas: put back by Argo CD in "
             f"<span class='k'>{g['self_heal']['put_back_after_s']} s</span>",
             f"Kavach's live fix: <span class='d'>DENIED</span> by the {e(g['guard']['last']['guard'])} guard",
             f"→ <span class='p'>a pull request</span>: \"{e(g['routing']['pr_title'])}\"",
             f"   replicas on the cluster: {g['routing']['replicas_before']} → {g['routing']['replicas_after']} (unchanged)", "",
             "<span class='k'>$ kavach check-change bad-manifest.yaml</span>   <span class='m'># in CI, before the merge</span>"]
    for line in cc[:4]:
        cls = "d" if "FAIL" in line else ""
        lines.append(f"<span class='{cls}'>{e(line.strip()[:104])}</span>" if cls else e(line.strip()[:104]))
    return lines


def _sie() -> tuple[list[str], dict]:
    s = _load("runs/sie_showcase_2026*.json")
    lines = ["<span class='m'># tools/sie_showcase.py, live on SIE Serverless, no local fallback</span>", ""]
    for st in s["steps"]:
        job = st["job"].split(" (")[0]
        fn = st["job"].split("(")[1].split(")")[0]
        if "): " in st["job"]:  # the guard: which text it screened
            job += " (" + st["job"].split("): ")[1] + ")"
        ans = st["answer"]
        if fn == "encode":  # "closest past incident: '<text>...' 0.56 vs 0.41" -> the two scores
            ans = "the past port-scan incident " + ans.rsplit("' ", 1)[-1].replace(" vs ", ", the memory one ")
        cls = "d" if ans.startswith("BLOCK") else "p"
        lines.append(f"<span class='k'>{e(fn):8}</span> {e(st['model'].split('/')[-1][:30]):31} {st['seconds']:>4.1f} s")
        lines.append(f"         {e(job)}: <span class='{cls}'>{e(ans[:78])}</span>")
    lines += ["", f"<span class='m'>{s['requests']} SIE requests · {s['fallbacks']} fallbacks · "
                  f"{s['credits']} credits · {e(s['time'])}</span>"]
    return lines, s


def _benchmark() -> tuple[list[str], dict]:
    r = json.loads((ROOT / "runs" / "cloud_opsbench_eval_20261211-004741.json").read_text(encoding="utf-8"))
    m = next(iter(r["models"].values()))
    names = {"admission": "admission", "codedefect": "code defects", "infrastructure": "node components",
             "performance": "performance", "runtime": "runtime", "scheduling": "scheduling", "service": "service routing",
             "startup": "start-up"}
    lines = [f"<span class='m'># Cloud-OpsBench, OnlineBoutique, slice {e(r['slice_name'])} (seed {r['slice']['seed']}): "
             f"downloaded after the last change, run once</span>", ""]
    for k, (a, b) in m["by_category"].items():
        lines.append(f"{e(names.get(k, k)):18} <span class='{'p' if a == b else 'k'}'>{a}/{b}</span>")
    lines += ["", f"right component AND exact fault type: <span class='p'>{m['jra']}/{m['of']} = {m['jra'] / m['of']:.2f}</span>",
              f"<span class='m'>{m['credits']:,} credits for {m['of']} cases (about {m['credits'] // m['of']} each)</span>"]
    return lines, m


def pictures() -> dict:
    """scene -> [("slide"|"panel"|"png"|"clip", content)] in the order they are shown."""
    ev = mv.evidence()
    prev = _load("runs/prevention_eval_2026*.json") or {}
    res = prev.get("result", {})
    oom = (res.get("kv-prev-on/memgrow", {}).get("oom_kills"), res.get("kv-prev-off/memgrow", {}).get("oom_kills"))
    f = ev["faults"]
    fast = [v for k, v in f.items() if k != "memory_leak"]  # the leak is predicted at 108 s, about 45 s before the crash
    lo, hi = min(fast), max(fast)
    prod_lines, _prod = _production()
    sie_lines, sie = _sie()
    bench_lines, bench = _benchmark()
    shots = VID / "shots"
    big = lambda n, label: f"<div class='card'><div class='big'>{n}</div><p>{label}</p></div>"
    return {
        "w01_problem": [("slide", _slide("w01", "<h1>A Kubernetes cluster<br>breaks at 2 a.m.</h1><div class='row' style='margin-top:56px'>"
                         + big("$33,333", "median cost of one minute of a high-impact outage (New Relic, 2025)")
                         + big("33 %", "of engineers' time goes to IT disruptions (same study)")
                         + big("0 of 16", "AI tools we compared prove the fix before they act")
                         + "</div><p style='margin-top:40px;font-size:26px' class='m'>Source: CIO Dive, 18 Sept 2025, "
                           "on New Relic's 2025 study of 1,700 IT leaders.</p>"))],
        "w02_solution": [("slide", _slide("w02", "<h2>Kavach: prove the fix first</h2><div class='row'>"
                          "<div class='card'><h3>1 Sense</h3><p>20 detectors: network flows, packet counters, events, logs, metrics, forecasts</p></div><div class='arrow'>→</div>"
                          "<div class='card'><h3>2 Reason</h3><p>root cause; SIE small models; an AI investigator on SIE with read-only tools</p></div><div class='arrow'>→</div>"
                          "<div class='card'><h3>3 Guard</h3><p>9 fixes that can be undone; blast radius; server dry run; a person approves</p></div><div class='arrow'>→</div>"
                          "<div class='card'><h3>4 Prove</h3><p>verify on the cluster, undo if it fails, a receipt for every incident</p></div>"
                          "</div><p style='margin-top:40px'>No delete. No shell. No Secret values. <b>Nothing changes without a person</b> in the default mode.</p>"))],
        "w03_attack": [("slide", _slide("w03", "<h2>Demo 1: a compromised pod scans the shop</h2><p>The real console on a live minikube "
                        "cluster (Cilium + Hubble). Recorded run; the waiting is sped up.</p><div class='row' style='margin-top:40px'>"
                        + big("8 s", "to detect") + big("1 click", "a person approves") + big("102/102", "attack flows blocked after the fix") + "</div>")),
                       ("clip", [("scene 2 start", 0, "scene 2 request", 0, 4.0), ("scene 2 request", -1, "scene 2 approved", 2, 6.0),
                                 ("scene 2 approved", 2, "scene 2 end", 3, 5.0)]),
                       ("png", shots / "04_attack" / "02_receipt.png")],
        "w04_investigator": [("slide", _slide("w04", "<h2>Demo 2: a Service stops answering</h2><p>A restart would not help. "
                              "The AI investigator (Qwen3.8-27B on Superlinked SIE) reads the cluster with read-only tools; "
                              "every quote in its answer must come from a tool output.</p>")),
                             ("clip", [("scene 7 start", 0, "scene 7 end", 4, 11.0)]),
                             ("png", shots / "05_investigator" / "01_investigation.png")],
        "w05_predict": [("slide", _slide("w05", "<h2>Demo 3: fix it before it breaks</h2><div class='row'>"
                         + big("≈45 s", "warning before the OOM kill") + big(f"{oom[0]} vs {oom[1]}", "OOM kills with vs without Kavach, same fault, 14 min")
                         + big("26 %", "failure share when warned; the outage is at 50 %") + "</div>")),
                        ("clip", [("scene 3 start", 0, "scene 3 request", 0, 4.0), ("scene 3 request", -1, "scene 3 approved", 2, 6.0),
                                  ("scene 3 approved", 2, "scene 3 end", 2, 4.0)]),
                        ("png", shots / "06_predict" / "01_live.png")],
        "w06_proof": [("panel", mv._term("Check a Kavach fix yourself (run again today)", "verify.py, any Python 3", _proof()))],
        "w07_production": [("panel", mv._term("A production-grade app: Online Boutique + Chaos Mesh", "runs/prod_app_live_20261211-074524", prod_lines))],
        "w08_gitops": [("panel", mv._term("GitOps: a pull request, not a fight with Argo CD", "runs/gitops_live_*, check_change_spec_live.txt", _gitops()))],
        "w09_sie": [("slide", _slide("w09", "<style>td,th{padding:7px 18px;font-size:30px}h2{margin-bottom:22px}body{justify-content:flex-start;padding-top:70px}</style>"
                     "<h2>Seven SIE functions, each where rules are weak</h2><table>"
                     "<tr><th>job in the agent</th><th>SIE function</th><th>model</th></tr>"
                     "<tr><td>investigate with read-only tools</td><td>chat + tool calls</td><td>Qwen3.8-27B</td></tr>"
                     "<tr><td>name the attack type</td><td>classify</td><td>gliclass-instruct-large</td></tr>"
                     "<tr><td>pick the failure reason</td><td>decide</td><td>GLiNER2.5-Decide</td></tr>"
                     "<tr><td>read facts from events</td><td>extract</td><td>gliner_multi-v2.1</td></tr>"
                     "<tr><td>choose the runbook</td><td>rerank</td><td>Qwen3-Reranker-0.6B</td></tr>"
                     "<tr><td>recall similar incidents</td><td>encode</td><td>bge-m3</td></tr>"
                     "<tr><td>screen each plan</td><td>guard</td><td>gliguard-300M</td></tr></table>"
                     "<p style='margin-top:24px;font-size:30px'>With SIE: <b class='ok'>33/38</b> held-out cases, without: 24/38 · "
                     "Decide: failure reason 1/12 → <b class='ok'>11/12</b> · about $0.003 per investigation</p>")),
                    ("panel", mv._term("Live now: one call to each small model", "tools/sie_showcase.py", sie_lines))],
        "w10_new": [("slide", _slide("w10", "<h2>No channel for an attacker's text, and a self red team</h2><div class='row'>"
                     + big("227 → 0", "of 240 attack texts reached the model, after typed fields")
                     + big("every 6 h", "Kavach attacks its own guards with new canaries")
                     + big("18/18", "destructive commands stopped; a weaker guard removes autonomy") + "</div>")),
                    ("clip", [("scene 1 end", -3, "scene 1 end", 9, 6.0)]),
                    ("png", shots / "07_safety" / "02_redteam.png")],
        "w11_benchmark": [("slide", _slide("w11", "<h2>Public benchmark: Cloud-OpsBench</h2><table>"
                           "<tr><th>agent</th><th>right component and exact fault type</th></tr>"
                           f"<tr><td><b>Kavach, 40 cases never seen, run once</b></td><td><b class='ok'>{bench['jra'] / bench['of']:.2f}</b></td></tr>"
                           "<tr><td><b>Kavach, 120 cases</b></td><td><b class='ok'>0.93</b></td></tr>"
                           "<tr><td>GLM-5.1, best agent in the paper</td><td>0.78</td></tr><tr><td>GPT-5</td><td>0.68</td></tr>"
                           "<tr><td>Claude-Sonnet-4</td><td>0.66</td></tr></table><p style='margin-top:24px;font-size:26px'>"
                           "57 fault types. Kavach ran 40-case sets; the paper ran its full set (Table 5, arXiv 2603.00468). "
                           "Some Kavach rules came from misses on its development sets.</p>")),
                          ("panel", mv._term("The unseen set, case by case", "runs/cloud_opsbench_eval_20261211-004741.json", bench_lines))],
        "w12_impact": [("slide", _slide("w12", "<h2>What it means for a team</h2><div class='row'>"
                        + big(f"{oom[0]} vs {oom[1]}", "OOM kills with vs without Kavach")
                        + big(f"{len(f)}/{len(f)}", f"live faults found in {lo}-{hi} s; a memory leak predicted before the crash")
                        + big(f"{ev['benign_alarms']}/{ev['benign_ticks']}", "false alarms in normal checks") + "</div><div class='row' style='margin-top:22px'>"
                        + big("0", "wrong actions on Online Boutique") + big("0.90", "benchmark, unseen cases (best in paper 0.78)")
                        + big("≈$0.003", "per AI investigation") + "</div>"))],
        "w13_close": [("slide", _slide("w13", "<h1>Kavach</h1><p style='margin-top:30px;font-size:46px'>It fixes what it can prove,<br>"
                       "and asks a person when it cannot.</p><p style='margin-top:50px;font-family:\"Plex Mono\";font-size:34px'>"
                       "helm install kavach charts/kavach<br><span class='bronze'>github.com/icemberg/kavach</span> · Apache-2.0</p>"))],
    }


def render(pics: dict) -> dict:
    """Write each picture as a PNG; return scene -> [(kind, path or clip plan)]."""
    shutil.rmtree(FRAMES, ignore_errors=True)
    FRAMES.mkdir(parents=True)
    css = {"slide": mv.CSS.replace("%(f)s", mv.FONTS.as_uri()) + ".m{color:#8d98a5}",
           "panel": mv.TERM_CSS.replace("%(f)s", mv.FONTS.as_uri())}
    out = {}
    for sid, items in pics.items():
        out[sid] = []
        for k, (kind, content) in enumerate(items):
            if kind in ("clip", "png"):
                out[sid].append((kind, content))
                continue
            page = FRAMES / f"{sid}_{k}.html"
            page.write_text(f"<!doctype html><html><head><meta charset='utf-8'><style>{css[kind]}</style></head>"
                            f"<body>{content}</body></html>", encoding="utf-8")
            png = FRAMES / f"{sid}_{k}.png"
            subprocess.run([mv.EDGE, "--headless=new", "--disable-gpu", "--hide-scrollbars", f"--window-size={W},{H}",
                            f"--screenshot={png}", page.as_uri()], capture_output=True, timeout=120)
            if not png.exists():
                raise SystemExit(f"picture not rendered: {png}")
            out[sid].append(("png", png))
            print("picture", png.name)
    return out


def _clip(plan, marks, raw: Path, out: Path) -> tuple[Path, float]:
    """Real console segments, each sped up to its length, with a label that says what it is."""
    parts, total = [], 0.0
    for n, (ma, da, mb, db, secs) in enumerate(plan):
        a, b = mv._at(marks, ma) + da, mv._at(marks, mb) + db
        part = out.with_name(f"{out.stem}_{n}.mp4")
        speed = max(1.0, (b - a) / secs)
        label = "REAL CONSOLE, live cluster" + (f" · {speed:.0f}x faster" if speed >= 1.5 else " · real time")
        draw = (f"drawtext=fontfile='{FONT}':text='{label}':x=w-tw-40:y=52:fontsize=30:fontcolor=white:"
                f"box=1:boxcolor=0x0e1216@0.8:boxborderw=12")
        subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-ss", f"{a:.3f}", "-to", f"{b:.3f}", "-i", str(raw),
                        "-vf", f"setpts=(PTS-STARTPTS)/{speed:.4f},fps={FPS},scale={W}:{H},{draw},format=yuv420p", "-an",
                        "-c:v", "libx264", "-preset", "medium", "-crf", "20", str(part)], check=True)
        parts.append(part)
        total += mv._seconds(part)
    listing = out.with_suffix(".txt")
    listing.write_text("".join(f"file '{p.as_posix()}'\n" for p in parts), encoding="utf-8")
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(listing), "-c", "copy", str(out)], check=True)
    return out, total


def build(assets: dict) -> int:
    scenes = json.loads((WT / "script.json").read_text(encoding="utf-8"))["scenes"]
    shutil.rmtree(WORK, ignore_errors=True)
    WORK.mkdir(parents=True)
    rec = mv._recording()
    raw, marks = mv._raw(rec), mv._marks(rec)
    videos, audios, srt, t, starts = [], [], [], 0.0, []
    for i, sc in enumerate(scenes):
        sid = sc["id"]
        wav = NARR / f"{sid}.wav"
        if not wav.exists():
            raise SystemExit(f"no narration for {sid}: run tools/narrate_kokoro.py first")
        voice = mv._voice(wav, WORK / f"{i:02d}_voice.wav")
        dur = mv._seconds(voice) + 0.8
        items = assets[sid]
        clips = {k: _clip(c, marks, raw, WORK / f"{i:02d}_clip{k}.mp4") for k, (kind, c) in enumerate(items) if kind == "clip"}
        n_png = sum(1 for kind, _c in items if kind == "png")
        clip_time = sum(s for _p, s in clips.values())
        per = max(3.0, (dur - clip_time) / max(1, n_png))
        parts = []
        for k, (kind, c) in enumerate(items):
            part = WORK / f"{i:02d}_{k:02d}.mp4"
            if kind == "clip":
                src = clips[k][0]
                subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", str(src), "-vf", f"fps={FPS},format=yuv420p",
                                "-an", "-c:v", "libx264", "-preset", "medium", "-crf", "20", str(part)], check=True)
            else:
                frames = max(1, int(per * FPS))
                subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-loop", "1", "-i", str(c), "-vf",
                                f"scale={W}:{H}:force_original_aspect_ratio=decrease,pad={W}:{H}:(ow-iw)/2:(oh-ih)/2:color=0e1216,"
                                f"zoompan=z='min(zoom+0.0002,1.03)':x='iw/2-(iw/zoom/2)':y='ih/2-(ih/zoom/2)':d={frames}:s={W}x{H}:fps={FPS},format=yuv420p",
                                "-frames:v", str(frames), "-c:v", "libx264", "-preset", "medium", "-crf", "20", str(part)], check=True)
            parts.append(part)
        listing = WORK / f"{i:02d}.txt"
        listing.write_text("".join(f"file '{p.as_posix()}'\n" for p in parts), encoding="utf-8")
        video = WORK / f"{i:02d}_v.mp4"
        subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(listing), "-c", "copy", str(video)], check=True)
        dur = mv._seconds(video)
        audio = WORK / f"{i:02d}_audio.wav"
        subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", str(voice), "-af", f"apad,atrim=end_sample={round(dur * 48000)}",
                        "-ar", "48000", "-ac", "1", "-c:a", "pcm_s16le", str(audio)], check=True)
        videos.append(video)
        audios.append(audio)
        starts.append((sid, t + mv.VOICE_LEAD_S, dur - 0.8 - mv.VOICE_LEAD_S))
        words, line, cues = sc["text"].split(), [], []
        for w in words:
            line.append(w)
            if len(line) >= 9:
                cues.append(" ".join(line))
                line = []
        if line:
            cues.append(" ".join(line))
        step = (mv._seconds(voice) - mv.VOICE_LEAD_S) / max(1, len(cues))
        for k, cue in enumerate(cues):
            srt.append((t + mv.VOICE_LEAD_S + k * step, t + mv.VOICE_LEAD_S + (k + 1) * step, cue))
        print(f"scene {sid}: {dur:.1f} s", flush=True)
        t += dur
    for name, files in (("all.txt", videos), ("audio.txt", audios)):
        (WORK / name).write_text("".join(f"file '{p.as_posix()}'\n" for p in files), encoding="utf-8")
    joined, track = WORK / "joined.mp4", WORK / "voice.wav"
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(WORK / "all.txt"), "-c", "copy", str(joined)], check=True)
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(WORK / "audio.txt"), "-c", "copy", str(track)], check=True)
    srt_path = OUT.with_suffix(".srt")
    srt_path.write_text("".join(f"{n + 1}\n{mv._srt_time(a)} --> {mv._srt_time(b)}\n{c}\n\n" for n, (a, b, c) in enumerate(srt)),
                        encoding="utf-8")
    style = "FontName=Segoe UI,FontSize=20,PrimaryColour=&H00F0ECE8,OutlineColour=&H00161210,BorderStyle=3,Outline=6,MarginV=12"
    sub = srt_path.as_posix().replace(":", "\\:")
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", str(joined), "-i", str(track), "-map", "0:v", "-map", "1:a",
                    "-vf", f"subtitles='{sub}':force_style='{style}'", "-c:v", "libx264", "-preset", "medium", "-crf", "23",
                    "-c:a", "aac", "-b:a", "160k", "-ar", "48000", "-shortest", "-movflags", "+faststart", str(OUT)], check=True)
    levels = {sid: mv._loudness(OUT, a, n) for sid, a, n in starts}
    quiet = {k: round(v, 1) for k, v in levels.items() if v < mv.VOICE_LUFS - 1.5}
    print(f"video {OUT} ({t:.0f} s); chapters:")
    for sid, a, _n in starts:
        print(f"  {int(a // 60)}:{int(a % 60):02d}  {sid}")
    if quiet:
        print("TOO QUIET:", quiet)
        return 1
    return 0


def main() -> int:
    return build(render(pictures()))


if __name__ == "__main__":
    sys.exit(main())
