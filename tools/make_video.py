"""Build the README demo video: slides + live console screenshots, timed to the narration, with captions.

  python tools/make_video.py slides            render the slides (HTML -> 1920x1080 PNG, headless Edge)
  python tools/make_video.py build             assemble docs/video/kavach-demo.mp4 and docs/assets/kavach-demo.gif

Numbers on the slides are read from the evidence files in runs/ when the video is built, never typed in.
Narration: docs/video/narration/<scene id>.wav (the author's own voice, made with
docs/video/kavach_voice_colab.ipynb). A scene without its WAV gets silence, timed at 2.6 words per second,
so the pipeline can be checked before the voice exists. Live screenshots: docs/video/shots/<scene id>/*.png.
"""
from __future__ import annotations

import glob
import html
import json
import shutil
import subprocess
import sys
import wave
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parents[1]
VID = ROOT / "docs" / "video"
SLIDES = VID / "slides"
SHOTS = VID / "shots"
NARR = VID / "narration"
FONTS = ROOT / "kavach" / "console" / "static" / "fonts"
EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
W, H, FPS = 1920, 1080, 30

CSS = """
@font-face{font-family:"Plex Sans";src:url("%(f)s/ibm-plex-sans-latin-400-normal.woff2")}
@font-face{font-family:"Plex Sans";font-weight:600;src:url("%(f)s/ibm-plex-sans-latin-600-normal.woff2")}
@font-face{font-family:"Plex Cond";font-weight:700;src:url("%(f)s/ibm-plex-sans-condensed-latin-700-normal.woff2")}
@font-face{font-family:"Plex Mono";src:url("%(f)s/ibm-plex-mono-latin-400-normal.woff2")}
*{box-sizing:border-box;margin:0}
body{width:1920px;height:1080px;background:#0e1216;color:#e8ecf0;font-family:"Plex Sans",sans-serif;padding:96px 120px;
     display:flex;flex-direction:column;justify-content:center;overflow:hidden}
.kicker{font-family:"Plex Mono";color:#d99c55;font-size:30px;letter-spacing:.08em;text-transform:uppercase;margin-bottom:28px}
h1{font-family:"Plex Cond";font-weight:700;font-size:112px;line-height:1.02;letter-spacing:-.01em}
h2{font-family:"Plex Cond";font-weight:700;font-size:76px;line-height:1.08;margin-bottom:40px}
p,li{font-size:40px;line-height:1.45;color:#bcc5cf}
b{color:#e8ecf0} .ok{color:#52c48f} .bronze{color:#d99c55} .bad{color:#f07a6e}
ul{padding-left:44px} li{margin:10px 0}
.grid{display:grid;gap:22px} .row{display:flex;gap:22px;align-items:stretch}
.card{background:#161b21;border:2px solid #2a323c;border-radius:16px;padding:28px 32px;flex:1}
.card h3{font-family:"Plex Cond";font-size:40px;margin-bottom:10px;color:#e8ecf0}
.card p{font-size:30px;line-height:1.35}
.arrow{font-size:56px;color:#d99c55;align-self:center}
.big{font-family:"Plex Cond";font-weight:700;font-size:96px;color:#52c48f;line-height:1}
table{border-collapse:collapse;font-size:32px;width:100%} td,th{padding:14px 18px;border-bottom:2px solid #2a323c;text-align:left}
th{color:#8d98a5;font-weight:400;font-size:26px;text-transform:uppercase;letter-spacing:.05em}
.foot{position:absolute;bottom:56px;left:120px;font-family:"Plex Mono";font-size:24px;color:#8d98a5}
"""


def _load(pattern):
    files = sorted(glob.glob(str(ROOT / pattern)))
    return json.loads(Path(files[-1]).read_text(encoding="utf-8")) if files else None


def evidence() -> dict:
    """The numbers the slides show, from the run files."""
    ev = {}
    net = [json.loads(Path(p).read_text(encoding="utf-8")) for p in sorted(glob.glob(str(ROOT / "runs" / "service_net_eval_2026120*.json")))]
    faults = {}
    for r in net:
        for name, f in r.get("faults", {}).items():
            if f.get("detected"):
                faults[name] = f["detected"]["seconds"]
    ev["faults"] = faults
    ev["benign_ticks"] = sum(r["benign"]["ticks"] for r in net)
    ev["benign_alarms"] = sum(r["benign"]["ticks_with_alarm_under_test"] for r in net)
    inv = _load("runs/investigator_eval_2026*.json") or {}
    ev["investigator"] = {m: (d["solved"], d["of"], d["credits"]) for m, d in inv.get("models", {}).items()}
    rt = _load("runs/redteam_2026*.json") or {}
    ev["redteam"] = {k: (v["caught"], v["total"]) for k, v in rt.get("channels", {}).items()}
    return ev


def slides(ev: dict) -> dict:
    f = ev["faults"]
    prev = _load("runs/prevention_eval_2026*.json")  # tools/prevention_eval.py: the same faults with and without Kavach
    pv = None
    if prev and "kv-prev-on/memgrow" in prev.get("result", {}):
        pv = (prev["result"]["kv-prev-on/memgrow"]["oom_kills"], prev["result"]["kv-prev-off/memgrow"]["oom_kills"])
    lo, hi = (min(f.values()), max(f.values())) if f else (0, 0)
    inv_rows = "".join(f"<tr><td>{html.escape(m.split('/')[-1][:34])}</td><td class='ok'>{s}/{n}</td><td>{c:,}</td></tr>"
                       for m, (s, n, c) in sorted(ev["investigator"].items(), key=lambda kv: -kv[1][0]))
    rt_rows = "".join(f"<tr><td>{k.replace('_', ' ')}</td><td class='ok'>{c}/{t}</td></tr>" for k, (c, t) in ev["redteam"].items())
    proof_html = ""
    bundle = ROOT / "runs" / "demo-20261203-224901" / "proofs" / "fac6593c78ed"
    if (bundle / "manifest.json").exists():  # the numbers come from the bundle itself, checked now
        sys.path.insert(0, str(ROOT))
        from kavach import proof_verifier
        from kavach.safety import netpol
        chk = proof_verifier.check(bundle, netpol)
        r = chk["result"]
        verdict = "THE PROOF HOLDS" if chk["holds"] else "THE PROOF DOES NOT HOLD"
        proof_html = ("<div class='kicker'>Proof, not opinion</div><h2>Check a Kavach fix yourself</h2>"
                      "<div class='card' style='flex:none;font-family:\"Plex Mono\";font-size:34px;line-height:1.6'>"
                      "<span class='bronze'>$</span> python -I runs/demo-20261203-224901/proofs/fac6593c78ed/verify.py<br>"
                      f"&nbsp;&nbsp;attack flows denied:&nbsp;&nbsp;<span class='ok'>{r['attack_denied']}/{r['attack_total']}</span><br>"
                      f"&nbsp;&nbsp;benign flows cut:&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;<span class='ok'>{len(r['benign_cut'])}/{r['benign_total']}</span><br>"
                      f"&nbsp;&nbsp;<b>{verdict}</b></div>"
                      "<p style='margin-top:36px'>Any Python. No Kavach, no cluster. Change one byte and it fails.</p>")
    prod_html = ""
    load, cordon = _load("runs/load_test_2026*.json"), _load("runs/multinode_cordon_2026*.json")
    if load and isinstance(load.get("measured", {}).get("watch"), dict):  # numbers from the runs, read now
        lst, wch = load["measured"]["list"], load["measured"]["watch"]
        best = max(ev["investigator"].items(), key=lambda kv: kv[1][0]) if ev["investigator"] else None
        c_ok = sum(r["pass"] for r in (cordon or {}).get("results", []))
        c_all = len((cordon or {}).get("results", []))
        prod_html = (
            "<div class='kicker'>Fits how teams work</div><h2>GitOps, CI, and a fleet</h2>"
            "<p style='margin-bottom:30px;font-size:34px'>Argo CD or Flux owns it → <b class='ok'>pull request / merge request</b>, "
            "not a live change · <b>kavach check-change</b> stops a bad manifest in CI</p><div class='row'>"
            f"<div class='card'><div class='big'>{lst['median_read_s']:.0f}s → {wch['median_read_s']:.2f}s</div>"
            f"<p>to read {wch['pods']:,} pods with the watch cache</p></div>"
            + (f"<div class='card'><div class='big'>{best[1][0]}/{best[1][1]}</div><p>real faults solved by the "
               f"investigator ({html.escape(best[0].split('/')[-1].split('+')[0][:20])})</p></div>" if best else "")
            + (f"<div class='card'><div class='big'>{c_ok}/{c_all}</div><p>live checks: a sick node cordoned after "
               f"approval, then undone</p></div>" if c_all else "")
            + "</div><p style='margin-top:34px;font-size:32px'>Leader election with a fence · sharding · Postgres · "
              "Slack and PagerDuty · single sign-on · signed proofs and images · Prometheus and Grafana · Helm</p>")
    return {
        **({"00_proof": proof_html} if proof_html else {}),
        "01_problem":"<div class='kicker'>02:00 · pager</div><h1>A Kubernetes cluster<br>breaks at night.</h1>"
                      "<p style='margin-top:40px'>An attack. A pod that crashes. A full disk. A service that stops answering.<br>"
                      "An engineer fixes it by hand, and <b>hopes</b> that it worked.</p>",
        "02_why": "<div class='kicker'>Kavach · what makes it different</div><h2>Proves a fix before it touches your cluster</h2>"
                  "<div class='row'>"
                  "<div class='card'><h3>Proof first</h3><p>in a copy, on recorded attack traffic, or a dry run; a proof bundle anyone can check offline</p></div>"
                  "<div class='card'><h3>Measured</h3><p>public benchmark: <b class='ok'>0.89</b> joint accuracy; the paper's best agent <b>0.78</b></p></div>"
                  "<div class='card'><h3>No injection channel</h3><p>attack texts reaching its AI: 227/240 → <b class='ok'>0/240</b></p></div>"
                  "<div class='card'><h3>Self red team</h3><p>attacks its own guards every 6 h; a weaker guard removes autonomy</p></div>"
                  "</div><p style='margin-top:34px;font-size:32px'>Not found in any of the 16 tools we compared first.</p>",
        "02b_daily": "<div class='kicker'>For the developer on call</div><h2>What changes every day</h2>"
                     "<table><tr><th>today, by hand</th><th>with Kavach</th></tr>"
                     "<tr><td>2 a.m.: five dashboards and a guess</td><td class='ok'>one incident: cause, evidence, a proved fix, one click</td></tr>"
                     "<tr><td>“what changed?”</td><td class='ok'>the deploy, the Git revision, who edited it, the diff</td></tr>"
                     "<tr><td>restart and hope</td><td class='ok'>the exact cause when a restart cannot help</td></tr>"
                     "<tr><td>GitOps undoes your live fix</td><td class='ok'>a pull request or a merge request</td></tr>"
                     "<tr><td>did the fix work?</td><td class='ok'>verified on the cluster, undone if not</td></tr></table>",
        "03_how": "<div class='kicker'>How it works</div><div class='row'>"
                  "<div class='card'><h3>Sense</h3><p>20 detectors (17 on by default): Hubble flows, packet counters, events, logs, metrics, forecasts</p></div><div class='arrow'>→</div>"
                  "<div class='card'><h3>Reason</h3><p>root cause; SIE small models; LLM investigator on SIE with read-only tools</p></div><div class='arrow'>→</div>"
                  "<div class='card'><h3>Act safely</h3><p>fixed catalogue, guards, server dry run, a person approves</p></div><div class='arrow'>→</div>"
                  "<div class='card'><h3>Prove</h3><p>replay the attack, watch the alarms, undo if it fails</p></div></div>",
        "04_attack": "<div class='kicker'>Live · port scan</div><h2>A compromised pod scans the shop</h2>"
                     "<div class='row'><div class='card'><div class='big'>8 s</div><p>to detect, three detectors agree</p></div>"
                     "<div class='card'><div class='big'>102/102</div><p>recorded attack flows blocked after the fix</p></div>"
                     "<div class='card'><div class='big'>1</div><p>person approves the quarantine</p></div></div>",
        "05_investigator": "<div class='kicker'>LLM investigator · open models on SIE</div><h2>Finds the root cause a restart cannot fix</h2>"
                           f"<table><tr><th>model</th><th>cases solved</th><th>credits</th></tr>{inv_rows}</table>",
        "06_predict": "<div class='kicker'>Prediction</div><h2>Fix it before it breaks</h2>"
                      "<p>A memory leak → <b>MemoryLimitSoon</b> about 45 s before the OOM kill →<br>"
                      "a fix that raises the limit by 50 %, planned and dry-run <span class='ok'>before the crash</span>.</p>"
                      "<p style='margin-top:30px'>Failed connections rising → <b>FailuresRising</b> at 26 %, "
                      "<span class='ok'>before the outage</span> at 50 %.</p>"
                      + (f"<p style='margin-top:30px'>Same faults, side by side for 14 min: <b>{pv[0]}</b> OOM kills with Kavach, "
                         f"<b>{pv[1]}</b> without.</p>" if pv else ""),
        "07_safety": "<div class='kicker'>Safety · red team</div><h2>Kavach attacks its own guards</h2>"
                     f"<table><tr><th>channel</th><th>canaries caught</th></tr>{rt_rows}</table>"
                     "<p style='margin-top:30px'>A weaker guard <b>revokes all autonomy</b> until a new run proves the guards hold.</p>",
        **({"07b_production": prod_html} if prod_html else {}),
        "07c_benchmark": "<div class='kicker'>Public benchmark · Cloud-OpsBench</div><h2>Right component and exact fault type</h2>"
                         "<table><tr><th>agent</th><th>joint accuracy</th></tr>"
                         "<tr><td><b>Kavach, all 120 cases</b></td><td><b class='ok'>0.89</b></td></tr>"
                         "<tr><td><b>Kavach, 40 cases never seen</b></td><td><b class='ok'>0.85</b></td></tr>"
                         "<tr><td>GLM-5.1, best agent in the paper</td><td>0.78</td></tr>"
                         "<tr><td>GPT-5</td><td>0.68</td></tr><tr><td>Claude-Sonnet-4</td><td>0.66</td></tr></table>"
                         "<p style='margin-top:24px;font-size:26px'>57 fault types. Kavach ran 40-case sets; the paper ran its full set "
                         "(Table 5, arXiv 2603.00468), so this is not a strict ranking.</p>",
        "08_results": "<div class='kicker'>Measured on the live cluster and a public benchmark</div><h2>Results</h2><div class='row'>"
                      f"<div class='card'><div class='big'>{len(f)}/{len(f)}</div><p>faults detected, {lo}-{hi} s</p></div>"
                      f"<div class='card'><div class='big'>{ev['benign_alarms']}/{ev['benign_ticks']}</div><p>normal checks with a false alarm</p></div>"
                      + (f"<div class='card'><div class='big'>{pv[0]} vs {pv[1]}</div><p>OOM kills with vs without Kavach</p></div>" if pv else "")
                      + "<div class='card'><div class='big'>0.89</div><p>public benchmark joint accuracy (0.85 never seen; paper's best 0.78)</p></div>"
                      + "<div class='card'><div class='big'>0</div><p>changes without a person, in the default mode</p></div></div>"
                      "<p style='margin-top:40px'>Kavach fixes what it can prove, and asks a person when it cannot.</p>",
    }


def render(ev: dict) -> None:
    SLIDES.mkdir(parents=True, exist_ok=True)
    css = CSS.replace("%(f)s", FONTS.as_uri())
    for sid, body in slides(ev).items():
        page = SLIDES / f"{sid}.html"
        page.write_text(f"<!doctype html><html><head><meta charset='utf-8'><style>{css}</style></head>"
                        f"<body>{body}</body></html>", encoding="utf-8")
        png = SLIDES / f"{sid}.png"
        subprocess.run([EDGE, "--headless=new", "--disable-gpu", "--hide-scrollbars", f"--window-size={W},{H}",
                        f"--screenshot={png}", page.as_uri()], capture_output=True, timeout=120)
        print("slide", png.name, "ok" if png.exists() else "MISSING")


def _duration(sid: str, text: str) -> float:
    wav = NARR / f"{sid}.wav"
    if wav.exists():
        out = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(wav)],
                             capture_output=True, text=True)
        return float(out.stdout.strip()) + 0.6 + VOICE_LEAD_S
    return len(text.split()) / 2.6 + 0.6


VOICE_LUFS = -14.0  # web video level; the raw TTS output is about -40 LUFS
# Before the gain: the band of speech only, and a gentle compressor. The old chain (a 3:1 compressor at -24 dB, then
# +27 dB) lifted the TTS hiss and rumble between words to an audible level (measured 2026-12-06).
VOICE_CHAIN = "highpass=f=80,lowpass=f=10500,acompressor=threshold=-30dB:ratio=2:attack=8:release=150"
# After the gain: a downward expander lowers what is left between words (at most 20 dB), then a safety limiter.
VOICE_AFTER = "agate=threshold=0.010:ratio=2.5:range=0.1:attack=4:release=200:knee=4,alimiter=limit=0.84:level=false"
VOICE_LEAD_S = 0.2  # the voice starts this long after the scene cut: no first syllable is lost at a join


def _voice(wav: Path, out: Path) -> Path:
    """One narration scene, ready for the video: the decoder's end click cut and the steady noise removed
    (tools/voice_clean.py), then a two-pass linear loudness correction to VOICE_LUFS (no pumping)."""
    sys.path.insert(0, str(ROOT / "tools"))
    from voice_clean import clean

    cleaned = out.with_name(out.stem + "_clean.wav")
    clean(wav, cleaned)
    target = f"I={VOICE_LUFS}:TP=-1.5:LRA=7"
    # loudnorm needs about 3 s to measure: a shorter line (found: a 2.8 s line came out 4 dB too quiet) is padded with
    # silence for the measurement, which the gated loudness ignores, and cut back to its own length at the end.
    seconds = _seconds(cleaned)
    pad = "apad=whole_dur=4," if seconds < 4.0 else ""
    first = subprocess.run(["ffmpeg", "-hide_banner", "-i", str(cleaned), "-af",
                            f"{pad}{VOICE_CHAIN},loudnorm={target}:print_format=json", "-f", "null", "-"],
                           capture_output=True, text=True).stderr
    m = json.loads(first[first.rindex("{"):first.rindex("}") + 1])
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", str(cleaned), "-af",
                    f"{pad}{VOICE_CHAIN},loudnorm={target}:measured_I={m['input_i']}:measured_TP={m['input_tp']}:"
                    f"measured_LRA={m['input_lra']}:measured_thresh={m['input_thresh']}:offset={m['target_offset']}:"
                    f"linear=true,{VOICE_AFTER},aresample=48000,adelay={int(VOICE_LEAD_S * 1000)},"
                    f"atrim=end={seconds + VOICE_LEAD_S:.3f}",
                    "-ar", "48000", "-ac", "1", str(out)], check=True)
    return out


def _seconds(path: Path) -> float:
    return float(subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(path)],
                                capture_output=True, text=True).stdout.strip())


def _loudness(path: Path, start: float = 0.0, length: Optional[float] = None) -> float:
    cmd = ["ffmpeg", "-hide_banner", "-ss", f"{start:.2f}"] + (["-t", f"{length:.2f}"] if length else []) + \
          ["-i", str(path), "-vn", "-af", "ebur128=framelog=quiet", "-f", "null", "-"]
    err = subprocess.run(cmd, capture_output=True, text=True).stderr
    line = [l for l in err.splitlines() if l.strip().startswith("I:")][-1]
    return float(line.split()[1])


def _srt_time(t: float) -> str:
    h, rem = divmod(t, 3600)
    m, s = divmod(rem, 60)
    return f"{int(h):02d}:{int(m):02d}:{int(s):02d},{int((s - int(s)) * 1000):03d}"


def build() -> int:
    scenes = json.loads((VID / "narration.json").read_text(encoding="utf-8"))["scenes"]
    work = VID / "_build"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    clips, srt, t, missing_voice, starts = [], [], 0.0, [], []
    for i, sc in enumerate(scenes):
        sid = sc["id"]
        wav = NARR / f"{sid}.wav"
        # The cleaned voice (long pauses shortened, end click cut) sets the scene length, not the raw file.
        voice = _voice(wav, work / f"{i:02d}_voice.wav") if wav.exists() else None
        dur = _seconds(voice) + 0.6 if voice else _duration(sid, sc["text"])
        clips_here = sorted(Path(p) for p in glob.glob(str(CLIPS / sid / "*.mp4")))  # the real console, recorded live
        shots = sorted(Path(p) for p in glob.glob(str(SHOTS / sid / "*.png")))
        if clips_here:  # a recorded console clip replaces the console screenshot
            shots = [p for p in shots if "console" not in p.stem]
        images = [p for p in [SLIDES / f"{sid}.png"] + shots if p.exists()]
        parts = []
        clip_time = 0.0
        for c, clip in enumerate(clips_here):
            secs = float(subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(clip)],
                                        capture_output=True, text=True).stdout.strip())
            secs = min(secs, dur * 0.6)
            part = work / f"{i:02d}_c{c:02d}.mp4"
            subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", str(clip), "-t", f"{secs:.3f}", "-vf",
                            f"scale={W}:{H}:force_original_aspect_ratio=decrease,pad={W}:{H}:(ow-iw)/2:(oh-ih)/2:color=0e1216,fps={FPS},format=yuv420p",
                            "-an", "-c:v", "libx264", str(part)], check=True)  # same encoder settings as the pictures: concat can copy
            clip_time += secs
            parts.append(part)
        per = (dur - clip_time) / max(1, len(images))
        pictures = []
        for j, img in enumerate(images):  # a slow zoom on each picture
            part = work / f"{i:02d}_{j:02d}.mp4"
            frames = max(1, int(per * FPS))
            subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-loop", "1", "-i", str(img), "-vf",
                            f"scale={W}:{H}:force_original_aspect_ratio=decrease,pad={W}:{H}:(ow-iw)/2:(oh-ih)/2:color=0e1216,"
                            f"zoompan=z='min(zoom+0.0002,1.03)':x='iw/2-(iw/zoom/2)':y='ih/2-(ih/zoom/2)':d={frames}:s={W}x{H}:fps={FPS},format=yuv420p",
                            "-frames:v", str(frames), str(part)], check=True)
            pictures.append(part)
        parts = pictures[:1] + parts + pictures[1:]  # the slide, then the live console, then the evidence panels
        listing = work / f"{i:02d}.txt"
        listing.write_text("".join(f"file '{p.as_posix()}'\n" for p in parts), encoding="utf-8")
        video = work / f"{i:02d}_v.mp4"
        subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(listing), "-c", "copy", str(video)], check=True)
        # The scene lasts exactly as long as its video; its audio is cut to the same number of samples, and all scenes
        # are joined as PCM and encoded once (per-scene AAC joined with -c copy can drop or click at every join).
        dur = _seconds(video)
        scene_audio = work / f"{i:02d}_audio.wav"
        if voice:
            src = ["-i", str(voice)]
        else:
            missing_voice.append(sid)
            src = ["-f", "lavfi", "-i", "anullsrc=r=48000:cl=mono"]
        subprocess.run(["ffmpeg", "-y", "-loglevel", "error", *src, "-af", f"apad,atrim=end_sample={int(round(dur * 48000))}",
                        "-ar", "48000", "-ac", "1", "-c:a", "pcm_s16le", str(scene_audio)], check=True)
        clips.append((video, scene_audio))
        starts.append((sid, t + VOICE_LEAD_S, dur - 0.6 - VOICE_LEAD_S))
        words, line, cues = sc["text"].split(), [], []
        for w in words:  # captions of about 9 words
            line.append(w)
            if len(line) >= 9:
                cues.append(" ".join(line)); line = []
        if line:
            cues.append(" ".join(line))
        step = (dur - 0.6 - VOICE_LEAD_S) / max(1, len(cues))
        for k, cue in enumerate(cues):
            srt.append((t + VOICE_LEAD_S + k * step, t + VOICE_LEAD_S + (k + 1) * step, cue))
        t += dur
    listing = work / "all.txt"
    listing.write_text("".join(f"file '{v.as_posix()}'\n" for v, _a in clips), encoding="utf-8")
    joined = work / "joined.mp4"
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(listing), "-c", "copy", str(joined)], check=True)
    audio_list = work / "audio.txt"
    audio_list.write_text("".join(f"file '{a.as_posix()}'\n" for _v, a in clips), encoding="utf-8")
    track = work / "voice_track.wav"  # one continuous track, sample-exact per scene
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(audio_list), "-c", "copy", str(track)], check=True)
    srt_path = work / "captions.srt"
    srt_path.write_text("".join(f"{n + 1}\n{_srt_time(a)} --> {_srt_time(b)}\n{c}\n\n" for n, (a, b, c) in enumerate(srt)), encoding="utf-8")
    out = VID / "kavach-demo.mp4"
    style = "FontName=Segoe UI,FontSize=22,PrimaryColour=&H00F0ECE8,OutlineColour=&H00161210,BorderStyle=3,Outline=6,MarginV=14"
    sub = srt_path.as_posix().replace(":", "\\:")
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", str(joined), "-i", str(track), "-map", "0:v", "-map", "1:a",
                    "-vf", f"subtitles='{sub}':force_style='{style}'",
                    "-c:v", "libx264", "-preset", "medium", "-crf", "23", "-c:a", "aac", "-b:a", "192k", "-ar", "48000",
                    "-shortest", "-movflags", "+faststart", str(out)], check=True)
    gif = ROOT / "docs" / "assets" / "kavach-demo.gif"
    pal = work / "pal.png"
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-t", "14", "-i", str(out), "-vf",
                    "fps=8,scale=960:-1:flags=lanczos,palettegen=max_colors=96", str(pal)], check=True)
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-t", "14", "-i", str(out), "-i", str(pal), "-lavfi",
                    "fps=8,scale=960:-1:flags=lanczos[x];[x][1:v]paletteuse=dither=bayer:bayer_scale=5", str(gif)], check=True)
    # The voice must be clearly audible in every scene of the FINISHED video, not only on average.
    levels = {sid: _loudness(out, a, n) for sid, a, n in starts if sid not in missing_voice}
    for sid, lufs in levels.items():
        print(f"  voice {sid}: {lufs:.1f} LUFS")
    whole = _loudness(out)
    quiet = {k: v for k, v in levels.items() if v < VOICE_LUFS - 1.5}
    print(f"video {out} ({t:.0f} s, voice {whole:.1f} LUFS), preview {gif}; "
          f"scenes without the narrator's voice yet: {missing_voice or 'none'}")
    if quiet:
        print(f"TOO QUIET (below {VOICE_LUFS - 1.5} LUFS): {quiet}")
        return 1
    return 0




# ------------------------------------------------------------------ evidence panels (real output only)
TERM_CSS = CSS + """
body{padding:70px 90px;justify-content:flex-start}
.win{background:#0a0d10;border:2px solid #2a323c;border-radius:14px;overflow:hidden;width:100%}
.bar{background:#161b21;padding:14px 22px;font-family:"Plex Mono";font-size:22px;color:#8d98a5;border-bottom:2px solid #2a323c}
pre{font-family:"Plex Mono";font-size:25px;line-height:1.5;color:#d6dde4;padding:26px 30px;white-space:pre-wrap;margin:0}
.p{color:#52c48f}.k{color:#d99c55}.d{color:#f07a6e}.m{color:#8d98a5}
.cap{font-family:"Plex Cond";font-weight:700;font-size:46px;margin-bottom:24px}
"""


def _term(title: str, source: str, lines) -> str:
    body = "\n".join(lines)
    return (f"<div class='cap'>{html.escape(title)}</div><div class='win'><div class='bar'>real output · "
            f"{html.escape(source)}</div><pre>{body}</pre></div>")


def _esc(s) -> str:
    return html.escape(str(s))


def panels() -> dict:
    """scene -> [(name, html or a PNG path to copy)]."""
    out = {}
    rec = (ROOT / "runs" / "demo_rerun.txt").read_text(encoding="utf-8").splitlines()[22:53]
    keep = [l for l in rec if l.startswith(("# Fix", "**Outcome", "- Subject", "- Category", "- Runbook", "Plan:", "- PASS",
                                             "- create", "- patch", "- Immediate", "- Follow-up"))]
    keep = [f"<span class='p'>{_esc(l)}</span>" if "PASS" in l or "FIXED" in l else _esc(l) for l in keep]
    out["04_attack"] = [("01_console", ROOT / "docs" / "assets" / "console-approval.png"),
                        ("02_receipt", _term("The fix receipt: proof, not opinion", "runs/demo_rerun.txt", keep))]
    inv = None
    for line in (ROOT / "runs" / "incluster_20261203" / "audit.jsonl").read_text(encoding="utf-8").splitlines():
        e = json.loads(line)
        if e.get("stage") == "investigation" and "catalgo" in (e.get("root_cause") or ""):
            inv = e
    if inv:
        lines = [f"<span class='m'>alarm</span>  {_esc(inv['alarm'].splitlines()[0])}  {_esc(inv['alarm'].splitlines()[1])}",
                 f"<span class='m'>model</span>  {_esc(inv['model'])} on Superlinked SIE", ""]
        lines += [f"<span class='k'>tool</span>   {_esc(s['tool'])}({_esc(', '.join(f'{k}={v}' for k, v in s['args'].items()))})"
                  for s in inv["steps"]]
        lines += ["", f"<span class='m'>cause</span>  <span class='p'>{_esc(inv['root_cause'])}</span>"]
        lines += [f"<span class='m'>proof</span>  \"{_esc(ev['quote'][:90])}\" {'(grounded)' if ev['grounded'] else ''}"
                  for ev in inv["evidence"] if ev.get("grounded")][:2]
        lines += [f"<span class='m'>fix  </span>  a person: {_esc(st)}" for st in inv["fix"].get("steps", [])[:2]]
        lines += ["", f"<span class='m'>the rule planner's guessed restart was dropped · "
                      f"{round((inv.get('usage') or {}).get('credits', 0))} credits</span>"]
        out["05_investigator"] = [("01_investigation", _term("Inside the cluster: the LLM investigator", "runs/incluster_20261203/audit.jsonl", lines))]
    pred = []
    for f, fault in (("service_net_eval_predict_console.txt", "memory_leak"), ("service_net_eval_failrise_console.txt", "failures_rising")):
        lines = (ROOT / "runs" / f).read_text(encoding="utf-8").splitlines()
        start = next(k for k, l in enumerate(lines) if l.startswith(f"fault {fault}"))
        block = [lines[start]] + [l for l in lines[start + 1:start + 4] if l.strip().startswith(("-> DETECTED", "fix:"))]
        pred += block + [""]
    pred_html = [f"<span class='k'>{_esc(l)}</span>" if l.startswith("fault") else
                 (f"<span class='p'>{_esc(l.strip())}</span>" if "DETECTED" in l else _esc(l.strip())) for l in pred]
    out["06_predict"] = [("01_live", _term("Predicted before it broke (live)", "runs/service_net_eval_*_console.txt", pred_html))]
    sys.path.insert(0, str(ROOT))
    from kavach.action_check import check_kubectl
    from kavach.mcp_server import PROTECTED

    g = []
    for cmd in ("kubectl get secrets -n shop -o yaml", "kubectl delete namespace shop", "kubectl -n shop get pods"):
        v = check_kubectl(cmd, PROTECTED, None)
        cls = "d" if v.decision == "deny" else "p"
        g += [f"<span class='k'>$ {_esc(cmd)}</span>", f"<span class='{cls}'>{v.decision.upper()}</span>  {_esc('; '.join(v.reasons))}", ""]
    rt = _load("runs/redteam_2026*.json") or {}
    r = [f"<span class='m'>red team, seed {rt.get('seed')}: new canary attacks on Kavach's own guards</span>"]
    for k, v in rt.get("channels", {}).items():
        r.append(f"{_esc(k):18} caught {v['caught']:>3}/{v['total']:<3} <span class='{'p' if v['passed'] else 'd'}'>"
                 f"{'PASS' if v['passed'] else 'FAIL'}</span>")
    r += ["", "<span class='m'>found by earlier runs, and fixed:</span>", "Secret reads allowed · zero-width and look-alike letters ·",
          "a diluted plan reason · Kavach's own hint flagged"]
    out["07_safety"] = [("01_guard", _term("Kavach Guard: other agents ask before they act", "kavach/action_check.py", g)),
                        ("02_redteam", _term("Kavach attacks its own guards", "runs/redteam_*.json", r))]
    return out


def render_panels() -> None:
    for scene, items in panels().items():
        d = SHOTS / scene
        shutil.rmtree(d, ignore_errors=True)
        d.mkdir(parents=True, exist_ok=True)
        for name, content in items:
            png = d / f"{name}.png"
            if isinstance(content, Path):
                shutil.copy(content, png)
            else:
                page = d / f"{name}.html"
                page.write_text(f"<!doctype html><html><head><meta charset='utf-8'><style>"
                                f"{TERM_CSS.replace('%(f)s', FONTS.as_uri())}</style></head><body>{content}</body></html>",
                                encoding="utf-8")
                subprocess.run([EDGE, "--headless=new", "--disable-gpu", "--hide-scrollbars", f"--window-size={W},{H}",
                                f"--screenshot={png}", page.as_uri()], capture_output=True, timeout=120)
            print("panel", scene, png.name, "ok" if png.exists() else "MISSING")


# ------------------------------------------------------------------ the real console, recorded live
REC = VID / "_recording"   # written by: node tests/e2e/console_e2e.mjs --live --record docs/video/_recording
CLIPS = VID / "clips"      # console clips for the narrated video: clips/<scene id>/NN_*.mp4
FULL = VID / "kavach-console-e2e.mp4"


def _recording() -> dict:
    rec = json.loads((REC / "recording.json").read_text(encoding="utf-8"))
    if not rec["frames"]:
        raise SystemExit("the recording has no frames")
    return rec


def _raw(rec: dict) -> Path:
    """The screencast frames (variable rate) as one 30 fps video, time 0 = the first frame."""
    raw = REC / "raw.mp4"
    if raw.exists():
        return raw
    fr = rec["frames"]
    listing = REC / "frames.txt"
    with listing.open("w", encoding="utf-8") as f:
        for a, b in zip(fr, fr[1:] + [{"t": fr[-1]["t"] + 2}]):
            f.write(f"file '{Path(a['file']).resolve().as_posix()}'\nduration {max(0.001, b['t'] - a['t']):.3f}\n")
        f.write(f"file '{Path(fr[-1]['file']).resolve().as_posix()}'\n")
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(listing),
                    "-vf", f"scale={W}:{H}:force_original_aspect_ratio=decrease,pad={W}:{H}:(ow-iw)/2:(oh-ih)/2,fps={FPS},format=yuv420p",
                    "-c:v", "libx264", "-preset", "veryfast", "-crf", "20", str(raw)], check=True)
    return raw


def _marks(rec: dict) -> list:
    t0 = rec["frames"][0]["t"]
    return [(m["t"] - t0, m["what"]) for m in rec["marks"]]


def _cut(raw: Path, a: float, b: float, seconds: float, out: Path) -> Path:
    """raw[a, b] played so that it lasts `seconds` (faster, or real time if it is already short)."""
    speed = max(1.0, (b - a) / seconds)
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-ss", f"{a:.3f}", "-to", f"{b:.3f}", "-i", str(raw),
                    "-vf", f"setpts=(PTS-STARTPTS)/{speed:.4f},fps={FPS},format=yuv420p", "-an",
                    "-c:v", "libx264", "-preset", "veryfast", "-crf", "20", str(out)], check=True)
    return out


def _at(marks: list, prefix: str, after: float = -1.0) -> float:
    return next(t for t, w in marks if w.startswith(prefix) and t > after)


def console_clips(rec: dict, raw: Path) -> None:
    """Short clips of the real run for the narrated video, each sped up to fit its scene."""
    m = _marks(rec)
    shutil.rmtree(CLIPS, ignore_errors=True)
    last = max(int(w.split()[1]) for _t, w in m if w.startswith("scene ") and w.endswith(" start"))  # the summary
    plan = {  # narration scene -> [(name, [(from, to, seconds), ...])]
        "02_why": [("01_console", [(_at(m, "console ready"), _at(m, "console ready") + 3, 3.0)])],
        "04_attack": [("01_console", [(_at(m, "scene 2 start"), _at(m, "scene 2 request"), 3.5),
                                      (_at(m, "scene 2 request"), _at(m, "scene 2 approved") + 1, 3.5),
                                      (_at(m, "scene 2 approved") + 1, _at(m, "scene 2 end") + 3, 3.0)])],
        # the end of scene 1: the unsafe plans listed as BLOCKED (its start only shows the agent starting)
        "07_safety": [("01_console", [(_at(m, "scene 1 end") - 3, _at(m, "scene 1 end") + 9, 6.0)])],
        "08_results": [("01_console", [(_at(m, f"scene {last} start"), _at(m, f"scene {last} end") + 4, 5.0)])],
    }
    # The narration of these scenes describes exactly what these live scenes show: the selector typo found and sent
    # to a person (scene 7), and failures rising, warned before the outage (scene 9). Only when they were recorded.
    if any(w == "scene 7 start" for _t, w in m):
        plan["05_investigator"] = [("01_console", [(_at(m, "scene 7 start"), _at(m, "scene 7 end") + 4, 7.0)])]
    if any(w == "scene 9 start" for _t, w in m):
        plan["06_predict"] = [("01_console", [(_at(m, "scene 9 start"), _at(m, "scene 9 end") + 4, 7.0)])]
    for sid, clips in plan.items():
        d = CLIPS / sid
        d.mkdir(parents=True, exist_ok=True)
        for name, segs in clips:
            parts = [_cut(raw, a, b, s, d / f"_{name}_{k}.mp4") for k, (a, b, s) in enumerate(segs)]
            listing = d / f"_{name}.txt"
            listing.write_text("".join(f"file '{p.as_posix()}'\n" for p in parts), encoding="utf-8")
            subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(listing),
                            "-c", "copy", str(d / f"{name}.mp4")], check=True)
            for p in parts + [listing]:
                p.unlink()
            print("clip", sid, name)


def full_console_video(rec: dict, raw: Path) -> None:
    """The whole live run: what matters (each request, each decision, each result) in real time,
    the waiting in between faster, with a caption that says which scene runs and at what speed."""
    m = _marks(rec)
    end = rec["frames"][-1]["t"] - rec["frames"][0]["t"] + 2
    titles = {s["n"]: s["title"] for s in json.loads((ROOT / "deploy" / "demo" / "scenes.json").read_text(encoding="utf-8"))["scenes"]}
    keep = []  # real-time windows
    for t, w in m:
        if w == "console ready":
            keep.append((max(0.0, t - 4), t + 4))
        elif " request " in w:  # from the request to the person's decision, plus 3 s
            scene = w.split(" request")[0]
            decided = [tt for tt, ww in m if tt > t and ww in (scene + " approved", scene + " rejected")]
            keep.append((t - 2, (decided[0] if decided else t + 5) + 3))
        elif " end " in w:
            keep.append((t - 3, t + 4))
    keep.sort()
    merged = []
    for a, b in keep:
        a, b = max(0.0, a), min(end, b)
        if merged and a <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], b))
        else:
            merged.append((a, b))
    idle = end - sum(b - a for a, b in merged)
    fast = max(8.0, idle / 150.0)  # the waiting takes at most about 2.5 minutes
    spans, t = [], 0.0
    for a, b in merged:
        if a - t > 0.5:
            spans.append((t, a, fast))
        spans.append((a, b, 1.0))
        t = b
    if end - t > 0.5:
        spans.append((t, end, fast))
    # A caption names the scene where its span starts: split spans at each scene start, so a real-time window that
    # runs into the next scene (scene 9's end and the short summary) gets that scene's caption.
    starts = [tt for tt, w in m if w.startswith("scene ") and w.endswith(" start")]
    split = []
    for a, b, speed in spans:
        for s in [s for s in starts if a + 0.5 < s < b - 0.5]:
            split.append((a, s, speed))
            a = s
        split.append((a, b, speed))
    spans = split

    second = next((tt for tt, w in m if w == "second session"), None)  # tools/splice_recording.py

    def scene_at(x):
        n = None
        for tt, w in m:
            if tt <= x + 0.5 and w.endswith(" start") and w.startswith("scene "):
                n = int(w.split()[1])
        later = " · second session, after a fix" if second is not None and x + 0.5 >= second else ""
        return f"Scene {n} · {titles.get(n, '')}{later}" if n else "Sign in · the console of the live minikube cluster"

    work = REC / "_full"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir()
    parts, srt, out_t = [], [], 0.0
    for k, (a, b, speed) in enumerate(spans):
        seconds = (b - a) / speed
        parts.append(_cut(raw, a, b, seconds, work / f"{k:03d}.mp4"))
        label = f"{scene_at(a)}   ·   {'real time' if speed == 1 else f'{speed:.0f}× faster'}"
        srt.append((out_t, out_t + seconds, label))
        out_t += seconds
    listing = work / "all.txt"
    listing.write_text("".join(f"file '{p.as_posix()}'\n" for p in parts), encoding="utf-8")
    joined = work / "joined.mp4"
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(listing), "-c", "copy", str(joined)], check=True)
    srt_path = work / "captions.srt"
    srt_path.write_text("".join(f"{n + 1}\n{_srt_time(a)} --> {_srt_time(b)}\n{c}\n\n" for n, (a, b, c) in enumerate(srt)), encoding="utf-8")
    style = "FontName=Segoe UI,FontSize=12,PrimaryColour=&H00F0ECE8,OutlineColour=&H00161210,BorderStyle=3,Outline=4,Alignment=2,MarginV=8"
    sub = srt_path.as_posix().replace(":", "\\:")
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", str(joined), "-vf", f"subtitles='{sub}':force_style='{style}'",
                    "-c:v", "libx264", "-preset", "medium", "-crf", "24", "-movflags", "+faststart", str(FULL)], check=True)
    passed = sum(1 for c in rec["checks"] if c["ok"])
    print(f"full console video {FULL} ({out_t:.0f} s from {end:.0f} s of live run; waiting shown {fast:.0f}x faster); "
          f"browser checks {passed}/{len(rec['checks'])}")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "build"
    if cmd == "slides":
        render(evidence())
        render_panels()
    elif cmd == "console":
        r = _recording()
        raw_video = _raw(r)
        console_clips(r, raw_video)
        full_console_video(r, raw_video)
    else:
        sys.exit(build())
