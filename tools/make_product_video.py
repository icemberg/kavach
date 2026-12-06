"""The product video: Kavach explained in about two minutes, in plain words.

Script: docs/video/product/script.json (scenes of short beats). Each beat has one voice file
(docs/video/product/narration/<beat>.wav, made with docs/video/product/kavach_product_voice_colab.ipynb) and its own
picture, so every picture starts exactly with its words. Pictures are slides (same look as the demo video) and real
clips of the console from the live end-to-end run (docs/video/_recording, see tools/make_video.py).

    python tools/make_product_video.py slides     # render the slides only
    python tools/make_product_video.py build      # the video (a preview with captions while voice files are missing)
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import make_video as mv  # noqa: E402  (same look, voice cleaning and recording helpers)

sys.path.insert(0, str(mv.ROOT))  # kavach (the proof checker)

ROOT = mv.ROOT
PRODUCT = ROOT / "docs" / "video" / "product"
SLIDES = PRODUCT / "slides"
NARR = PRODUCT / "narration"
OUT = ROOT / "docs" / "video" / "kavach-product.mp4"
W, H, FPS = mv.W, mv.H, mv.FPS
BEAT_GAP_S, SCENE_GAP_S = 0.25, 0.45  # silence after a beat, and extra after the last beat of a scene

# ------------------------------------------------------------------ icons (simple line drawings, bronze)
def _icon(path: str, size: int = 120) -> str:
    return (f"<svg width='{size}' height='{size}' viewBox='0 0 48 48' fill='none' stroke='#d99c55' stroke-width='3' "
            f"stroke-linecap='round' stroke-linejoin='round'>{path}</svg>")


EYE = _icon("<path d='M3 24s8-13 21-13 21 13 21 13-8 13-21 13S3 24 3 24z'/><circle cx='24' cy='24' r='6'/>")
SEARCH = _icon("<circle cx='21' cy='21' r='12'/><path d='M30 30l12 12'/><path d='M16 21h10M21 16v10' stroke-width='2.5'/>")
SHIELD = _icon("<path d='M24 4l17 6v12c0 11-7 18-17 22C14 40 7 33 7 22V10z'/><path d='M16 24l6 6 11-12'/>")
CHECK = _icon("<circle cx='24' cy='24' r='19'/><path d='M15 25l6 6 12-13'/>")
PERSON = _icon("<circle cx='24' cy='15' r='8'/><path d='M8 43c2-10 8-15 16-15s14 5 16 15'/>")
UNDO = _icon("<path d='M14 18H31a10 10 0 010 20H18'/><path d='M20 11l-7 7 7 7'/>")
TARGET = _icon("<circle cx='24' cy='24' r='18'/><circle cx='24' cy='24' r='10'/><circle cx='24' cy='24' r='2' fill='#d99c55'/>")
MOON = _icon("<path d='M33 6a18 18 0 1 0 9 26A15 15 0 0 1 33 6z'/>", 150)
LOGO = ("<svg width='{s}' height='{h}' viewBox='0 0 180 210'><path d='M90 0 L176 30 V96 C176 150 138 186 90 204 C42 186 4 "
        "150 4 96 V30 Z' fill='#8f5410'/><g transform='translate(90 100)' fill='none' stroke='#fff' stroke-width='16' "
        "stroke-linecap='round'><circle r='32'/></g></svg>")

EXTRA_CSS = """
.center{align-items:center;text-align:center}
.hero{font-family:"Plex Cond";font-weight:700;font-size:150px;line-height:1}
.sub{font-size:46px;color:#bcc5cf;margin-top:26px}
.steps{display:flex;gap:28px;margin-top:20px}
.step{flex:1;background:#161b21;border:3px solid #2a323c;border-radius:20px;padding:36px 30px;display:flex;flex-direction:column;gap:18px}
.step h3{font-family:"Plex Cond";font-size:52px;color:#e8ecf0}
.step p{font-size:31px;line-height:1.35}
.step .n{font-family:"Plex Mono";color:#8d98a5;font-size:26px}
.step.on{border-color:#d99c55;background:#1d1812}
.step.off{opacity:.18}
.tiles{display:grid;grid-template-columns:1fr 1fr 1fr;gap:24px}
.tile{background:#161b21;border:2px solid #2a323c;border-radius:16px;padding:26px 30px}
.tile .what{font-size:30px;color:#8d98a5}
.tile .act{font-family:"Plex Cond";font-weight:700;font-size:44px;color:#52c48f;margin-top:8px}
.tile .act.person{color:#d99c55}
.tile.off{opacity:.15}
.cluster{display:flex;gap:30px;align-items:center;margin-top:46px}
.pod{border:3px solid #2a323c;background:#161b21;border-radius:16px;padding:22px 30px;font-family:"Plex Mono";font-size:34px}
.pod.bad{border-color:#f07a6e;color:#f07a6e;background:#2a1614}
.link{color:#4a5563;font-size:44px}
.chips{display:flex;gap:20px;margin-top:40px}
.chip{border:2px solid #2a323c;border-radius:40px;padding:14px 30px;font-size:36px}
.term{background:#0a0d10;border:2px solid #2a323c;border-radius:16px;padding:34px 40px;font-family:"Plex Mono";font-size:38px;line-height:1.6}
.nums{display:flex;gap:26px}
.num{flex:1;background:#161b21;border:2px solid #2a323c;border-radius:18px;padding:34px}
.num .big{font-size:120px}
.num p{font-size:32px;margin-top:10px}
"""


def _steps(on: int) -> str:
    rows = [("1", "Watch", EYE, "traffic, events, logs and resource use, all the time"),
            ("2", "Understand", SEARCH, "the real cause, not only the symptom"),
            ("3", "Fix safely", SHIELD, "a short list of safe actions, tested, a person approves anything risky"),
            ("4", "Prove", CHECK, "check again, undo the change if the problem is still there")]
    cards = "".join(f"<div class='step {'on' if k + 1 == on else ('off' if k + 1 > on else '')}'>"
                    f"{icon}<div class='n'>STEP {n}</div><h3>{name}</h3><p>{what}</p></div>"
                    for k, (n, name, icon, what) in enumerate(rows))
    return f"<div class='kicker'>How it works</div><h2>Four steps, every time</h2><div class='steps'>{cards}</div>"


def _tiles(shown: int) -> str:
    rows = [("A memory leak", "raise the limit, before the crash", ""),
            ("A disk that fills up", "raise the limit, before the crash", ""),
            ("A bad software update", "roll it back", ""),
            ("A hacked pod", "isolate it, prove it is blocked", ""),
            ("Connections start to fail", "warn before the outage", "person"),
            ("A typo in a setting", "tell a person the exact edit", "person")]
    cells = "".join(f"<div class='tile {'off' if k >= shown else ''}'><div class='what'>{w}</div>"
                    f"<div class='act {cls}'>{a}</div></div>" for k, (w, a, cls) in enumerate(rows))
    return f"<div class='kicker'>Many kinds of trouble</div><h2>Problem → what Kavach does</h2><div class='tiles'>{cells}</div>"


def slides_html() -> dict:
    ev = mv.evidence()
    faults = len(ev["faults"])
    checks = (ev["benign_alarms"], ev["benign_ticks"])
    rec = json.loads((mv.REC / "recording.json").read_text(encoding="utf-8")) if (mv.REC / "recording.json").exists() else {}
    e2e = (sum(1 for c in rec.get("checks", []) if c["ok"]), len(rec.get("checks", [])))
    bundle = ROOT / "runs" / "demo-20261203-224901" / "proofs" / "fac6593c78ed"
    from kavach import proof_verifier  # the numbers come from the bundle itself, checked now
    from kavach.safety import netpol
    r = proof_verifier.check(bundle, netpol)
    res = r["result"]
    logo = LOGO.format(s=170, h=198)
    pods = ("<div class='cluster'><div class='pod'>frontend</div><div class='link'>→</div><div class='pod bad'>cart&nbsp;!</div>"
            "<div class='link'>→</div><div class='pod'>redis</div></div>")
    return {
        "a1": f"<div style='display:flex;gap:50px;align-items:center'>{MOON}<div><div class='hero'>02:00</div>"
              f"<p class='sub'>Your online shop runs on Kubernetes, and something breaks.</p></div></div>{pods}",
        "a2": f"<div style='display:flex;gap:50px;align-items:center'>{MOON}<div><div class='hero'>02:00</div>"
              f"<p class='sub'>Customers see errors.</p></div></div>{pods}"
              "<div class='chips'><div class='chip'>wake up</div><div class='chip'>find the cause</div>"
              "<div class='chip'>fix it</div><div class='chip bronze' style='border-color:#d99c55'>without making it worse</div></div>",
        "b1": f"<div class='center' style='display:flex;flex-direction:column'>{logo}<div class='hero' style='margin-top:30px'>Kavach</div>"
              "<p class='sub'>the on-call assistant for Kubernetes</p></div>",
        "b2": f"<div class='center' style='display:flex;flex-direction:column'>{logo}<div class='hero' style='margin-top:30px'>Kavach</div>"
              "<p class='sub'><b>Finds</b> the problem · <b>fixes</b> it safely · <b class='ok'>proves</b> the fix worked</p></div>",
        "c1": _steps(1), "c2": _steps(2), "c3": _steps(3), "c4": _steps(4),
        "d3_card": "<div class='kicker'>Proved on the live cluster</div><h2>The hacked pod is cut off</h2><div class='nums'>"
                   f"<div class='num'><div class='big'>{res['attack_denied']}/{res['attack_total']}</div><p>attack connections blocked</p></div>"
                   f"<div class='num'><div class='big'>{len(res['benign_cut'])}/{res['benign_total']}</div><p>normal connections cut</p></div>"
                   "<div class='num'><div class='big'>1</div><p>person approved it</p></div></div>",
        "e1": _tiles(2), "e2": _tiles(3), "e3": _tiles(6),
        "f1": "<div class='kicker'>Safety first</div><h2>Kavach never acts alone on anything risky</h2><div class='steps'>"
              f"<div class='step on'>{PERSON}<h3>A person decides</h3><p>every risky change waits for an approval</p></div>"
              f"<div class='step on'>{UNDO}<h3>Every change can be undone</h3><p>the undo is saved before the change</p></div>"
              f"<div class='step off'>{TARGET}<h3>It tests itself</h3><p>fake attacks on its own safety checks</p></div></div>",
        "f2": "<div class='kicker'>Safety first</div><h2>Kavach never acts alone on anything risky</h2><div class='steps'>"
              f"<div class='step'>{PERSON}<h3>A person decides</h3><p>every risky change waits for an approval</p></div>"
              f"<div class='step'>{UNDO}<h3>Every change can be undone</h3><p>the undo is saved before the change</p></div>"
              f"<div class='step on'>{TARGET}<h3>It tests itself</h3><p>fake attacks on its own safety checks; weaker checks "
              "mean a person decides everything</p></div></div>",
        "g1": "<div class='kicker'>Proof, not trust</div><h2>Anyone can check a fix</h2><div class='term'>"
              "<span class='bronze'>$</span> python verify.py<br>"
              f"&nbsp;&nbsp;attack connections blocked: <span class='ok'>{res['attack_denied']}/{res['attack_total']}</span><br>"
              f"&nbsp;&nbsp;normal connections cut:&nbsp;&nbsp;&nbsp;&nbsp; <span class='ok'>{len(res['benign_cut'])}/{res['benign_total']}</span><br>"
              f"&nbsp;&nbsp;<b>{'THE PROOF HOLDS' if r['holds'] else 'THE PROOF DOES NOT HOLD'}</b></div>"
              "<p style='margin-top:34px'>Plain Python. No Kavach and no cluster needed. Change one byte and the check fails.</p>",
        "g2": "<div class='kicker'>Measured on a live cluster</div><h2>Results</h2><div class='nums'>"
              f"<div class='num'><div class='big'>{faults}/{faults}</div><p>problems we caused were caught</p></div>"
              f"<div class='num'><div class='big'>{checks[0]}/{checks[1]}</div><p>normal checks with a false alarm</p></div>"
              + (f"<div class='num'><div class='big'>{e2e[0]}/{e2e[1]}</div><p>end-to-end checks in the real console</p></div>" if e2e[1] else "")
              + "</div>",
        "h1": "<div class='kicker'>Open source · Apache-2.0</div><h2>Try it in two minutes</h2><div class='term' style='font-size:34px'>"
              "docker run --rm -p 127.0.0.1:8766:8766 \\<br>&nbsp;&nbsp;ghcr.io/icemberg/kavach:0.7 preview --host 0.0.0.0</div>"
              "<p style='margin-top:34px'>Then open <b>http://127.0.0.1:8766</b> &nbsp;·&nbsp; github.com/icemberg/kavach</p>",
        "h2": f"<div class='center' style='display:flex;flex-direction:column'>{logo}<div class='hero' style='margin-top:30px'>Kavach</div>"
              "<p class='sub'>It fixes what it can prove,<br>and it asks a person when it cannot.</p></div>",
    }


# What each beat shows: (kind, what, share of the beat). kind "slide": a slide id; kind "clip": the live console run,
# from one mark to another (seconds added to each), cropped to the part of the screen that matters.
FULL = (0, 0, 1920, 1080)
WORK = (200, 40, 1700, 956)      # scenes list, incidents and the decision panel
DECIDE = (520, 140, 1380, 776)   # incidents and the decision panel, larger
CARD = (527, 150, 990, 557)      # the newest incident card only: its text is large enough to read
# A clip spec: (from mark, seconds added, to mark, seconds added, crop, label shown on top of the clip)
VISUALS = {
    "d1": [("clip", ("scene 2 start", 0, "scene 2 request", 0, WORK, "The real console, on a live cluster"), 1.0)],
    "d2": [("clip", ("scene 2 request", -1, "scene 2 approved", 1.5, DECIDE, "Kavach asks a person first"), 1.0)],
    "d3": [("clip", ("scene 2 approved", 1.5, "scene 2 end", 3, CARD, "Fixed, then proved on the cluster"), 0.55),
           ("slide", "d3_card", 0.45)],
    # e2 is one short line (about 3 s): a console clip would flash by, so it shows only the tile.
    "e3": [("clip", ("scene 7 end", -7, "scene 7 end", 3, CARD, "The exact edit, for a person"), 0.6), ("slide", "e3", 0.4)],
}
LABEL_FONT = "C\\:/Windows/Fonts/segoeuib.ttf"  # escaped for the ffmpeg filter


def render_slides() -> None:
    SLIDES.mkdir(parents=True, exist_ok=True)
    css = (mv.CSS + EXTRA_CSS).replace("%(f)s", mv.FONTS.as_uri())
    for sid, body in slides_html().items():
        page = SLIDES / f"{sid}.html"
        page.write_text(f"<!doctype html><html><head><meta charset='utf-8'><style>{css}</style></head><body>{body}</body></html>",
                        encoding="utf-8")
        png = SLIDES / f"{sid}.png"
        png.unlink(missing_ok=True)
        subprocess.run([mv.EDGE, "--headless=new", "--disable-gpu", "--hide-scrollbars", f"--window-size={W},{H}",
                        f"--screenshot={png}", page.as_uri()], capture_output=True, timeout=120)
        if not png.exists():
            raise SystemExit(f"slide {sid} was not rendered")
    print(f"slides: {len(list(SLIDES.glob('*.png')))} in {SLIDES}")


def _still(png: Path, seconds: float, out: Path, fade_in: bool, fade_out: bool) -> Path:
    fades = []
    if fade_in:
        fades.append("fade=t=in:st=0:d=0.35:color=0e1216")
    if fade_out:
        fades.append(f"fade=t=out:st={max(0.0, seconds - 0.35):.3f}:d=0.35:color=0e1216")
    # yuv420p LAST: a fade with a colour makes ffmpeg switch to yuv444p, and an H.264 "High 4:4:4" file does not play
    # in most players (found: "unsupported encoding").
    vf = ",".join([f"scale={W}:{H}", f"fps={FPS}"] + fades + ["format=yuv420p"])
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-loop", "1", "-framerate", str(FPS), "-i", str(png), "-t", f"{seconds:.3f}",
                    "-vf", vf, "-c:v", "libx264", "-preset", "veryfast", "-crf", "18", str(out)], check=True)
    return out


def _clip(raw: Path, marks: list, spec, seconds: float, out: Path, fade_in: bool, fade_out: bool) -> Path:
    m_from, off_from, m_to, off_to, (x, y, w, h), label = spec
    a = mv._at(marks, m_from) + off_from
    b = mv._at(marks, m_to) + off_to
    speed = max(1.0, (b - a) / seconds)
    fades = []
    if fade_in:
        fades.append("fade=t=in:st=0:d=0.35:color=0e1216")
    if fade_out:
        fades.append(f"fade=t=out:st={max(0.0, seconds - 0.35):.3f}:d=0.35:color=0e1216")
    text = label.replace("\\", "").replace("'", "").replace(":", "").replace(",", "\\,")
    tag = (f"drawtext=fontfile='{LABEL_FONT}':text='{text}':fontsize=46:fontcolor=0xd99c55:box=1:boxcolor=0x0e1216@1.0:"
           "boxborderw=22:x=24:y=50")
    vf = ",".join([f"setpts=(PTS-STARTPTS)/{speed:.4f}", f"crop={w}:{h}:{x}:{y}", f"scale={W}:{H}:flags=lanczos",
                   f"fps={FPS}", "tpad=stop_mode=clone:stop_duration=30", tag] + fades + ["format=yuv420p"])
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-ss", f"{a:.3f}", "-to", f"{b:.3f}", "-i", str(raw), "-vf", vf,
                    "-t", f"{seconds:.3f}", "-an", "-c:v", "libx264", "-preset", "veryfast", "-crf", "18", str(out)], check=True)
    return out


def _check_playable(path: Path) -> None:
    """Fail the build unless the file is the format every player supports: H.264 High (or lower), 4:2:0, AAC."""
    out = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "stream=codec_name,profile,pix_fmt", "-of", "json", str(path)],
                         capture_output=True, text=True).stdout
    streams = json.loads(out)["streams"]
    video = next(s for s in streams if s.get("pix_fmt"))
    audio = [s for s in streams if s["codec_name"] == "aac"]
    if video["codec_name"] != "h264" or video["pix_fmt"] != "yuv420p" or video["profile"] not in ("High", "Main", "Constrained Baseline") or not audio:
        raise SystemExit(f"{path} is not widely playable: {streams}")


def build() -> int:
    script = json.loads((PRODUCT / "script.json").read_text(encoding="utf-8"))
    render_slides()
    rec = mv._recording()
    raw, marks = mv._raw(rec), mv._marks(rec)
    work = PRODUCT / "_build"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    parts, audios, srt, t, missing, levels = [], [], [], 0.0, [], []
    for scene in script["scenes"]:
        beats = scene["beats"]
        for bi, beat in enumerate(beats):
            bid, text = beat["id"], beat["text"]
            wav = NARR / f"{bid}.wav"
            voice = mv._voice(wav, work / f"{bid}_voice.wav") if wav.exists() else None
            if voice is None:
                missing.append(bid)
            speech = mv._seconds(voice) if voice else len(text.split()) / 2.6 + mv.VOICE_LEAD_S
            dur = speech + BEAT_GAP_S + (SCENE_GAP_S if bi == len(beats) - 1 else 0.0)
            visuals = VISUALS.get(bid, [("slide", bid, 1.0)])
            total = sum(share for _k, _w, share in visuals)
            pieces = []
            for vi, (kind, what, share) in enumerate(visuals):
                secs = dur * share / total
                first, last = bi == 0 and vi == 0, bi == len(beats) - 1 and vi == len(visuals) - 1
                out = work / f"{bid}_{vi}.mp4"
                if kind == "slide":
                    pieces.append(_still(SLIDES / f"{what}.png", secs, out, first, last))
                else:
                    pieces.append(_clip(raw, marks, what, secs, out, first, last))
            listing = work / f"{bid}.txt"
            listing.write_text("".join(f"file '{p.as_posix()}'\n" for p in pieces), encoding="utf-8")
            video = work / f"{bid}_v.mp4"
            subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(listing), "-c", "copy",
                            str(video)], check=True)
            dur = mv._seconds(video)  # the beat lasts exactly as long as its video
            audio = work / f"{bid}_a.wav"
            src = ["-i", str(voice)] if voice else ["-f", "lavfi", "-i", "anullsrc=r=48000:cl=mono"]
            subprocess.run(["ffmpeg", "-y", "-loglevel", "error", *src, "-af", f"apad,atrim=end_sample={int(round(dur * 48000))}",
                            "-ar", "48000", "-ac", "1", "-c:a", "pcm_s16le", str(audio)], check=True)
            parts.append(video)
            audios.append(audio)
            words = text.split()
            cues = [" ".join(words[k:k + 9]) for k in range(0, len(words), 9)]
            start, span = t + mv.VOICE_LEAD_S, max(0.5, speech - mv.VOICE_LEAD_S)
            for k, cue in enumerate(cues):
                srt.append((start + span * k / len(cues), start + span * (k + 1) / len(cues), cue))
            if voice:
                levels.append((bid, t, dur))
            t += dur
    vlist, alist = work / "video.txt", work / "audio.txt"
    vlist.write_text("".join(f"file '{p.as_posix()}'\n" for p in parts), encoding="utf-8")
    alist.write_text("".join(f"file '{a.as_posix()}'\n" for a in audios), encoding="utf-8")
    joined, track = work / "joined.mp4", work / "voice_track.wav"
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(vlist), "-c", "copy", str(joined)], check=True)
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(alist), "-c", "copy", str(track)], check=True)
    srt_path = work / "captions.srt"
    srt_path.write_text("".join(f"{n + 1}\n{mv._srt_time(a)} --> {mv._srt_time(b)}\n{c}\n\n" for n, (a, b, c) in enumerate(srt)),
                        encoding="utf-8")
    style = "FontName=Segoe UI,FontSize=20,PrimaryColour=&H00F0ECE8,OutlineColour=&H00161210,BorderStyle=3,Outline=6,MarginV=16"
    sub = srt_path.as_posix().replace(":", "\\:")
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", str(joined), "-i", str(track), "-map", "0:v", "-map", "1:a",
                    "-vf", f"subtitles='{sub}':force_style='{style}',format=yuv420p", "-c:v", "libx264", "-preset", "medium",
                    "-crf", "22", "-pix_fmt", "yuv420p", "-profile:v", "high", "-level:v", "4.0",
                    "-c:a", "aac", "-b:a", "192k", "-ar", "48000", "-ac", "2", "-shortest", "-movflags", "+faststart", str(OUT)],
                   check=True)
    _check_playable(OUT)
    if missing:
        print(f"PREVIEW {OUT} ({t:.0f} s): no voice yet for {len(missing)} beats; captions show the words")
        return 0
    quiet = []
    for bid, a, n in levels:
        lufs = mv._loudness(OUT, a, n)
        if lufs < mv.VOICE_LUFS - 2.0:
            quiet.append((bid, round(lufs, 1)))
    print(f"video {OUT} ({t:.0f} s, voice {mv._loudness(OUT):.1f} LUFS)" + (f"; TOO QUIET: {quiet}" if quiet else ""))
    return 1 if quiet else 0


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "build"
    if cmd == "slides":
        render_slides()
    else:
        sys.exit(build())
