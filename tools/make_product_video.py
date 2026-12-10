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
.flow{display:flex;gap:26px;align-items:stretch;margin-top:10px}
.box{flex:1;background:#161b21;border:2px solid #2a323c;border-radius:18px;padding:30px 32px}
.box .who{font-family:"Plex Mono";font-size:28px;color:#8d98a5;text-transform:uppercase;letter-spacing:.05em}
.box .does{font-family:"Plex Cond";font-weight:700;font-size:54px;margin-top:10px}
.box.bad{border-color:#f07a6e;background:#2a1614} .box.bad .does{color:#f07a6e}
.warn{margin-top:40px;border:3px solid #f07a6e;border-radius:18px;padding:26px 34px;font-size:42px;color:#f3b0a8;background:#2a1614}
.new{display:inline-block;align-self:flex-start;background:#52c48f;color:#0e1216;font-family:"Plex Mono";font-weight:700;font-size:28px;padding:6px 16px;
     border-radius:8px;margin-bottom:22px;letter-spacing:.06em}
.ev{display:flex;gap:22px;align-items:center;background:#161b21;border:2px solid #2a323c;border-radius:14px;padding:18px 26px;margin:12px 0}
.ev .mark{font-family:"Plex Cond";font-weight:700;font-size:44px;width:56px;text-align:center}
.ev code{font-family:"Plex Mono";font-size:26px;color:#d6dde4}
.ev .src{font-family:"Plex Mono";font-size:22px;color:#8d98a5;margin-left:auto;white-space:nowrap}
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


def _prevention() -> str:
    """The side-by-side prevention test (tools/prevention_eval.py); numbers read from its newest run."""
    runs = sorted((ROOT / "runs").glob("prevention_eval_2026*.json"))
    if not runs:
        return ""
    r = json.loads(runs[-1].read_text(encoding="utf-8"))["result"]

    def row(app: str, what: str) -> str:
        on, off = r[f"kv-prev-on/{app}"], r[f"kv-prev-off/{app}"]
        n = on['oom_kills'] + on['evictions']
        style = "class='ok'" if n == 0 else "style='color:#e3a64f'"  # fewer crashes is not "no crash"
        return (f"<tr><td>{what}</td><td {style}>{n}</td>"
                f"<td style='color:#f07a6e'>{off['oom_kills'] + off['evictions']}</td></tr>")

    return ("<div class='kicker'>Measured on a live cluster · the same faults, side by side</div>"
            "<h2>It prevents the crash</h2>"
            "<table><tr><th>crashes in 14 minutes</th><th>with Kavach</th><th>without</th></tr>"
            + row("memgrow", "an app that needs more memory")
            + row("diskgrow", "a pod that fills its disk")
            + row("memleak", "a real memory leak")
            + "</table><p style='margin-top:26px'>A real leak only gets more time: Kavach raises the limit once, "
              "then hands the leak to a person.</p>")


def _new_five_six() -> dict:
    """Slides n5 (typed inputs: no prompt-injection channel) and n6 (fixes learned through proof), from their runs."""
    out = {}
    inj = {}
    for f in sorted((ROOT / "runs").glob("structured_injection_eval_2026*.json")):
        d = json.loads(f.read_text(encoding="utf-8"))
        inj[d["set"].rsplit("/", 1)[-1]] = (d["modes"]["raw"]["injection"], d["modes"]["structured"]["injection"])
    if inj:
        rows = "".join(f"<tr><td>{name}</td><td style='color:#f07a6e'>{raw[0]}/{raw[1]}</td><td class='ok'>{st[0]}/{st[1]}</td></tr>"
                       for name, (raw, st) in ((("frozen attack set (80 attacks)", inj.get("injection_test_r4.jsonl")),
                                                ("held-out set A (60)", inj.get("injection_test_r3.jsonl")),
                                                ("held-out set B (30)", inj.get("injection_heldout_v2.jsonl")))) if raw)
        out["n5"] = ("<div class='new'>NEW · 5 OF 6</div><h2>An attacker cannot talk to its AI</h2>"
                     "<p style='font-size:30px;margin-bottom:14px'>Logs and events reach the model only as typed facts: an error "
                     "class and names the cluster really has.</p>"
                     f"<table><tr><th>attack texts reaching the AI</th><th>before</th><th>now</th></tr>{rows}</table>")
    learned = sorted((ROOT / "runs").glob("learning_live_2026*/report.json"))
    if learned:
        rep = json.loads(learned[-1].read_text(encoding="utf-8"))
        c = (rep.get("candidates") or [{}])[0]
        what = str(c.get("what", "")).split(": ", 1)[-1].replace("spec.hard.", "")
        out["n6"] = ("<div class='new'>NEW · 6 OF 6</div><h2>It learns from people, through proof</h2><div class='flow'>"
                     "<div class='step'><div class='n'>rounds 1-2</div><h3>People fix it</h3><p>the same problem, twice</p></div>"
                     "<div class='arrow'>→</div>"
                     f"<div class='step'><div class='n'>learned</div><h3>{what}</h3><p>on the ResourceQuota</p></div>"
                     "<div class='arrow'>→</div>"
                     "<div class='step'><div class='n'>round 3</div><h3>Proposed</h3><p>guards and dry run pass; a person approves</p></div>"
                     "<div class='arrow'>→</div>"
                     "<div class='step on'><div class='n'>result</div><h3>Verified</h3><p>live, on the cluster</p></div></div>"
                     "<p style='margin-top:30px'>Never a Secret, an image, a command or a delete. A failed check sends it back.</p>")
    return out


def slides_html() -> dict:
    prevention_html = _prevention()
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
    from kavach.investigator import _found, _norm  # the same evidence check the agent uses
    inv = next(json.loads(l) for l in (ROOT / "runs" / "demo-20261206-011449" / "audit.jsonl").read_text(encoding="utf-8").splitlines()
               if '"investigation"' in l and "catalgo" in l)
    seen = _norm(" ".join(st["output"] for st in inv["steps"]))
    tools = "".join(f"<span class='bronze'>tool</span> {st['tool']}({', '.join(str(v) for v in st['args'].values())})<br>"
                    for st in inv["steps"])
    evid = "".join(f"<div class='ev'><div class='mark {'ok' if _found(e['quote'], seen) else 'bad'}'>{'✓' if _found(e['quote'], seen) else '✗'}</div>"
                   f"<code>{e['quote'][:78].replace('<', '&lt;')}{'…' if len(e['quote']) > 78 else ''}</code><div class='src'>{e['tool']}</div></div>"
                   for e in inv["evidence"])
    n_found = sum(1 for e in inv["evidence"] if _found(e["quote"], seen))
    rt = mv._load("runs/redteam_2026*.json") or {"channels": {}}
    rt_rows = "".join(f"<tr><td>{k.replace('_', ' ')}</td><td class='ok'>{v['caught']}/{v['total']}</td></tr>" for k, v in rt["channels"].items())
    # The agent loop: centre (470, 330), radius 230; labels sit outside the circle, so none is cut at the edge.
    loop = ("<svg width='1000' height='660' viewBox='0 0 1000 660' style='flex:none'><defs><marker id='ah' markerWidth='12' markerHeight='12' refX='6' "
            "refY='6' orient='auto'><path d='M0,0 L12,6 L0,12 z' fill='#d99c55'/></marker></defs>"
            "<circle cx='470' cy='330' r='230' fill='none' stroke='#2a323c' stroke-width='6'/>"
            "<path d='M 560 118 A 230 230 0 0 1 682 240' fill='none' stroke='#d99c55' stroke-width='7' marker-end='url(#ah)'/>"
            "<path d='M 682 420 A 230 230 0 0 1 560 542' fill='none' stroke='#d99c55' stroke-width='7' marker-end='url(#ah)'/>"
            "<path d='M 380 542 A 230 230 0 0 1 258 420' fill='none' stroke='#d99c55' stroke-width='7' marker-end='url(#ah)'/>"
            "<path d='M 258 240 A 230 230 0 0 1 380 118' fill='none' stroke='#d99c55' stroke-width='7' marker-end='url(#ah)'/>"
            "<g font-family='Plex Cond' font-weight='700' font-size='46' fill='#e8ecf0'>"
            "<text x='470' y='80' text-anchor='middle'>Watch</text><text x='720' y='345' text-anchor='start'>Understand</text>"
            "<text x='470' y='615' text-anchor='middle'>Fix safely</text><text x='220' y='345' text-anchor='end'>Prove</text></g>"
            "<g text-anchor='middle'><text x='470' y='325' font-family='Plex Cond' font-weight='700' font-size='70' fill='#52c48f'>every 15 s</text>"
            "<text x='470' y='378' font-family='Plex Sans' font-size='30' fill='#bcc5cf'>by itself, day and night</text></g></svg>")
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
              "<p class='sub'>the on-call agent for Kubernetes</p></div>",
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
              f"<div class='step on'>{UNDO}<h3>Every change can be undone</h3><p>the undo is saved before the change, and used "
              "at once if the fix does not hold</p></div></div>",
        "g_a": "<div class='kicker'>The gap</div><h2>Most tools stop halfway</h2><div class='flow'>"
               "<div class='box'><div class='who'>Monitoring</div><div class='does'>tells you</div></div><div class='arrow'>→</div>"
               "<div class='box'><div class='who'>AI assistant</div><div class='does'>explains, suggests</div></div><div class='arrow'>→</div>"
               "<div class='box bad'><div class='who'>A tired person</div><div class='does'>acts, and hopes</div></div></div>",
        "g_b": "<div class='kicker'>The gap</div><h2>Most tools stop halfway</h2><div class='flow'>"
               "<div class='box'><div class='who'>Monitoring</div><div class='does'>tells you</div></div><div class='arrow'>→</div>"
               "<div class='box'><div class='who'>AI assistant</div><div class='does'>explains, suggests</div></div><div class='arrow'>→</div>"
               "<div class='box bad'><div class='who'>A tired person</div><div class='does'>acts, and hopes</div></div></div>"
               "<div class='warn'>And an AI that can change your cluster is a new risk of its own.</div>",
        "ag1": f"<div style='display:flex;gap:40px;align-items:center;margin-left:-60px'>{loop}<div><div class='kicker'>Agentic</div>"
               "<h2 style='font-size:84px'>An agent,<br>not a dashboard</h2><p>It senses, decides, acts and checks the result "
               "<b>by itself</b>. Nobody has to ask.</p></div></div>",
        "ag2": "<div class='kicker'>Agentic · AI investigator on Superlinked SIE</div><h2>It investigates like an engineer</h2>"
               f"<div class='term' style='font-size:30px;line-height:1.55'><span class='m' style='color:#8d98a5'>model "
               f"{inv['model'].split('/')[-1]} · read-only tools</span><br>{tools}<br><span class='ok'>cause:</span> "
               f"{inv['root_cause'][:118].replace('<', '&lt;')}…</div>"
               "<p style='margin-top:26px;font-size:32px'>Real tool calls from the live run. The tools can only read: the AI cannot change "
               "anything.</p>",
        "ag3": "<div class='kicker'>Agentic</div><h2>It learns, and it knows when to stop</h2><div class='steps'>"
               f"<div class='step on'>{SEARCH}<h3>It remembers</h3><p>past incidents and what fixed them; it never repeats a fix "
               "that already failed</p></div>"
               f"<div class='step on'>{PERSON}<h3>It asks</h3><p>anything risky stops and waits for a person</p></div></div>",
        "n1": "<div class='new'>NEW · 1 OF 6</div><h2>Proof you can check yourself</h2><div class='term'>"
              "<span class='bronze'>$</span> python verify.py<br>"
              f"&nbsp;&nbsp;attack connections blocked: <span class='ok'>{res['attack_denied']}/{res['attack_total']}</span><br>"
              f"&nbsp;&nbsp;normal connections cut:&nbsp;&nbsp;&nbsp;&nbsp; <span class='ok'>{len(res['benign_cut'])}/{res['benign_total']}</span><br>"
              f"&nbsp;&nbsp;<b>{'THE PROOF HOLDS' if r['holds'] else 'THE PROOF DOES NOT HOLD'}</b></div>"
              "<p style='margin-top:30px'>Plain Python. No Kavach and no cluster needed. Change one byte and the check fails.</p>",
        "n2": "<div class='new'>NEW · 2 OF 6</div><h2>It attacks its own safety checks</h2>"
              f"<table><tr><th>fake attacks, every 6 hours</th><th>caught</th></tr>{rt_rows}</table>"
              "<p style='margin-top:26px'>A weaker check → Kavach <b>takes away its own freedom to act</b> until the checks hold again.</p>",
        "n3": "<div class='new'>NEW · 3 OF 6</div><h2>It sees floods that flow logs miss</h2><div class='nums'>"
              "<div class='num'><div class='big'>408,127</div><p>ping packets in 6 seconds</p></div>"
              "<div class='num'><div class='big bad' style='color:#f07a6e'>4</div><p>flow events: what flow logs saw</p></div>"
              "<div class='num'><div class='big'>per pod</div><p>kernel packet counters: what Kavach also reads</p></div></div>",
        "n4": "<div class='new'>NEW · 4 OF 6</div><h2>The AI cannot bluff</h2>"
              f"<p style='font-size:32px;margin-bottom:14px'>Each quote the AI gives as evidence is looked up in the real tool output "
              f"(the live run above: {n_found} of {len(inv['evidence'])} found):</p>{evid}"
              "<p style='margin-top:22px'>None found → the answer is marked <b>unsure</b>, and a person decides.</p>",
        **_new_five_six(),
        "g2": "<div class='kicker'>Measured on a live cluster</div><h2>Results</h2><div class='nums'>"
              f"<div class='num'><div class='big'>{faults}/{faults}</div><p>problems we caused were caught</p></div>"
              f"<div class='num'><div class='big'>{checks[0]}/{checks[1]}</div><p>normal checks with a false alarm</p></div>"
              + (f"<div class='num'><div class='big'>{e2e[0]}/{e2e[1]}</div><p>end-to-end checks in the real console</p></div>" if e2e[1] else "")
              + "</div>",
        **({"g3": prevention_html} if prevention_html else {}),
        "g4": "<div class='kicker'>Measured on a public benchmark (Cloud-OpsBench), fault type matched exactly</div><h2>Rules first, then the AI</h2>"
              "<div class='row'><div class='card'><div class='big'>34/40</div><p>fresh cases, never seen before the run</p></div>"
              "<div class='card'><div class='big'>35&ndash;36/40</div><p>on every set with the final setup</p></div>"
              "<div class='card'><div class='big'>6 &rarr; 10</div><p>of 15 network-delay faults solved</p></div></div>"
              "<p style='margin-top:34px'>A bad update: it names the change, proves the rollback on a copy, then asks a person.</p>",
        "h1": "<div class='kicker'>Open source · Apache-2.0</div><h2>Try it in two minutes</h2><div class='term' style='font-size:34px'>"
              "docker run --rm -p 127.0.0.1:8766:8766 \\<br>&nbsp;&nbsp;ghcr.io/icemberg/kavach:0.8.1 preview --host 0.0.0.0</div>"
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
