"""Join two console recordings at a scene: the first up to the start of scene N, the second from that scene on.

Used when a later scene had to be recorded again in a new session (after a fix), so the first scenes need not be
run again. The joined recording says where the second session starts (a "second session" mark, shown in the video
caption), and keeps the checks of both sessions.

    python tools/splice_recording.py <first dir> <second dir> <scene N> <out dir>
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load(d: Path) -> dict:
    rec = json.loads((d / "recording.json").read_text(encoding="utf-8"))
    for f in rec["frames"]:  # the file names were written for docs/video/_recording; the folder may have moved
        f["file"] = str((d / "frames" / Path(f["file"].replace("\\", "/")).name).resolve())
    return rec


def splice(first: Path, second: Path, scene: int, out: Path) -> dict:
    a, b = _load(first), _load(second)
    start = f"scene {scene} start"
    cut_a = next(m["t"] for m in a["marks"] if m["what"] == start)
    from_b = next(m["t"] for m in b["marks"] if m["what"] == start)
    frames_a = [f for f in a["frames"] if f["t"] < cut_a]
    frames_b = [f for f in b["frames"] if f["t"] >= from_b - 0.5]
    shift = (frames_a[-1]["t"] + 0.25) - frames_b[0]["t"]
    marks = [m for m in a["marks"] if m["t"] < cut_a]
    marks.append({"t": frames_b[0]["t"] + shift, "what": "second session"})
    marks += [{"t": m["t"] + shift, "what": m["what"]} for m in b["marks"] if m["t"] >= from_b]

    def scene_of(check: dict):
        name = check["name"]
        return int(name.split("scene ")[1].split()[0]) if name.startswith("live: scene ") else None

    # Session 1 keeps every check except those of the scenes recorded again; session 2 keeps all of its checks.
    checks = [dict(c, session=1) for c in a["checks"] if (scene_of(c) or 0) < scene]
    checks += [dict(c, session=2) for c in b["checks"]]
    joined = {"run": [a.get("run"), b.get("run")], "frames": frames_a + [{"file": f["file"], "t": f["t"] + shift}
                                                                         for f in frames_b],
              "marks": marks, "checks": checks, "incidents": b.get("incidents"), "sie": [a.get("sie"), b.get("sie")],
              "spliced": {"first": str(first), "second": str(second), "at": start}}
    out.mkdir(parents=True, exist_ok=True)
    (out / "recording.json").write_text(json.dumps(joined, indent=1), encoding="utf-8")
    return joined


if __name__ == "__main__":
    if len(sys.argv) != 5:
        raise SystemExit(__doc__)
    r = splice(Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3]), Path(sys.argv[4]))
    ok = sum(1 for c in r["checks"] if c["ok"])
    print(f"joined {len(r['frames'])} frames, {len(r['marks'])} marks; checks {ok}/{len(r['checks'])}")
