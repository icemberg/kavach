"""Narrate the product video with Kokoro (open TTS model, Apache-2.0 weights, run on the CPU with onnxruntime).

One WAV per beat of docs/video/product/script.json, into docs/video/product/narration/. For the demo video:
--script docs/video/narration.json --out docs/video/narration (one WAV per scene). Run it with the Python of a
separate environment that has `kokoro-onnx` (it pins newer numpy/onnxruntime than Kavach's runtime), for example:

    C:/Users/ASUS/kavach-tts/venv/Scripts/python.exe tools/narrate_kokoro.py --models C:/Users/ASUS/kavach-tts
        [--voice am_michael] [--speed 1.05] [--only a1,a2]

Model files (github.com/thewh1teagle/kokoro-onnx, release model-files-v1.0): kokoro-v1.0.onnx, voices-v1.0.bin.
"""
from __future__ import annotations

import argparse
import json
import wave
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "docs" / "video" / "product" / "script.json"
OUT = ROOT / "docs" / "video" / "product" / "narration"
# Words the phonemizer reads wrongly, with the sound we want (IPA as the model uses it).
SAY = {"kˈævætʃ": "kˈʌvʌtʃ"}  # Kavach (Hindi: armour) is "KUH-vuch", not "KAV-atch"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", required=True, type=Path)
    ap.add_argument("--voice", default="am_michael")
    ap.add_argument("--speed", type=float, default=1.05)
    ap.add_argument("--only", default="")
    ap.add_argument("--out", type=Path, default=OUT)
    ap.add_argument("--script", type=Path, default=SCRIPT,
                    help="product script (scenes with beats) or the demo's docs/video/narration.json (scenes only)")
    a = ap.parse_args()

    from kokoro_onnx import Kokoro

    k = Kokoro(str(a.models / "kokoro-v1.0.onnx"), str(a.models / "voices-v1.0.bin"))
    only = {x for x in a.only.split(",") if x}
    scenes = json.loads(a.script.read_text(encoding="utf-8"))["scenes"]
    beats = [b for sc in scenes for b in sc.get("beats", [sc])]
    a.out.mkdir(parents=True, exist_ok=True)
    for b in beats:
        if only and b["id"] not in only:
            continue
        ph = k.tokenizer.phonemize(b["text"], "en-us")
        for wrong, right in SAY.items():
            ph = ph.replace(wrong, right)
        samples, sr = k.create(ph, voice=a.voice, speed=a.speed, lang="en-us", is_phonemes=True)
        pcm = (np.clip(samples, -1, 1) * 32767).astype(np.int16)
        path = a.out / f"{b['id']}.wav"
        with wave.open(str(path), "wb") as w:
            w.setnchannels(1)
            w.setsampwidth(2)
            w.setframerate(sr)
            w.writeframes(pcm.tobytes())
        print(f"{path.name}: {len(pcm) / sr:.2f} s")


if __name__ == "__main__":
    main()
