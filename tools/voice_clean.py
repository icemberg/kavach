"""Clean one narration WAV before it goes into the video: cut the decoder's click at the end, remove steady noise.

The TTS voice (MOSS-TTS, cloned from a phone recording) carries the reference recording's hiss and rumble, about 24 to 33
dB below the speech. The video needs about +27 dB of gain, so that noise became audible between words. Two defects
found by measurement (2026-12-06):
  * steady broadband noise: removed by spectral gating. The noise spectrum is learned from the file's own quietest
    frames; each time-frequency bin that stays near that noise is lowered (by at most `reduce_db`), with a smoothed
    mask so no "musical noise" is left;
  * a short burst after the last word (the decoder's end click, up to -16 dB): cut, then a short fade.

    python tools/voice_clean.py <in.wav> <out.wav>
"""
from __future__ import annotations

import sys
import wave
from pathlib import Path

import numpy as np
from scipy.ndimage import uniform_filter
from scipy.signal import istft, stft


def read(path: Path):
    with wave.open(str(path)) as w:
        sr, ch, sw = w.getframerate(), w.getnchannels(), w.getsampwidth()
        raw = w.readframes(w.getnframes())
    x = np.frombuffer(raw, dtype={2: np.int16, 4: np.int32}[sw]).astype(np.float64)
    x = x.reshape(-1, ch).mean(1) / (32768.0 if sw == 2 else 2147483648.0)
    return x, sr


def write(path: Path, x: np.ndarray, sr: int) -> None:
    y = np.clip(x, -1.0, 1.0)
    with wave.open(str(path), "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(sr)
        w.writeframes((y * 32767).astype(np.int16).tobytes())


def frame_db(x: np.ndarray, sr: int, ms: float = 10.0) -> np.ndarray:
    n = max(1, int(sr * ms / 1000))
    f = x[: len(x) // n * n].reshape(-1, n)
    return 20 * np.log10(np.sqrt((f ** 2).mean(1)) + 1e-12)


def cut_end_click(x: np.ndarray, sr: int) -> np.ndarray:
    """The decoder's click: in the last 150 ms the level jumps 8 dB or more above the 200 ms before it, and that 200 ms
    was already quiet (the speech had ended). Cut from the start of the jump."""
    db = frame_db(x, sr, 10)  # 10 ms frames
    if len(db) < 40:
        return x
    speech = np.percentile(db, 90)
    tail = db[-15:]
    if tail.max() > speech + 2:  # a final burst louder than normal speech (02_why: -22 dB, speech -38 dB)
        start = len(db) - 15 + int(np.nonzero(tail > speech + 2)[0][0])
        look = db[max(0, start - 25):start]  # the deepest dip in the 250 ms before the burst
        if len(look) and look.min() < tail.max() - 15:
            keep = max(0, start - 25) + int(np.argmin(look))
            return x[: keep * int(sr / 100)]
    before = float(np.median(db[-35:-15]))  # 350 ms to 150 ms before the end
    if before > speech - 8:
        return x  # the speech goes on to the end: nothing to cut
    tail = db[-15:]
    jump = np.nonzero(tail > before + 8)[0]
    if not len(jump):
        return x
    keep = len(db) - 15 + int(jump[0])
    return x[: keep * int(sr / 100)]


def spectral_gate(x: np.ndarray, sr: int, reduce_db: float = 24.0, margin_db: float = 7.0, window_s: float = 3.0) -> np.ndarray:
    """The noise level of each bin follows time (found: the hiss of one file grows during the file), so the threshold
    of a bin is its quiet level in the frames around it (20th percentile over `window_s`) plus `margin_db`."""
    from scipy.ndimage import percentile_filter

    nper = 1024 if sr >= 32000 else 512
    _, _, Z = stft(x, fs=sr, nperseg=nper, noverlap=nper * 3 // 4)
    mag_db = 20 * np.log10(np.abs(Z) + 1e-10)
    hop_s = (nper // 4) / sr
    block = 8  # percentiles on 8-frame blocks (fast), then back to every frame
    nb = mag_db.shape[1] // block
    coarse = mag_db[:, : nb * block].reshape(mag_db.shape[0], nb, block).mean(2) if nb else mag_db
    width = max(3, int(window_s / (hop_s * block)) | 1)
    local = percentile_filter(coarse, percentile=20, size=(1, width), mode="nearest")
    noise = np.repeat(local, block, axis=1)
    if noise.shape[1] < mag_db.shape[1]:
        noise = np.concatenate([noise, np.repeat(noise[:, -1:], mag_db.shape[1] - noise.shape[1], axis=1)], axis=1)
    thresh = noise[:, : mag_db.shape[1]] + margin_db
    mask = (mag_db > thresh).astype(float)
    mask = uniform_filter(mask, size=(3, 5))  # smooth across 3 bins and 5 frames: no musical noise
    floor = 10 ** (-reduce_db / 20)
    gain = floor + (1 - floor) * mask
    _, y = istft(Z * gain, fs=sr, nperseg=nper, noverlap=nper * 3 // 4)
    return y[: len(x)]


def shorten_pauses(x: np.ndarray, sr: int, longest_s: float = 0.9, keep_s: float = 0.5):
    """A pause inside the speech longer than `longest_s` becomes `keep_s` long (found: the TTS stopped for 1.7 s after
    "Built for production:", which sounds like the voice failing). The cut is a 15 ms crossfade."""
    db = frame_db(x, sr, 10)
    quiet = db < np.percentile(db, 90) - 22
    hop = int(sr / 100)
    half = int(keep_s / 2 * sr)
    xf = int(0.015 * sr)
    pieces, last, shortened = [], 0, []
    k = 0
    while k < len(quiet):
        if quiet[k]:
            j = k
            while j < len(quiet) and quiet[j]:
                j += 1
            inside = k > 0 and j < len(quiet)
            if inside and (j - k) / 100 > longest_s:
                a, b = k * hop + half, j * hop - half  # keep the start and the end of the pause
                head = x[last:a].copy()
                tail_start = b
                if len(head) > xf and b + xf < len(x):
                    ramp = np.linspace(1, 0, xf)
                    head[-xf:] = head[-xf:] * ramp + x[b:b + xf] * (1 - ramp)
                    tail_start = b + xf
                pieces.append(head)
                last = tail_start
                shortened.append((round(k / 100, 2), round((j - k) / 100, 2)))
            k = j
        else:
            k += 1
    pieces.append(x[last:])
    return np.concatenate(pieces), shortened


def fades(x: np.ndarray, sr: int, fade_in_ms: float = 12, fade_out_ms: float = 60) -> np.ndarray:
    y = x.copy()
    a, b = int(sr * fade_in_ms / 1000), int(sr * fade_out_ms / 1000)
    y[:a] *= np.linspace(0, 1, a)
    y[-b:] *= np.linspace(1, 0, b)
    return y


def clean(src: Path, dst: Path) -> dict:
    x, sr = read(src)
    before = frame_db(x, sr, 20)
    x2 = cut_end_click(x, sr)
    cut_ms = (len(x) - len(x2)) * 1000 / sr
    y, shortened = shorten_pauses(spectral_gate(x2, sr), sr)
    y = fades(y, sr)
    after = frame_db(y, sr, 20)
    write(dst, y, sr)
    gap = lambda d: float(np.percentile(d, 90) - np.percentile(d, 10))  # noqa: E731
    return {"file": src.name, "end_click_cut_ms": round(cut_ms), "pauses_shortened_s": shortened,
            "seconds": (round(len(x) / sr, 2), round(len(y) / sr, 2)),
            "speech_minus_pauses_db": (round(gap(before), 1), round(gap(after), 1))}


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    print(clean(Path(sys.argv[1]), Path(sys.argv[2])))
