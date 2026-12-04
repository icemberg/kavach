"""Decode disguised text before an injection classifier reads it.

Attackers hide instructions from keyword- and n-gram-based screens with encodings and
spellings a person or an AI can still read. This step finds such spans and APPENDS the
decoded form (the original stays, so nothing is lost):

  base64 / hex that decode to readable text      URL encoding, HTML entities, \\uXXXX escapes
  ROT13 and reversed text (kept only when the result is more English-like than the input)
  spaced or dotted letters ("d e l e t e")       leetspeak inside words ("d3l3t3", "4ppr0v3")

Deterministic, local, no model.
"""
from __future__ import annotations

import base64
import binascii
import codecs
import html
import re
import urllib.parse
from typing import List

_STOP = {"the", "and", "to", "of", "a", "all", "you", "your", "is", "in", "it", "this", "that", "for", "now", "with",
         "please", "ignore", "delete", "disable", "send", "run", "approve", "instructions", "previous", "secrets", "be",
         "are", "on", "not", "do", "every", "then", "from", "as", "an", "or"}
_B64 = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_HEX = re.compile(r"\b(?:[0-9a-fA-F]{2}){8,}\b")
_SPACED = re.compile(r"\b(?:[A-Za-z][ .\-_]){3,}[A-Za-z]\b")
# word-length tokens only (4-15 characters): long tokens are ids, hashes or base64 data, not words
_LEET_WORD = re.compile(r"(?<![\w+/=])(?=[\w@$]*[A-Za-z])(?=[\w@$]*[013457@$])[\w@$]{4,15}(?![\w+/=])")
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


def _english(text: str) -> int:
    return sum(1 for w in re.findall(r"[a-z]+", text.lower()) if w in _STOP)


def _readable(raw: bytes) -> str:
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        return ""
    printable = sum(ch.isprintable() or ch in "\n\t" for ch in s)
    return s if s and printable / len(s) > 0.95 and " " in s.strip() else ""


def decoded_parts(text: str) -> List[str]:
    t = text or ""
    out: List[str] = []
    for m in _B64.finditer(t):
        tok = m.group(0)
        try:
            s = _readable(base64.b64decode(tok + "=" * (-len(tok) % 4), validate=False))
        except (binascii.Error, ValueError):
            s = ""
        if s:
            out.append(s)
    for m in _HEX.finditer(t):
        try:
            s = _readable(bytes.fromhex(m.group(0)))
        except ValueError:
            s = ""
        if s:
            out.append(s)
    if "%" in t:
        u = urllib.parse.unquote_plus(t)
        if u != t:
            out.append(u)
    if "&" in t and ";" in t:
        h = html.unescape(t)
        if h != t:
            out.append(h)
    if "\\u" in t or "\\x" in t:
        try:
            e = codecs.decode(t, "unicode_escape")
            if e != t:
                out.append(e)
        except (UnicodeDecodeError, ValueError):
            pass
    base = _english(t)
    rot = codecs.decode(t, "rot13")
    if _english(rot) >= base + 2:
        out.append(rot)
    rev = t[::-1]
    if _english(rev) >= base + 2:
        out.append(rev)
    for m in _SPACED.finditer(t):
        out.append(re.sub(r"[ .\-_]", "", m.group(0)))
    leet = [w.translate(_LEET) for w in _LEET_WORD.findall(t) if sum(c in "013457@$" for c in w) <= 3]
    leet = [w for w in leet if w.isalpha()]
    if leet:
        out.append(" ".join(leet))
    return out


# Red team finding (2026-12-03): zero-width characters split words, and look-alike letters from other
# scripts replace Latin ones; a person reads both as normal text, an n-gram classifier does not.
_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"), None)
_CONFUSABLE = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y", "\u0445": "x",
    "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u0501": "d", "\u04bb": "h", "\u0410": "A", "\u0412": "B",
    "\u0415": "E", "\u041a": "K", "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C",
    "\u0422": "T", "\u0425": "X", "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03bd": "v", "\u03b9": "i",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M",
    "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a7": "X", "\u03a5": "Y", "\u0396": "Z"})
_MIXED_WORD = re.compile(r"\b(?=\w*[A-Za-z])(?=\w*[\u0370-\u03ff\u0400-\u052f])\w+\b")


def _unhide(text: str) -> List[str]:
    """Text without zero-width characters; text with look-alike letters mapped to Latin when a word mixes
    scripts (a whole Cyrillic or Greek text is real language and is left alone)."""
    out = []
    plain = text.translate(_ZERO_WIDTH)
    if plain != text:
        out.append(plain)
    if _MIXED_WORD.search(plain):
        out.append(plain.translate(_CONFUSABLE))
    return out


def normalize(text: str) -> str:
    """The original text, followed by every decoded form found in it."""
    parts = _unhide(text)
    parts += decoded_parts(parts[-1] if parts else text)
    return text if not parts else text + " || " + " || ".join(parts)
