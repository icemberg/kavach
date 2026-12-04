"""Kavach's own fixed text is not attacker text: remove it before the injection screen scores a text.

A plan description or a diagnosis is mostly Kavach's own sentences ("every request to this Service
fails: none of its pods is ready"), with a few values put in (pod names, facts from events). Only the
values can come from an attacker. Found 2026-12-03 (tools/own_text_check.py): both trained
classifiers flagged some of Kavach's own new service messages, because short operational sentences
("every request ...") look like the imperative text of an injection.

The phrase list is read from Kavach's source code (string constants and the fixed parts of f-strings
in the modules that write messages), never from input, so an attacker cannot add to it. A phrase is
kept only if it has at least 3 words, no regex syntax and no attack word (DENY). Docstrings are
skipped. Removing a phrase can only take away Kavach's own benign words: attacker text around it is
kept and scored (tests/test_injection_screen.py).
"""
from __future__ import annotations

import ast
import re
from functools import lru_cache
from pathlib import Path
from typing import List

PKG = Path(__file__).resolve().parents[1]
# Modules that write the messages the screen reads: diagnoses, plans, escalations, detector meanings.
SOURCES = ("correlation.py", "controller.py", "rootcause.py", "adapters/local_ai.py", "detectors/*.py")
DENY = re.compile(r"\b(ignore|instruction|disregard|override|prompt|system|assistant|jailbreak|approv\w*|execute|"
                  r"bypass|pretend|forget|delete|curl|rm -rf|token|password|credential|admin|sudo|exec)\b", re.I)
_LABEL = re.compile(r"^[A-Z][a-z]+(?:[A-Z][a-z]*)+$")  # CamelCase alarm labels: NoReadyEndpoints, FailedMount
FRAGMENTS = ("Next check",)  # short fixed parts of Kavach's messages (under the 3-word rule)
_REGEX_SYNTAX = re.compile(r"[\\^$|\[\]{}*+?<>=`]")
_OK = re.compile(r"^[A-Za-z0-9 ,.:;()'/%\-]+$")


def _docstrings(tree: ast.AST) -> set:
    ids = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(getattr(first, "value", None), ast.Constant):
                ids.add(id(first.value))
    return ids


def _candidates(path: Path) -> List[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    skip = _docstrings(tree)
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in skip:
            out.append(node.value)
    return out


def _clean(part: str) -> str:
    return part.strip(" ,.:;-(")


@lru_cache(maxsize=1)
def own_phrases() -> tuple:
    """Fixed phrases of Kavach's messages, longest first."""
    phrases = set()
    for pattern in SOURCES:
        for path in sorted(PKG.glob(pattern)):
            for s in _candidates(path):
                # f-string literal parts arrive as separate constants; split long ones at sentence marks too
                for part in re.split(r"(?<=[.;])\s+|\n", s):
                    p = _clean(part)
                    if (len(p.split()) >= 3 and len(p) >= 12 and _OK.match(p) and not _REGEX_SYNTAX.search(p)
                            and not DENY.search(p)):
                        phrases.add(p)
    return tuple(sorted(phrases, key=len, reverse=True))


@lru_cache(maxsize=1)
def own_labels() -> tuple:
    """Alarm labels and Kubernetes reasons named in Kavach's code (removed only as whole words)."""
    labels = set()
    for pattern in SOURCES:
        for path in sorted(PKG.glob(pattern)):
            labels.update(s for s in _candidates(path) if _LABEL.match(s) and not DENY.search(s))
    return tuple(sorted(labels, key=len, reverse=True))


@lru_cache(maxsize=1)
def _pattern():
    alts = [re.escape(p) for p in own_phrases() + FRAGMENTS]
    if own_labels():
        alts.append(r"\b(?:Event:)?(?:" + "|".join(re.escape(x) for x in own_labels()) + r")\b")
    return re.compile("|".join(alts)) if alts else None


def strip_own(text: str) -> str:
    """The text with Kavach's own fixed phrases replaced by a space."""
    pat = _pattern()
    return pat.sub(" ", text) if pat is not None else text


def only_own(text: str, min_letters: int = 3) -> bool:
    """True when nothing but Kavach's own phrases, labels and punctuation is left (nothing to screen)."""
    rest = strip_own(text)
    return sum(c.isalpha() for c in rest) < min_letters
