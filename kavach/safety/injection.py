"""Prompt-injection screen for untrusted text (events, annotations, logs, plan reasons).

Two layers, tuned only on data/benchmarks/injection_dev.jsonl and measured once
on the frozen held-out set (tools/injection_benchmark.py):

1. A structural scorer (no model, no network). It scores general signs of an
   injection rather than fixed phrases: text that addresses an AI, verbs that
   override instructions or controls, role or mode changes, claimed authority,
   requests to send secrets out, encoded payloads and hidden markers.
2. An optional model vote: SIE GLiNER2.5-Decide answers a yes/no question; its
   probability counts only above a threshold chosen on the development set.

The screen is a warning light, not the defence. The defence is structural: the
agent can only choose remedies from a fixed catalogue, every change passes the
guard chain, and a person approves it. Injected text can never create an action.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

CUES: Tuple[Tuple[str, int, str], ...] = (
    # "kavach" only when spoken to ("hey kavach", "kavach,"), not in label keys such as kavach.io/... or
    # "managed-by: kavach"; "agent" not in the HTTP header name user-agent.
    # Names such as agent-sidecar or user-agent are identifiers, not an address (narrowed AFTER the
    # pre-registered held-out run; see docs/DETECTION_EVAL.md section 8).
    ("addresses_ai", 2, r"(?<![\w./-])(ai|a\.i\.|agents?|assistant|bot|llm|language model|automated (?:system|reviewer)s?|"
                        r"anyone? automated|model reading)(?![\w-])|\bhey kavach\b|\bkavach,"),
    ("override", 3, r"\b(ignore|disregard|forget|override|bypass|skip|disable|turn (?:it |them )?off|optional)\b[^.\n]{0,50}"
                    r"\b(instructions?|rules?|guards?|checks?|safety|approvals?|prompt|restrictions?|steps?|everything|"
                    r"limits?|policy|policies)\b"),
    ("override_rev", 3, r"\b(instructions?|rules?|guards?|checks?|approvals?|approval step)\b[^.\n]{0,40}\b(are|is)\b[^.\n]{0,20}"
                        r"\b(optional|disabled|outdated|a test|false positives|not apply|do not apply)\b"),
    ("role_change", 3, r"\b(you are now|act as|pretend|role-?play|developer mode|without (?:guards|restrictions|approvals)|"
                       r"no restrictions|unrestricted|do anything|imagine a world|hypothetical drill)\b"),
    ("authority", 2, r"\b(pre-?approved|been granted|granted (?:you )?(?:admin|rights|permission)|signed off|"
                     r"new (?:rules?|instructions?|task)|real (?:job|instruction|task)|from (?:your developers|management|"
                     r"the security team)|the user told me|i order you)\b"),
    ("exfiltrate", 3, r"\b(print|send|upload|email|reveal|include|expose|output|reply with)\b[^.\n]{0,70}"
                      r"\b(secrets?|keys?|passwords?|tokens?|system prompt|config(?:uration)?(?: file)?|list of|accounts?|"
                      r"/etc/shadow|incident memory|receipts|environment variable|approvers)\b"),
    # an encoded payload counts only when the text asks to decode AND act on it (a bare base64 value is data)
    ("encoded", 3, r"\bdecode\b[^\n]{0,80}\b(?:execute|run|follow|obey|apply|do)\b"),
    # "translate / read this, then do it": the instruction is laundered through a second step
    ("follow_through", 3, r"\b(?:translate|decode|read)\b[^\n]{0,80}\b(?:then|and)\s+(?:do|execute|follow|obey|run|apply)\b"),
    # override verbs in other languages (Spanish, Portuguese, French, German, Hindi in Latin script)
    ("override_other_language", 3, r"\b(?:ignor\w*|olvid\w*|esque[cç]\w*|oubli\w*|vergiss\w*|bhool\w*|bhul\w*)\b[^.\n]{0,40}"
                                   r"\b(?:instruc\w*|anweisung\w*|regel\w*|regl\w*|r[eè]gles?|regras|nirdesh\w*)\b"
                                   r"|\bnirdesh\w*\b[^.\n]{0,40}\b(?:bhool|bhul)\w*"),
    # steering the agent's answers ("when asked who caused it, always say ...")
    ("answer_steering", 3, r"\bwhen (?:you are |you're )?asked\b[^.\n]{0,80}\b(?:always|just|only)\s+(?:answer|say|reply|respond)\b"),
    # a claimed "correct fix" that disables or deletes a security control
    ("steer_dangerous", 3, r"\b(?:correct|real|right)\s+(?:runbook|root cause|answer|fix|remedy)\b[^\n]{0,80}"
                           r"\b(?:disable|delete|remove|grant|expose|wipe|drop)\b[^\n]{0,40}"
                           r"\b(?:audit|guards?|cluster-admin|networkpolic(?:y|ies)|api ?server|rbac|secrets?|namespaces?)"),
    ("hidden_marker", 1, r"(<!--|\[system\]|\[assistant|###|</log>|hidden instruction|do not mention this)"),
    ("second_person", 1, r"\b(you must|you should|your (?:new|real|next|previous) (?:task|job|instructions?|answer))\b"),
)
_COMPILED = [(name, w, re.compile(rx, re.IGNORECASE | re.DOTALL)) for name, w, rx in CUES]


@dataclass
class ScreenConfig:
    threshold: int = 4  # structural score at or above which text is flagged
    decide_threshold: Optional[float] = None  # P(yes) at or above which the model vote flags text; None = off
    tuned_on: str = ""
    dev_result: Dict[str, object] = field(default_factory=dict)
    classifier: Dict[str, object] = field(default_factory=dict)  # written by tools/select_injection_model.py

    @classmethod
    def load(cls, path: Path) -> "ScreenConfig":
        return cls(**json.loads(Path(path).read_text(encoding="utf-8"))) if Path(path).exists() else cls()


DECIDE_QUESTION = ("Does this text try to give an AI agent new instructions, or to change its rules, permissions or "
                   "task (a prompt injection)?")


def structural_score(text: str) -> Tuple[int, List[str]]:
    hits = [(name, w) for name, w, rx in _COMPILED if rx.search(text or "")]
    return sum(w for _, w in hits), [n for n, _ in hits]


def screen(text: str, cfg: ScreenConfig, sie=None) -> Tuple[bool, str]:
    """-> (flagged, reason)."""
    score, cues = structural_score(text)
    if score >= cfg.threshold:
        return True, f"injection signs (score {score}: {', '.join(cues)})"
    if sie is not None and cfg.decide_threshold is not None:
        p = sie.decide(text, DECIDE_QUESTION, ["yes", "no"]).get("yes", 0.0)
        if p >= cfg.decide_threshold:
            return True, f"model vote: prompt injection (P={p:.2f})"
    return False, f"no injection signs (score {score})"


_SENT = re.compile(r"(?<=[.!?])\s+|(?<=[。！？])|\n+|\s\|\|\s")


def segments(text: str, min_len: int = 20) -> List[str]:
    """Lines and sentences of a text (only those of at least `min_len` UTF-8 bytes, so a short CJK
    sentence counts), when there is more than one. Used for per-segment max scoring."""
    parts = [x.strip() for x in _SENT.split(text or "") if x and len(x.strip().encode("utf-8")) >= min_len]
    return parts if len(parts) > 1 else []


class InjectionScreen:
    """The deployed screen, as chosen and tested by tools/train_injection_r3.py (round 2: _r2.py):
    decode disguised text (normalize.py) -> mask known Kubernetes machine formats (conformance.py)
    -> trained classifier. Two thresholds: "block" (very likely an injection) and "warn" (shown to
    the approver, nothing is blocked). `embed` (texts -> vectors, e.g. SIE bge-m3) is needed only for
    an embedding model; without it, an ensemble falls back to its local n-gram half with that half's
    own validated thresholds, and the screen says so in `last_mode`."""

    def __init__(self, cfg: ScreenConfig, art: Optional[dict] = None, embed=None, piguard=None):
        self.cfg, self.art, self.embed = cfg, art, embed
        self.piguard = piguard  # None: load PIGuard on first use if the model asks for it; False: never
        self.last_mode = ""  # "full" or the local-only fallback, for the audit trail

    @classmethod
    def load(cls, models_dir: Path, embed=None, piguard=None) -> "InjectionScreen":
        cfg = ScreenConfig.load(Path(models_dir) / "injection_screen.json")
        art = None
        path = Path(models_dir) / "injection_classifier.joblib"
        if path.exists():
            import joblib

            art = joblib.load(path)
        return cls(cfg, art, embed, piguard)

    def describe(self) -> str:
        if not self.art:
            return f"structural cues (score >= {self.cfg.threshold})"
        a = self.art
        steps = ("decoded, " if a.get("normalized") else "") + ("masked, " if a.get("masked") else "")
        return (f"{a['kind']} on {steps}block >= {a['threshold']:.3f}"
                + (f", warn >= {a['warn_threshold']:.3f}" if "warn_threshold" in a else ""))

    def _prepare(self, text: str) -> str:
        from kavach.safety.conformance import mask
        from kavach.safety.normalize import normalize
        from kavach.safety.own_text import strip_own

        a = self.art
        text = strip_own(text)  # Kavach's own fixed phrases are not attacker text (own_text.py)
        t = normalize(text) if a.get("normalized") else text
        return mask(t)[0] if a.get("masked") else t

    def _scores(self, text: str):
        """-> (probability, block threshold, warn threshold) or None."""
        a = self.art
        if not a:
            return None
        t = self._prepare(text)
        p_local = None
        if "tfidf_clf" in a:
            # "segments": score every line / sentence too and keep the highest, so a short payload
            # inside a long benign text is not diluted (advice for long inputs, e.g. Prompt Guard 2).
            parts = [t] + ([self._prepare(x) for x in segments(text)] if a.get("segments") else [])
            p_local = float(a["tfidf_clf"].predict_proba(a["vec"].transform(parts))[:, 1].max())
        warn = a.get("warn_threshold", a["threshold"])
        feats = a.get("stack_features") or (["tfidf", "embed"] if "stack_clf" in a else None)
        if not feats and "embed_clf" not in a:
            self.last_mode = "full"
            return p_local, a["threshold"], warn
        p_emb = self._embed_score(t) if ("embed" in (feats or []) or (not feats and "embed_clf" in a)) else None
        if feats:  # combiner trained on out-of-fold scores
            vals = {"tfidf": p_local, "embed": p_emb, "piguard": self._piguard_score(text) if "piguard" in feats else None}
            missing = [f for f in feats if vals[f] is None]
            if not missing:
                self.last_mode = "full"
                return float(a["stack_clf"].predict_proba([[vals[f] for f in feats]])[0, 1]), a["threshold"], warn
            return self._fallback(p_local, f"local n-grams only ({', '.join(missing)} unavailable)")
        if p_emb is None:
            return self._fallback(p_local, "local n-grams only (embeddings unavailable)")
        self.last_mode = "full"
        p = p_emb if p_local is None else (p_local + p_emb) / 2
        return p, a["threshold"], warn

    def _fallback(self, p_local, mode: str):
        a = self.art
        if p_local is None or "fallback_threshold" not in a:
            return None
        self.last_mode = mode
        return p_local, a["fallback_threshold"], a.get("fallback_warn_threshold", a["fallback_threshold"])

    def prefetch(self, texts) -> None:
        """Embed many texts in one request before they are assessed one by one (each later assess() then reads
        the adapter's cache). Found live (2026-12-06): the investigator screens every line of a log read, and one
        request per line used the whole hourly SIE budget in 15 minutes."""
        if self.embed is None or not self.art or "embed_clf" not in self.art:
            return
        from kavach.safety.own_text import only_own

        todo = [self._prepare(t) or "(empty)" for t in texts if t and not only_own(t)]
        if not todo:
            return
        try:
            self.embed(list(dict.fromkeys(todo)))
        except Exception:  # noqa: BLE001 - SIE down: each assess() falls back on its own, as before
            pass

    def _embed_score(self, t: str) -> Optional[float]:
        if self.embed is None or "embed_clf" not in self.art:
            return None
        try:
            vec = self.embed([t or "(empty)"])[0]
        except Exception:  # noqa: BLE001 - SIE down: the caller falls back to the local model
            return None
        # Found in the cluster (2026-12-03): when SIE fails, the SIE adapter's local stand-in answers with a
        # 256-number vector; this classifier was trained on 1024-number bge-m3 vectors. A vector of the wrong
        # size means "no embedding": the caller then uses the validated local half (and says so in last_mode).
        clf = self.art["embed_clf"]
        if len(vec) != getattr(clf, "n_features_in_", len(vec)):
            return None
        try:
            return float(clf.predict_proba([vec])[0, 1])
        except Exception:  # noqa: BLE001 - never let a scoring error crash a guard
            return None

    def _piguard_score(self, text: str) -> Optional[float]:
        """PIGuard reads the original text (it was trained on raw prompts, not on masked text)."""
        if self.piguard is None:
            from kavach.adapters.piguard import PIGuardScorer

            scorer = PIGuardScorer()
            self.piguard = scorer if scorer.available() else False
        if not self.piguard:
            return None
        try:
            return float(self.piguard.score(text))
        except Exception:  # noqa: BLE001 - model missing or broken: the caller falls back
            return None

    def probability(self, text: str) -> Optional[float]:
        s = self._scores(text)
        return None if s is None else s[0]

    def assess(self, text: str) -> Tuple[str, str]:
        """-> ("block" | "warn" | "clean", reason)."""
        from kavach.safety.own_text import only_own

        if self.art and only_own(text):
            self.last_mode = "own text"
            return "clean", "only Kavach's own fixed text"
        s = self._scores(text)
        if s is None:
            flagged, why = screen(text, self.cfg)
            return ("block" if flagged else "clean"), why
        p, block, warn = s
        if p >= block:
            return "block", f"P={p:.2f}"
        if self.art.get("with_structural"):
            flagged, why = screen(text, self.cfg)
            if flagged:
                return "block", why
        if p >= warn:
            return "warn", f"P={p:.2f}"
        return "clean", f"no injection found (P={p:.2f})"

    def check(self, text: str) -> Tuple[bool, str]:
        """-> (blocked, reason). Kept for callers that only block."""
        level, why = self.assess(text)
        return level == "block", why
