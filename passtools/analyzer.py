"""Password strength analysis.

Combines a transparent character-set entropy estimate with the research-backed
``zxcvbn`` estimator (which also performs pattern detection: dictionary words,
sequences, repeats, dates, keyboard walks and l33t substitutions).

This module is intentionally pure and offline: breach data from Have I Been
Pwned is attached by the caller (CLI / web) onto :attr:`AnalysisResult.pwned_count`
so analysis stays deterministic and unit-testable without a network.
"""

from __future__ import annotations

import math
import string
from dataclasses import dataclass, field
from typing import Optional

from zxcvbn import zxcvbn

# Character class sizes used for the charset entropy model.
_LOWER = set(string.ascii_lowercase)
_UPPER = set(string.ascii_uppercase)
_DIGITS = set(string.digits)
# Printable ASCII symbols (everything printable that is not alnum or whitespace).
_SYMBOLS = set(string.punctuation)

_CLASS_SIZES = (
    (_LOWER, 26),
    (_UPPER, 26),
    (_DIGITS, 10),
    (_SYMBOLS, len(string.punctuation)),
)

# zxcvbn score (0-4) -> human verdict.
_VERDICTS = {
    0: "Very weak",
    1: "Weak",
    2: "Fair",
    3: "Strong",
    4: "Very strong",
}


@dataclass
class AnalysisResult:
    """Outcome of analysing a single password."""

    length: int
    charset_size: int
    entropy_bits: float
    zxcvbn_score: int
    guesses_log10: float
    crack_time_display: str
    verdict: str
    patterns: list[str] = field(default_factory=list)
    warning: str = ""
    suggestions: list[str] = field(default_factory=list)
    # Attached by the caller after a HIBP lookup. ``None`` means "not checked".
    pwned_count: Optional[int] = None

    @property
    def pwned(self) -> Optional[bool]:
        """True/False when a breach check ran, ``None`` when it did not."""
        if self.pwned_count is None:
            return None
        return self.pwned_count > 0

    def to_dict(self) -> dict:
        """JSON-serialisable view (used by the web API)."""
        return {
            "length": self.length,
            "charset_size": self.charset_size,
            "entropy_bits": round(self.entropy_bits, 2),
            "zxcvbn_score": self.zxcvbn_score,
            "guesses_log10": round(self.guesses_log10, 2),
            "crack_time_display": self.crack_time_display,
            "verdict": self.verdict,
            "patterns": self.patterns,
            "warning": self.warning,
            "suggestions": self.suggestions,
            "pwned_count": self.pwned_count,
            "pwned": self.pwned,
        }


def _charset_size(password: str) -> int:
    """Size of the alphabet implied by the character classes present."""
    chars = set(password)
    size = 0
    for members, weight in _CLASS_SIZES:
        if chars & members:
            size += weight
    # Account for any characters outside the standard classes (e.g. unicode).
    other = chars - _LOWER - _UPPER - _DIGITS - _SYMBOLS
    size += len(other)
    return size


def _charset_entropy(password: str) -> tuple[int, float]:
    """Return ``(charset_size, entropy_bits)`` for the naive uniform model."""
    size = _charset_size(password)
    if size <= 1 or not password:
        return size, 0.0
    bits = len(password) * math.log2(size)
    return size, bits


def _describe_patterns(sequence: list[dict]) -> list[str]:
    """Turn zxcvbn's match sequence into short human-readable pattern labels."""
    labels = []
    for match in sequence:
        pattern = match.get("pattern", "unknown")
        token = match.get("token", "")
        if pattern == "dictionary":
            name = match.get("dictionary_name", "dictionary")
            labels.append(f"dictionary word ({name}): {token!r}")
        elif pattern == "spatial":
            labels.append(f"keyboard pattern: {token!r}")
        elif pattern == "repeat":
            labels.append(f"repeated characters: {token!r}")
        elif pattern == "sequence":
            labels.append(f"sequence: {token!r}")
        elif pattern == "date":
            labels.append(f"date: {token!r}")
        elif pattern == "regex":
            labels.append(f"predictable pattern: {token!r}")
        elif pattern == "bruteforce":
            # Not informative on its own; skip.
            continue
        else:
            labels.append(f"{pattern}: {token!r}")
    return labels


def analyze(password: str) -> AnalysisResult:
    """Analyse ``password`` and return an :class:`AnalysisResult`.

    Raises:
        ValueError: if ``password`` is empty.
    """
    if not password:
        raise ValueError("password must not be empty")

    charset_size, entropy_bits = _charset_entropy(password)

    z = zxcvbn(password)
    score = int(z["score"])
    feedback = z.get("feedback", {}) or {}

    return AnalysisResult(
        length=len(password),
        charset_size=charset_size,
        entropy_bits=entropy_bits,
        zxcvbn_score=score,
        guesses_log10=float(z["guesses_log10"]),
        crack_time_display=z["crack_times_display"]["offline_slow_hashing_1e4_per_second"],
        verdict=_VERDICTS.get(score, "Unknown"),
        patterns=_describe_patterns(z.get("sequence", [])),
        warning=feedback.get("warning", "") or "",
        suggestions=list(feedback.get("suggestions", []) or []),
    )
