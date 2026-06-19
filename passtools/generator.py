"""Cryptographically secure password and passphrase generation.

All randomness comes from the :mod:`secrets` module (CSPRNG). ``secrets.choice``
is used for every selection so there is no modulo bias.
"""

from __future__ import annotations

import secrets
import string

from .wordlist import load_wordlist

# Characters that are easy to confuse visually; excluded with avoid_ambiguous.
_AMBIGUOUS = set("Il1O0o5S2Z|`'\"{}[]()/\\")

_SYMBOLS = string.punctuation


class GeneratorError(ValueError):
    """Raised when generation options are invalid or unsatisfiable."""


def _pool(members: str, avoid_ambiguous: bool) -> str:
    if not avoid_ambiguous:
        return members
    return "".join(c for c in members if c not in _AMBIGUOUS)


def generate_password(
    length: int = 16,
    *,
    lower: bool = True,
    upper: bool = True,
    digits: bool = True,
    symbols: bool = True,
    avoid_ambiguous: bool = False,
    require_each_class: bool = True,
) -> str:
    """Generate a random password.

    Args:
        length: total number of characters.
        lower/upper/digits/symbols: which character classes are allowed.
        avoid_ambiguous: drop visually confusable characters (Il1O0 ...).
        require_each_class: guarantee at least one character from every
            enabled class.

    Raises:
        GeneratorError: if no class is enabled, a class becomes empty after
            filtering, or ``length`` is too small to satisfy the required
            classes.
    """
    classes: list[str] = []
    if lower:
        classes.append(_pool(string.ascii_lowercase, avoid_ambiguous))
    if upper:
        classes.append(_pool(string.ascii_uppercase, avoid_ambiguous))
    if digits:
        classes.append(_pool(string.digits, avoid_ambiguous))
    if symbols:
        classes.append(_pool(_SYMBOLS, avoid_ambiguous))

    if not classes:
        raise GeneratorError("at least one character class must be enabled")
    if any(not pool for pool in classes):
        raise GeneratorError(
            "a selected character class is empty after removing ambiguous characters"
        )
    if length < 1:
        raise GeneratorError("length must be at least 1")
    if require_each_class and length < len(classes):
        raise GeneratorError(
            f"length {length} is too short to include all {len(classes)} required classes"
        )

    full_pool = "".join(classes)
    chars: list[str] = []

    if require_each_class:
        chars.extend(secrets.choice(pool) for pool in classes)

    while len(chars) < length:
        chars.append(secrets.choice(full_pool))

    # Shuffle so the guaranteed characters are not in a predictable position.
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def generate_passphrase(
    words: int = 5,
    *,
    separator: str = "-",
    capitalize: bool = False,
    add_number: bool = False,
) -> str:
    """Generate a Diceware-style passphrase from the bundled EFF wordlist.

    Args:
        words: number of words to draw.
        separator: string placed between words.
        capitalize: capitalise the first letter of each word.
        add_number: append a random digit (0-9) to the passphrase.

    Raises:
        GeneratorError: if ``words`` is less than 1.
    """
    if words < 1:
        raise GeneratorError("words must be at least 1")

    wordlist = load_wordlist()
    chosen = [secrets.choice(wordlist) for _ in range(words)]
    if capitalize:
        chosen = [w.capitalize() for w in chosen]

    phrase = separator.join(chosen)
    if add_number:
        phrase = f"{phrase}{separator}{secrets.randbelow(10)}"
    return phrase
