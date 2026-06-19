"""Loader for the bundled passphrase wordlist.

Ships the EFF "large" wordlist (7776 words, the standard Diceware list). The
list is read once and cached for the lifetime of the process.
"""

from __future__ import annotations

from functools import lru_cache
from importlib import resources

_DATA_PACKAGE = "passtools.data"
_WORDLIST_FILE = "eff_wordlist.txt"


@lru_cache(maxsize=1)
def load_wordlist() -> tuple[str, ...]:
    """Return the passphrase wordlist as an immutable tuple of words."""
    text = (
        resources.files(_DATA_PACKAGE)
        .joinpath(_WORDLIST_FILE)
        .read_text(encoding="utf-8")
    )
    words = tuple(line.strip() for line in text.splitlines() if line.strip())
    if not words:
        raise RuntimeError("passphrase wordlist is empty")
    return words
