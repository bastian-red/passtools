import math

import pytest

from passtools.analyzer import analyze


def test_empty_password_rejected():
    with pytest.raises(ValueError):
        analyze("")


def test_charset_entropy_lowercase_only():
    result = analyze("abcdef")
    # 6 lowercase letters -> charset 26, entropy 6*log2(26)
    assert result.charset_size == 26
    assert result.entropy_bits == pytest.approx(6 * math.log2(26))


def test_charset_size_mixed_classes():
    result = analyze("Ab1!Ab1!")
    # lower + upper + digits + symbols = 26+26+10+len(punctuation)
    import string

    assert result.charset_size == 26 + 26 + 10 + len(string.punctuation)


def test_weak_password_low_score_and_patterns():
    result = analyze("password")
    assert result.zxcvbn_score <= 1
    assert result.verdict in {"Very weak", "Weak"}
    # zxcvbn should flag it as a dictionary word
    assert any("dictionary" in p for p in result.patterns)


def test_strong_passphrase_high_score():
    result = analyze("9xQ!vraB7#mLpZ2w")
    assert result.zxcvbn_score >= 3
    assert result.entropy_bits > 80


def test_pwned_property_states():
    result = analyze("whatever123")
    assert result.pwned is None  # not checked yet
    result.pwned_count = 0
    assert result.pwned is False
    result.pwned_count = 42
    assert result.pwned is True


def test_to_dict_is_serialisable():
    import json

    result = analyze("Tr0ub4dour&3")
    payload = result.to_dict()
    json.dumps(payload)  # must not raise
    assert set(payload) >= {
        "length",
        "entropy_bits",
        "zxcvbn_score",
        "verdict",
        "patterns",
        "pwned_count",
    }
