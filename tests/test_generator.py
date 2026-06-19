import string

import pytest

from passtools.generator import (
    GeneratorError,
    generate_passphrase,
    generate_password,
)


def test_default_length():
    assert len(generate_password()) == 16


def test_custom_length():
    assert len(generate_password(length=40)) == 40


def test_require_each_class_guarantees_all_classes():
    for _ in range(50):
        pw = generate_password(length=8)
        assert any(c in string.ascii_lowercase for c in pw)
        assert any(c in string.ascii_uppercase for c in pw)
        assert any(c in string.digits for c in pw)
        assert any(c in string.punctuation for c in pw)


def test_class_exclusivity():
    for _ in range(20):
        pw = generate_password(length=20, symbols=False, upper=False)
        assert all(c in string.ascii_lowercase + string.digits for c in pw)


def test_avoid_ambiguous_excludes_lookalikes():
    pw = generate_password(length=200, avoid_ambiguous=True)
    for ch in "Il1O0o":
        assert ch not in pw


def test_no_class_enabled_raises():
    with pytest.raises(GeneratorError):
        generate_password(lower=False, upper=False, digits=False, symbols=False)


def test_length_too_short_for_required_classes():
    with pytest.raises(GeneratorError):
        generate_password(length=2)  # 4 required classes


def test_length_zero_raises():
    with pytest.raises(GeneratorError):
        generate_password(length=0)


def test_passphrase_word_count_and_separator():
    phrase = generate_passphrase(words=4, separator="_")
    assert phrase.count("_") == 3
    assert len(phrase.split("_")) == 4


def test_passphrase_capitalize():
    phrase = generate_passphrase(words=3, capitalize=True)
    for word in phrase.split("-"):
        assert word[0].isupper()


def test_passphrase_add_number():
    phrase = generate_passphrase(words=3, add_number=True)
    assert phrase.split("-")[-1].isdigit()


def test_passphrase_invalid_words():
    with pytest.raises(GeneratorError):
        generate_passphrase(words=0)


def test_passphrase_randomness():
    # Extremely unlikely to collide across the 7776-word list.
    assert generate_passphrase(words=6) != generate_passphrase(words=6)
