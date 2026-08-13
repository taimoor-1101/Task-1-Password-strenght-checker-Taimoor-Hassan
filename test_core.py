"""
Unit tests for password_checker.core.

Run with:  pytest -v
"""

import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

from password_checker.core import (
    Strength,
    analyze_password,
    is_common_password,
    pool_entropy_bits,
    shannon_entropy_bits,
)


class TestEntropy:
    def test_empty_password_has_zero_entropy(self):
        assert pool_entropy_bits("") == 0.0
        assert shannon_entropy_bits("") == 0.0

    def test_pool_entropy_grows_with_length(self):
        assert pool_entropy_bits("aaaaaaaaaaaa") > pool_entropy_bits("aaaa")

    def test_pool_entropy_grows_with_character_classes(self):
        lower_only = pool_entropy_bits("abcdefgh")
        mixed = pool_entropy_bits("aB3!efgh")
        assert mixed > lower_only

    def test_shannon_entropy_is_zero_for_repeated_char(self):
        assert shannon_entropy_bits("aaaaaaaa") == 0.0

    def test_shannon_entropy_positive_for_varied_password(self):
        assert shannon_entropy_bits("aB3!xZ9$") > 0

    def test_known_entropy_value_all_lowercase(self):
        # 4 lowercase chars: pool=26, entropy = 4 * log2(26)
        expected = 4 * math.log2(26)
        assert pool_entropy_bits("abcd") == pytest.approx(expected)


class TestCommonPasswordList:
    @pytest.mark.parametrize("pw", ["123456", "password", "QWERTY", "Password1"])
    def test_known_common_passwords_are_flagged(self, pw):
        assert is_common_password(pw) is True

    def test_case_insensitive_match(self):
        assert is_common_password("PaSsWoRd") is True

    def test_uncommon_password_not_flagged(self):
        assert is_common_password("Xk9$mQ2!vLp7&Zc4") is False


class TestStructuralDetection:
    def test_flags_keyboard_walk(self):
        result = analyze_password("qwerty123")
        assert result.has_keyboard_walk is True

    def test_flags_sequential_chars(self):
        result = analyze_password("Xy9abcd!!")
        assert result.has_sequential_chars is True

    def test_flags_repeated_run(self):
        result = analyze_password("Xy9aaaa!!")
        assert result.has_repeated_run is True

    def test_flags_date_like_password(self):
        result = analyze_password("James1998")
        assert result.looks_like_date is True

    def test_clean_password_has_no_structural_flags(self):
        result = analyze_password("Tr@ilheadFox92Kite")
        assert result.has_keyboard_walk is False
        assert result.has_sequential_chars is False
        assert result.has_repeated_run is False


class TestScoringAndStrengthLabels:
    def test_empty_password_is_very_weak(self):
        result = analyze_password("")
        assert result.strength == Strength.VERY_WEAK
        assert result.score == 0

    def test_short_simple_password_is_weak_or_worse(self):
        result = analyze_password("abc123")
        assert result.strength in (Strength.VERY_WEAK, Strength.WEAK)

    def test_common_password_scores_low_despite_length(self):
        # "password123" is long-ish and mixed-case-adjacent but is a
        # well-known weak password -- the blocklist should dominate.
        result = analyze_password("password123")
        assert result.is_common is False or result.score <= 30
        # Explicitly verify the override path with a listed password:
        listed = analyze_password("Password1")
        assert listed.is_common is True
        assert listed.score <= 30

    def test_long_random_mixed_password_is_strong(self):
        result = analyze_password("Qz7#kM2$pL9!vRx4")
        assert result.strength in (Strength.STRONG, Strength.VERY_STRONG)
        assert result.score >= 60

    def test_score_is_always_within_bounds(self):
        for pw in ["", "a", "a" * 50, "!!!!!!!!", "Qz7#kM2$pL9!vRx4qwerty"]:
            result = analyze_password(pw)
            assert 0 <= result.score <= 100

    def test_feedback_is_never_empty(self):
        for pw in ["", "Qz7#kM2$pL9!vRx4", "123456"]:
            assert len(analyze_password(pw).feedback) > 0


class TestCharacterClassDetection:
    def test_detects_all_classes(self):
        result = analyze_password("Ab1!")
        assert result.has_lower and result.has_upper and result.has_digit and result.has_symbol

    def test_detects_missing_classes(self):
        result = analyze_password("abcdefgh")
        assert result.has_lower is True
        assert result.has_upper is False
        assert result.has_digit is False
        assert result.has_symbol is False


class TestUnicodeHandling:
    def test_unicode_password_does_not_crash(self):
        result = analyze_password("пароль密码🔒")
        assert result.password_length > 0
        assert result.pool_entropy_bits > 0

    def test_unicode_boosts_entropy_pool(self):
        ascii_result = analyze_password("password")
        unicode_result = analyze_password("passw🔒rd")
        assert unicode_result.pool_entropy_bits > ascii_result.pool_entropy_bits
