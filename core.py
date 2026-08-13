"""
core.py
-------
Core analysis engine for the Password Strength Checker.

Design notes
------------
This module intentionally separates *pure logic* (this file) from
*I/O* (cli.py). Every function here is deterministic and side-effect
free, which makes it trivial to unit test and safe to import into
other tools (a web backend, a CI gate, etc.) without dragging along
argument parsing or terminal prompts.

The scoring model combines three independent signals rather than a
single one, because any single check is trivially gameable:

1. Composition entropy   -> how large is the theoretical search space?
2. Structural weaknesses -> repeats, sequences, keyboard walks
3. Known-compromised list -> is this a password attackers already try
                              first, regardless of how "complex" it looks?

A password can have high raw entropy (`P@ssw0rd123!`) and still be
weak in practice because it's a known, commonly-used pattern. Relying
on composition rules alone (the naive "1 upper + 1 digit + 1 symbol"
approach most tutorials teach) misses this, which is why the common-
password check is weighted heavily even when the character-class
checks all pass.
"""

from __future__ import annotations

import hashlib
import math
import os
import re
import unicodedata
from dataclasses import dataclass, field
from enum import Enum
from functools import lru_cache
from typing import Optional


# --------------------------------------------------------------------------- #
# Character pool detection (used for entropy estimation)
# --------------------------------------------------------------------------- #

_LOWER = 26
_UPPER = 26
_DIGITS = 10
_SYMBOLS = 33  # printable ASCII punctuation, e.g. !@#$%^&*()-_=+[]{};:'",.<>/?\|`~
_ASCII_POOL = _LOWER + _UPPER + _DIGITS + _SYMBOLS  # 95, standard ASCII printable
_UNICODE_BONUS_POOL = 1_000  # conservative estimate once non-ASCII chars appear


def _character_pool_size(password: str) -> int:
    """
    Estimate the size of the character space an attacker must search,
    based on which *classes* of character appear in the password.

    This is deliberately conservative: we size the pool by which
    categories are present, not by counting every Unicode code point
    an attacker would need to consider (that number is effectively
    unbounded and not a useful practical estimate).
    """
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(not c.isalnum() and not c.isspace() and ord(c) < 128 for c in password)
    has_non_ascii = any(ord(c) >= 128 for c in password)
    has_space = any(c.isspace() for c in password)

    pool = 0
    pool += _LOWER if has_lower else 0
    pool += _UPPER if has_upper else 0
    pool += _DIGITS if has_digit else 0
    pool += _SYMBOLS if has_symbol else 0
    pool += 1 if has_space else 0

    if has_non_ascii:
        pool += _UNICODE_BONUS_POOL

    return max(pool, 1)


def shannon_entropy_bits(password: str) -> float:
    """
    True Shannon entropy of the password's own character distribution,
    in bits. This measures how *predictable* the password is from its
    own symbol frequencies -- e.g. 'aaaaaaaa' has near-zero Shannon
    entropy even though it is 8 characters long.

    This is a complementary signal to `pool_entropy_bits`, which
    instead measures the theoretical brute-force search space.
    """
    if not password:
        return 0.0
    freq: dict[str, int] = {}
    for ch in password:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(password)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy * length


def pool_entropy_bits(password: str) -> float:
    """
    Brute-force search-space entropy: log2(pool_size ** length).
    This answers "how many guesses would an offline brute-force
    attacker need in the worst case?" assuming they know the
    character classes in use but not the password itself.
    """
    if not password:
        return 0.0
    pool = _character_pool_size(password)
    return len(password) * math.log2(pool)


# --------------------------------------------------------------------------- #
# Structural weakness detection
# --------------------------------------------------------------------------- #

_KEYBOARD_ROWS = [
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
]


def _has_keyboard_walk(password: str, min_run: int = 4) -> bool:
    """Detect runs like 'qwerty', 'asdfgh', '1234567' (forward or reverse)."""
    lower = password.lower()
    for row in _KEYBOARD_ROWS:
        for direction in (row, row[::-1]):
            for i in range(len(direction) - min_run + 1):
                if direction[i : i + min_run] in lower:
                    return True
    return False


def _has_sequential_chars(password: str, min_run: int = 4) -> bool:
    """Detect ascending/descending runs like 'abcd' or '4321'."""
    if len(password) < min_run:
        return False
    ascending = descending = 1
    for i in range(1, len(password)):
        prev, curr = ord(password[i - 1]), ord(password[i])
        ascending = ascending + 1 if curr - prev == 1 else 1
        descending = descending + 1 if prev - curr == 1 else 1
        if ascending >= min_run or descending >= min_run:
            return True
    return False


def _has_repeated_run(password: str, min_run: int = 3) -> bool:
    """Detect runs like 'aaa' or '111'."""
    run = 1
    for i in range(1, len(password)):
        run = run + 1 if password[i] == password[i - 1] else 1
        if run >= min_run:
            return True
    return False


def _looks_like_date_or_year(password: str) -> bool:
    """Flag passwords built almost entirely around a year (weak, guessable)."""
    return bool(re.fullmatch(r".*(19|20)\d{2}.*", password)) and len(password) <= 10


# --------------------------------------------------------------------------- #
# Common / breached password list
# --------------------------------------------------------------------------- #

_DEFAULT_WORDLIST_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "common_passwords.txt"
)


@lru_cache(maxsize=1)
def _load_common_passwords(path: str = _DEFAULT_WORDLIST_PATH) -> frozenset[str]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return frozenset(line.strip().lower() for line in fh if line.strip())
    except FileNotFoundError:
        return frozenset()


def is_common_password(password: str, wordlist_path: str = _DEFAULT_WORDLIST_PATH) -> bool:
    """
    Check the password (case-insensitively) against a small curated
    list of the most frequently used / breached passwords.

    Note: this bundled list is illustrative (a few dozen classics like
    '123456', 'qwerty', 'password1') and is NOT a substitute for a real
    breach corpus. For production use, see `pwned.check_pwned_password`,
    which queries the Have I Been Pwned Pwned Passwords API using
    k-anonymity so the real password is never transmitted.
    """
    return password.lower() in _load_common_passwords(wordlist_path)


# --------------------------------------------------------------------------- #
# Public API: analysis result + scoring
# --------------------------------------------------------------------------- #

class Strength(str, Enum):
    VERY_WEAK = "very weak"
    WEAK = "weak"
    MEDIUM = "medium"
    STRONG = "strong"
    VERY_STRONG = "very strong"


@dataclass
class PasswordAnalysis:
    password_length: int
    has_lower: bool
    has_upper: bool
    has_digit: bool
    has_symbol: bool
    pool_entropy_bits: float
    shannon_entropy_bits: float
    is_common: bool
    has_keyboard_walk: bool
    has_sequential_chars: bool
    has_repeated_run: bool
    looks_like_date: bool
    score: int  # 0-100
    strength: Strength
    feedback: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        d = self.__dict__.copy()
        d["strength"] = self.strength.value
        return d


def analyze_password(password: str, wordlist_path: str = _DEFAULT_WORDLIST_PATH) -> PasswordAnalysis:
    """
    Run the full analysis pipeline on a single password and return a
    structured result. This is the single entry point the CLI (and any
    future frontend) should call.
    """
    password = unicodedata.normalize("NFC", password)

    length = len(password)
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(not c.isalnum() and not c.isspace() for c in password)

    pool_bits = pool_entropy_bits(password)
    shannon_bits = shannon_entropy_bits(password)
    common = is_common_password(password, wordlist_path)
    kb_walk = _has_keyboard_walk(password)
    sequential = _has_sequential_chars(password)
    repeated = _has_repeated_run(password)
    date_like = _looks_like_date_or_year(password)

    score, strength, feedback = _score(
        length=length,
        has_lower=has_lower,
        has_upper=has_upper,
        has_digit=has_digit,
        has_symbol=has_symbol,
        pool_bits=pool_bits,
        common=common,
        kb_walk=kb_walk,
        sequential=sequential,
        repeated=repeated,
        date_like=date_like,
    )

    return PasswordAnalysis(
        password_length=length,
        has_lower=has_lower,
        has_upper=has_upper,
        has_digit=has_digit,
        has_symbol=has_symbol,
        pool_entropy_bits=round(pool_bits, 2),
        shannon_entropy_bits=round(shannon_bits, 2),
        is_common=common,
        has_keyboard_walk=kb_walk,
        has_sequential_chars=sequential,
        has_repeated_run=repeated,
        looks_like_date=date_like,
        score=score,
        strength=strength,
        feedback=feedback,
    )


def _score(
    *,
    length: int,
    has_lower: bool,
    has_upper: bool,
    has_digit: bool,
    has_symbol: bool,
    pool_bits: float,
    common: bool,
    kb_walk: bool,
    sequential: bool,
    repeated: bool,
    date_like: bool,
) -> tuple[int, Strength, list[str]]:
    feedback: list[str] = []

    if length == 0:
        return 0, Strength.VERY_WEAK, ["Password is empty."]

    # Base score from entropy: 0 bits -> 0, ~100 bits -> 100 (capped).
    score = min(100, round((pool_bits / 100) * 100))

    if length < 8:
        score = min(score, 20)
        feedback.append("Too short: use at least 8 characters (12+ recommended).")
    elif length < 12:
        feedback.append("Consider 12+ characters for stronger long-term protection.")

    class_count = sum([has_lower, has_upper, has_digit, has_symbol])
    if class_count <= 1:
        score = min(score, 15)
        feedback.append("Mix lowercase, uppercase, numbers, and symbols.")
    elif class_count == 2:
        score -= 10
        feedback.append("Add another character type (symbol or number) for a real boost.")

    if kb_walk:
        score -= 25
        feedback.append("Avoid keyboard patterns like 'qwerty' or '12345'.")
    if sequential:
        score -= 20
        feedback.append("Avoid sequential characters like 'abcd' or '4321'.")
    if repeated:
        score -= 15
        feedback.append("Avoid repeating the same character multiple times in a row.")
    if date_like:
        score -= 10
        feedback.append("Avoid basing your password mainly on a year or date.")

    # Known-weak password overrides everything else: this is the single
    # strongest real-world signal. A password on this list is the first
    # thing credential-stuffing tools try, regardless of composition.
    if common:
        score = min(score, 10)
        feedback.append("This password appears on a list of extremely common passwords.")

    score = max(0, min(100, score))

    if score >= 80:
        strength = Strength.VERY_STRONG
    elif score >= 60:
        strength = Strength.STRONG
    elif score >= 40:
        strength = Strength.MEDIUM
    elif score >= 20:
        strength = Strength.WEAK
    else:
        strength = Strength.VERY_WEAK

    if not feedback:
        feedback.append("Looks solid. No obvious weaknesses detected.")

    return score, strength, feedback


# --------------------------------------------------------------------------- #
# Optional: safe hashing helper (used by pwned.py, exposed here for reuse)
# --------------------------------------------------------------------------- #

def sha1_hex(password: str) -> str:
    """SHA-1 hex digest, uppercase -- the format the HIBP API expects."""
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
