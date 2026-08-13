"""
cli.py
------
Command-line interface for the Password Strength Checker.

Exit codes are meaningful on purpose: this tool is designed to be
usable as a CI/pre-commit gate (e.g. rejecting weak default passwords
in infra templates), not just a human-facing toy.

    0  -> strength is 'strong' or 'very strong' (or --json/info mode)
    1  -> strength is 'medium'
    2  -> strength is 'weak' or 'very weak'
    64 -> usage error (bad arguments)
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from typing import Iterable

from .core import PasswordAnalysis, Strength, analyze_password
from .pwned import check_pwned_password

_EXIT_BY_STRENGTH = {
    Strength.VERY_STRONG: 0,
    Strength.STRONG: 0,
    Strength.MEDIUM: 1,
    Strength.WEAK: 2,
    Strength.VERY_WEAK: 2,
}

_STRENGTH_COLOR = {
    Strength.VERY_STRONG: "\033[92m",  # bright green
    Strength.STRONG: "\033[32m",       # green
    Strength.MEDIUM: "\033[33m",       # yellow
    Strength.WEAK: "\033[31m",         # red
    Strength.VERY_WEAK: "\033[91m",    # bright red
}
_RESET = "\033[0m"


def _color(text: str, strength: Strength, use_color: bool) -> str:
    if not use_color:
        return text
    return f"{_STRENGTH_COLOR[strength]}{text}{_RESET}"


def _bar(score: int, width: int = 30) -> str:
    filled = round((score / 100) * width)
    return "█" * filled + "░" * (width - filled)


def _print_human(password_label: str, analysis: PasswordAnalysis, use_color: bool, pwned=None) -> None:
    strength_text = _color(analysis.strength.value.upper(), analysis.strength, use_color)
    print(f"\n{password_label}")
    print(f"  Strength : {strength_text}  ({analysis.score}/100)")
    print(f"  [{_bar(analysis.score)}]")
    print(f"  Length          : {analysis.password_length}")
    print(
        "  Character types : "
        + ", ".join(
            name
            for name, present in [
                ("lowercase", analysis.has_lower),
                ("uppercase", analysis.has_upper),
                ("digits", analysis.has_digit),
                ("symbols", analysis.has_symbol),
            ]
            if present
        )
        or "  Character types : none"
    )
    print(f"  Brute-force entropy : {analysis.pool_entropy_bits} bits (search-space estimate)")
    print(f"  Shannon entropy     : {analysis.shannon_entropy_bits} bits (self-predictability)")
    if analysis.is_common:
        print("  ⚠  Found on common/breached password list")
    if analysis.has_keyboard_walk:
        print("  ⚠  Contains a keyboard-walk pattern (e.g. 'qwerty')")
    if analysis.has_sequential_chars:
        print("  ⚠  Contains a sequential run (e.g. 'abcd', '4321')")
    if analysis.has_repeated_run:
        print("  ⚠  Contains a repeated-character run (e.g. 'aaa')")
    if pwned is not None:
        if not pwned.checked:
            print(f"  ℹ  Pwned Passwords check skipped: {pwned.error}")
        elif pwned.is_pwned:
            print(f"  ⚠  Seen in known breaches {pwned.times_seen:,} times (Have I Been Pwned)")
        else:
            print("  ✓  Not found in Have I Been Pwned's breach corpus")
    print("  Feedback:")
    for line in analysis.feedback:
        print(f"    - {line}")


def _worst_exit_code(codes: Iterable[int]) -> int:
    codes = list(codes)
    return max(codes) if codes else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="password-checker",
        description="Analyze password strength using entropy, structural, and breach-list checks.",
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument("password", nargs="?", help="Password to check (omit for interactive prompt).")
    source.add_argument("-f", "--file", help="Path to a file with one password per line (batch mode).")
    parser.add_argument(
        "--check-pwned",
        action="store_true",
        help="Also check against the Have I Been Pwned breach corpus via k-anonymity (network required).",
    )
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON instead of text.")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors in text output.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    use_color = sys.stdout.isatty() and not args.no_color

    def analyze_one(password: str, label: str) -> tuple[PasswordAnalysis, object | None, int]:
        analysis = analyze_password(password)
        pwned = check_pwned_password(password) if args.check_pwned else None
        if args.json:
            payload = analysis.as_dict()
            if pwned is not None:
                payload["pwned_check"] = pwned.__dict__
            print(json.dumps(payload, indent=2))
        else:
            _print_human(label, analysis, use_color, pwned)
        return analysis, pwned, _EXIT_BY_STRENGTH[analysis.strength]

    if args.file:
        try:
            with open(args.file, "r", encoding="utf-8") as fh:
                passwords = [line.rstrip("\n") for line in fh if line.strip()]
        except OSError as exc:
            print(f"error: could not read {args.file}: {exc}", file=sys.stderr)
            return 64
        if not passwords:
            print(f"error: {args.file} contained no passwords", file=sys.stderr)
            return 64
        exit_codes = []
        for i, pw in enumerate(passwords, start=1):
            _, _, code = analyze_one(pw, f"[{i}/{len(passwords)}]")
            exit_codes.append(code)
        return _worst_exit_code(exit_codes)

    password = args.password
    if password is None:
        try:
            password = getpass.getpass("Enter password to check (hidden): ")
        except (EOFError, KeyboardInterrupt):
            print("\nAborted.", file=sys.stderr)
            return 64

    _, _, code = analyze_one(password, "Password analysis")
    return code


if __name__ == "__main__":
    sys.exit(main())
