"""
pwned.py
--------
Optional, opt-in integration with the "Have I Been Pwned" Pwned
Passwords API (https://haveibeenpwned.com/API/v3#PwnedPasswords).

Why this file exists
---------------------
The bundled 60-line wordlist in core.py is illustrative, not a real
breach corpus. A genuinely production-grade password checker should
check against actual leaked-credential data. HIBP publishes a
k-anonymity API specifically so a client can do this WITHOUT ever
sending the real password (or even its full hash) over the network:

  1. SHA-1 hash the password locally.
  2. Send only the first 5 hex characters of the hash to the API.
  3. The API returns every suffix that shares that 5-char prefix,
     along with how many times each has been seen in breaches.
  4. The client checks locally whether its own suffix is in that list.

This means the API operator never learns the password or even a
complete, reversible fingerprint of it -- an attacker who intercepts
or logs the request learns nothing usable. This is the same technique
browsers (Chrome, Firefox) use for their built-in breach warnings.

This module is intentionally isolated from core.py: it is the only
part of this project that performs network I/O, so it's the only
part that needs a timeout, error handling, and an explicit opt-in
flag on the CLI (`--check-pwned`). Everything in core.py remains
fully offline and deterministic.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .core import sha1_hex

try:
    import requests
except ImportError:  # pragma: no cover - requests is an optional extra
    requests = None  # type: ignore

_HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"
_TIMEOUT_SECONDS = 5


@dataclass
class PwnedResult:
    checked: bool          # did the check actually run (network + dep available)?
    is_pwned: bool
    times_seen: int
    error: Optional[str] = None


def check_pwned_password(password: str) -> PwnedResult:
    """
    Query HIBP's k-anonymity range API for this password.

    Fails soft: any network error, timeout, or missing `requests`
    dependency returns `checked=False` with an explanatory message
    rather than raising -- a security tool should never crash the
    rest of the analysis just because an optional network check
    couldn't complete.
    """
    if requests is None:
        return PwnedResult(
            checked=False,
            is_pwned=False,
            times_seen=0,
            error="The 'requests' package is not installed (pip install requests).",
        )
    if not password:
        return PwnedResult(checked=False, is_pwned=False, times_seen=0, error="Empty password.")

    digest = sha1_hex(password)
    prefix, suffix = digest[:5], digest[5:]

    try:
        response = requests.get(
            _HIBP_RANGE_URL.format(prefix=prefix),
            timeout=_TIMEOUT_SECONDS,
            headers={"Add-Padding": "true"},  # asks HIBP to pad the response size
        )
        response.raise_for_status()
    except requests.RequestException as exc:  # pragma: no cover - network dependent
        return PwnedResult(checked=False, is_pwned=False, times_seen=0, error=str(exc))

    for line in response.text.splitlines():
        candidate_suffix, _, count = line.partition(":")
        if candidate_suffix.strip() == suffix:
            return PwnedResult(checked=True, is_pwned=True, times_seen=int(count))

    return PwnedResult(checked=True, is_pwned=False, times_seen=0)
