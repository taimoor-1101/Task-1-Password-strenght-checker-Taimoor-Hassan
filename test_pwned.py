"""
Tests for password_checker.pwned.

These tests never touch the real network -- `requests.get` is mocked
so the test suite stays fast, deterministic, and runnable offline
(e.g. in a CI sandbox with no outbound internet access).
"""

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from password_checker.core import sha1_hex
from password_checker.pwned import check_pwned_password


class FakeResponse:
    def __init__(self, text: str, status: int = 200):
        self.text = text
        self.status_code = status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise Exception(f"HTTP {self.status_code}")


def test_password_found_in_range_response():
    digest = sha1_hex("hunter2")
    suffix = digest[5:]
    fake_body = f"{suffix}:42\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:1"

    with patch("password_checker.pwned.requests") as mock_requests:
        mock_requests.get.return_value = FakeResponse(fake_body)
        mock_requests.RequestException = Exception
        result = check_pwned_password("hunter2")

    assert result.checked is True
    assert result.is_pwned is True
    assert result.times_seen == 42


def test_password_not_found_in_range_response():
    fake_body = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:1\nBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB:2"

    with patch("password_checker.pwned.requests") as mock_requests:
        mock_requests.get.return_value = FakeResponse(fake_body)
        mock_requests.RequestException = Exception
        result = check_pwned_password("Xk9$mQ2!vLp7&Zc4qqq")

    assert result.checked is True
    assert result.is_pwned is False
    assert result.times_seen == 0


def test_network_error_fails_soft():
    with patch("password_checker.pwned.requests") as mock_requests:
        mock_requests.RequestException = Exception
        mock_requests.get.side_effect = Exception("network down")
        result = check_pwned_password("anything")

    assert result.checked is False
    assert result.error is not None


def test_only_hash_prefix_is_sent_over_the_network():
    """
    The core privacy guarantee of k-anonymity mode: verify the full
    password (and full hash) never appear in the outgoing request URL.
    """
    digest = sha1_hex("correct horse battery staple")
    prefix = digest[:5]

    with patch("password_checker.pwned.requests") as mock_requests:
        mock_requests.get.return_value = FakeResponse("")
        mock_requests.RequestException = Exception
        check_pwned_password("correct horse battery staple")

    called_url = mock_requests.get.call_args[0][0]
    assert prefix in called_url
    assert digest not in called_url
    assert "correct horse battery staple" not in called_url
