from datetime import date
from pathlib import Path

import pytest

from src.safety.allowlist import UnauthorizedTargetError, is_authorized, require_authorized

FIXTURE = Path(__file__).parent / "fixtures" / "allowlist.yaml"


def test_exact_host_match_authorized():
    assert is_authorized("staging.example.com", FIXTURE) is True


def test_cidr_match_authorized():
    assert is_authorized("10.0.0.42", FIXTURE) is True


def test_ip_outside_cidr_not_authorized():
    assert is_authorized("10.0.1.42", FIXTURE) is False


def test_expired_entry_not_authorized():
    assert is_authorized("old.example.com", FIXTURE, today=date(2026, 1, 1)) is False


def test_expired_entry_still_valid_before_expiry():
    assert is_authorized("old.example.com", FIXTURE, today=date(2020, 1, 1)) is True


def test_unlisted_host_not_authorized():
    assert is_authorized("evil.example.com", FIXTURE) is False


def test_require_authorized_raises_for_unlisted_host():
    with pytest.raises(UnauthorizedTargetError):
        require_authorized("evil.example.com", FIXTURE)


def test_require_authorized_passes_silently_for_listed_host():
    require_authorized("staging.example.com", FIXTURE)
