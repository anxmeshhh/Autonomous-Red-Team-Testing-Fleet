import shutil
from datetime import date
from pathlib import Path

import pytest

from src.safety.allowlist import (
    UnauthorizedTargetError,
    add_entry,
    is_authorized,
    load_allowlist,
    remove_entry,
    require_authorized,
)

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


@pytest.fixture()
def scratch_allowlist(tmp_path):
    path = tmp_path / "allowlist.yaml"
    shutil.copy(FIXTURE, path)
    return path


def test_add_entry_makes_new_host_authorized(scratch_allowlist):
    assert is_authorized("new.example.com", scratch_allowlist) is False
    add_entry("new.example.com", note="added via API", path=scratch_allowlist)
    assert is_authorized("new.example.com", scratch_allowlist) is True


def test_add_entry_replaces_existing_host(scratch_allowlist):
    add_entry("staging.example.com", note="updated note", path=scratch_allowlist)
    entries = load_allowlist(scratch_allowlist)
    matches = [e for e in entries if e.host == "staging.example.com"]
    assert len(matches) == 1
    assert matches[0].note == "updated note"


def test_remove_entry_revokes_authorization(scratch_allowlist):
    assert is_authorized("staging.example.com", scratch_allowlist) is True
    removed = remove_entry("staging.example.com", path=scratch_allowlist)
    assert removed is True
    assert is_authorized("staging.example.com", scratch_allowlist) is False


def test_remove_entry_returns_false_for_unknown_host(scratch_allowlist):
    assert remove_entry("nonexistent.example.com", path=scratch_allowlist) is False
