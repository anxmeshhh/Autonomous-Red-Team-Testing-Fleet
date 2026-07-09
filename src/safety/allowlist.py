"""Target authorization guardrail. Every tool invocation must pass through here first."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path

import yaml

DEFAULT_ALLOWLIST_PATH = Path(__file__).resolve().parents[2] / "config" / "allowlist.yaml"


class UnauthorizedTargetError(Exception):
    """Raised when a scan/exploit target is not on the allowlist."""


@dataclass(frozen=True)
class AllowlistEntry:
    host: str
    note: str | None = None
    expires: date | None = None

    def is_expired(self, today: date) -> bool:
        return self.expires is not None and today > self.expires

    def matches(self, target: str) -> bool:
        if self.host.lower() == target.lower():
            return True
        if "/" in self.host:
            try:
                network = ipaddress.ip_network(self.host, strict=False)
                address = ipaddress.ip_address(target)
            except ValueError:
                return False
            return address in network
        return False


def load_allowlist(path: Path | str = DEFAULT_ALLOWLIST_PATH) -> list[AllowlistEntry]:
    data = yaml.safe_load(Path(path).read_text()) or {}
    entries = []
    for raw in data.get("targets", []):
        expires_raw = raw.get("expires")
        expires = None
        if expires_raw:
            expires = datetime.strptime(str(expires_raw), "%Y-%m-%d").date()
        entries.append(AllowlistEntry(host=raw["host"], note=raw.get("note"), expires=expires))
    return entries


def is_authorized(
    target: str,
    path: Path | str = DEFAULT_ALLOWLIST_PATH,
    *,
    today: date | None = None,
) -> bool:
    """True only if `target` matches a non-expired allowlist entry (exact host or CIDR)."""
    today = today or date.today()
    entries = load_allowlist(path)
    return any(entry.matches(target) and not entry.is_expired(today) for entry in entries)


def require_authorized(
    target: str,
    path: Path | str = DEFAULT_ALLOWLIST_PATH,
    *,
    today: date | None = None,
) -> None:
    """Raises UnauthorizedTargetError if `target` is not authorized. Call before every tool invocation."""
    if not is_authorized(target, path, today=today):
        raise UnauthorizedTargetError(
            f"'{target}' is not on the allowlist ({path}). "
            "Add it to config/allowlist.yaml before scanning."
        )
