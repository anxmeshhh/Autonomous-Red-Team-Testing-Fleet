# src/safety

Target authorization guardrail. Nothing in this system may scan/attack a target that isn't explicitly allowlisted.

## What's here

- `allowlist.py` — `is_authorized(target)` (bool check) and `require_authorized(target)` (raises `UnauthorizedTargetError` if not authorized).
- Supports exact host/domain match and CIDR ranges (e.g. `10.0.0.0/24`).
- Entries can carry an optional `expires: YYYY-MM-DD`; expired entries are treated as unauthorized.

## Config

`config/allowlist.yaml`:
```yaml
targets:
  - host: "staging.example.com"
    note: "why this is authorized"
    expires: null   # or "2026-12-31"
```

## Status

- [x] `is_authorized()` / `require_authorized()` implemented
- [x] Exact match, CIDR match, expiry, unlisted-host rejection all tested (`tests/test_allowlist.py`, 8/8 passing)
- [ ] Not yet wired into Executor/Researcher nodes (nodes don't exist yet)

## How to test

```
python -m pytest tests/test_allowlist.py -v
```
