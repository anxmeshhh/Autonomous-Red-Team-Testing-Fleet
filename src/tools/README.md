# src/tools

Recon and scan tools used by Researcher/Executor.

## What's here

- `recon.py` — `port_scan(host, ports)` (socket-based, no nmap binary needed), `http_fingerprint(host, port)` (reads Server/X-Powered-By headers).
- `scan.py` — `check_missing_security_headers(url)`, `check_exposed_sensitive_paths(url)` (checks `/.env`, `/.git/config`, `/admin`, etc.), `check_redis_unauthenticated(host, port)` (raw RESP `PING`, no redis client needed), `check_mysql_default_credentials(host, port)` (tries 5 well-known default creds via `pymysql`, connects only — no queries run — to confirm auth bypass without acting on it).

## Design note

These are **lightweight, zero-external-binary stand-ins** for nmap/nuclei — chosen so the pipeline runs end-to-end today with no installs. Real tool wrappers (nmap, nuclei, sqlmap via MCP) can replace these later without changing the Researcher/Executor node interfaces, since both take a host/URL and return a plain dict.

## Status

- [x] `port_scan`, `http_fingerprint`, `check_missing_security_headers`, `check_exposed_sensitive_paths`, `check_redis_unauthenticated`, `check_mysql_default_credentials` implemented and tested (9/9 passing — MySQL success/failure cases mocked via `monkeypatch.setattr(pymysql, "connect", ...)` since standing up a real MySQL server isn't practical for a unit test; unreachable-port case is real)
- [ ] Real nmap/nuclei/sqlmap wrappers via MCP — deferred, not yet started

## How to test

```
python -m pytest tests/test_tools.py -v
```
