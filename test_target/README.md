# test_target

A small, deliberately-misconfigured Flask app — a safe, self-owned target to point the redteam fleet at. Not a real app. Don't expose this publicly.

## Run it

```
python test_target/app.py
```

Serves on `127.0.0.1:8080` (deliberately chosen — it's in `src/tools/recon.py`'s `COMMON_PORTS`, so the Researcher's port scan will actually find it. Port 5000, Flask's default, is NOT in that list).

## Misconfigurations (on purpose)

- No security headers (Flask's default response has no CSP/X-Frame-Options/etc.)
- `/.env` serves fake secrets — should never be reachable in a real app
- `/admin` has no auth check

`127.0.0.1` is already in `config/allowlist.yaml` by default, so no allowlist setup needed — just run the app and scan `127.0.0.1`.

## Observed behavior (real, from an actual run)

The fleet's port scan finds 8080 open and fingerprints it as Werkzeug/Flask. But which of the 4 real tools (missing-headers, exposed-paths, Redis-auth, MySQL default-creds — see `src/tools/scan.py`) actually fire against it varies run to run: the Planner is an LLM reasoning freely about what to test, and once it recognizes "Flask," it sometimes proposes Flask-specific attacks (`flask_debugger_console_exploit`, `path_traversal`) that don't match this fleet's current keyword-routed tools, rather than the simpler `missing_security_headers_check` / `exposed_sensitive_paths` types it has real tooling for. Executor correctly reports those as `"unsupported"` instead of faking a result — this is honest behavior, not a bug, and it's the natural argument for wiring in more real tools (nuclei, etc.) next.

## Real bugs this target caught (only showed up under a live run against real infra)

1. A closed-loop follow-up round produced a target like `http://127.0.0.1:8080/admin` instead of `host:port`, and naive `.split(":")` parsing in the Executor turned that into `host='http'`, which then failed the allowlist check. Fixed in `src/graph/executor.py` (`_normalize_target()`).
2. Running against the dev machine's real MySQL/Redis alongside this app is what motivated adding `check_mysql_default_credentials` — the Planner kept proposing MySQL credential tests every run with no tool to back them, a gap directly visible from this target's scan output.

Both have regression tests in `tests/test_executor.py`.
