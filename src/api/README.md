# src/api

FastAPI backend — the single API both the CLI and web dashboard will talk to. No business logic lives here: this layer only wires HTTP/SSE around the existing `src/graph`, `src/safety/allowlist.py`, and `reports_store.py` modules.

## Run it

```
uvicorn src.api.main:app --reload
```

## Endpoints

- `GET /health` — status + tracing config (see `src/tracing.py`).
- `POST /scan` `{"target": "..."}` — blocking, runs the full pipeline (recon → plan → execute → review, including closed-loop follow-up rounds), persists the report, returns it. Target must already be in `config/allowlist.yaml`, or this returns **403** (`UnauthorizedTargetError` → structured JSON, not a bare 500).
- `GET /scan/stream?target=...` — same run, but Server-Sent Events: yields the full state after every stage as it happens (`{"stage": "recon", "state": {...}}` ... `{"stage": "persisted", "report_id": N}`). This is what makes the agent pipeline "visible" for the CLI/dashboard — verified manually, see below.
- `GET /reports` — list past scans (id, target, thread_id, created_at, finding_count).
- `GET /reports/{id}` — full report + attack_chains for one scan. 404 if unknown.
- `GET /allowlist` / `POST /allowlist` `{"host", "note", "expires"}` / `DELETE /allowlist/{host}` — CRUD over `config/allowlist.yaml`. DELETE 404s for an unknown host.

## reports_store.py

Separate, simple SQLite table (`data/reports.sqlite`, gitignored) logging completed scans for the `/reports` endpoints — distinct from LangGraph's own checkpoint DB (`data/checkpoints.sqlite`), which stores full resumable graph state keyed by `thread_id` and isn't meant to be queried as a report history.

## Design note: path resolution

`sqlite_checkpointer()`, `load_allowlist()`, and the `reports_store` functions all resolve their default file path **inside** the function body (`path or DEFAULT_X`) rather than as a Python default argument value. A plain `def f(path=DEFAULT_X)` bakes `DEFAULT_X` in at import time, so tests monkeypatching the module constant wouldn't actually redirect calls that omit `path` — which is exactly what the API layer does on every request. Caught and fixed this while wiring up API tests, since without it, tests would have silently mutated the real `config/allowlist.yaml` and `data/*.sqlite`.

## Status

- [x] All endpoints implemented and tested (9/9 in `tests/test_api.py`, using `TestClient` with monkeypatched storage paths so tests never touch the real project files)
- [x] Full pipeline verified live through `/scan` (blocking) and manually through `/scan/stream` (SSE) — both real, not mocked
- [ ] `UnauthorizedTargetError` on `/scan/stream` isn't handled as cleanly as on `/scan` — the exception fires mid-generator after the SSE response has already started, so FastAPI's exception handler can't convert it to a clean error frame. The Executor's own allowlist check still blocks the actual scan either way; this is a UX polish item, not a safety gap.
- [ ] No auth/rate-limiting on the API itself yet — fine for local dev, needed before any real deployment.

## How to test

```
python -m pytest tests/test_api.py -v
```
