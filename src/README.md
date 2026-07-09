# src (top-level)

## persistence.py

SQLite checkpointing so a scan's state survives a process restart — locked decision: SQLite now, Postgres before production (same interface, swap later).

- `sqlite_checkpointer(path)` — context manager yielding a `SqliteSaver`. Default path: `data/checkpoints.sqlite` (gitignored, runtime data).
- Pass the checkpointer into `build_graph(checkpointer)`. Runs are keyed by `thread_id` in the invoke config — each scan should use a unique thread_id (e.g. `f"{target}-{timestamp}"`) so concurrent/repeat scans don't collide.

Usage:
```python
from src.persistence import sqlite_checkpointer
from src.graph.build import build_graph

with sqlite_checkpointer() as checkpointer:
    graph = build_graph(checkpointer)
    config = {"configurable": {"thread_id": "scan-1"}}
    graph.invoke(initial_state, config=config)
    # later, even after a restart, as long as the same thread_id + db file are used:
    graph.get_state(config)  # returns the persisted state
```

## state.py

Shared `FleetState` TypedDict — see `src/graph/README.md` for how it's used.

## llm.py

Shared Groq model client (`get_model()`) — single model for all agent roles, the locked decision. Reads `GROQ_API_KEY` from `.env`. Imports `src.tracing` so the LangSmith project default is set before any model call.

## tracing.py

LangSmith tracing (locked observability decision). LangChain auto-traces every model call once `LANGCHAIN_TRACING_V2=true` and `LANGCHAIN_API_KEY` are set — this module just makes that config explicit/inspectable via `tracing_status()` rather than silent ambient env vars, and pins a stable project name (`redteam-fleet`).

**Honesty note:** wired and unit-tested (the on/off logic itself is verified), but actually seeing traces land in the LangSmith UI requires a real `LANGCHAIN_API_KEY` — not yet verified against a live LangSmith account since only a Groq key has been provided so far. Set `LANGCHAIN_TRACING_V2=true` + a real key in `.env` to turn it on; leave blank to run untraced with zero behavior change (confirmed by tests).

## Status

- [x] `sqlite_checkpointer()` implemented, tested: persistence across separate graph instances (simulated restart) and thread_id isolation (2/2 tests passing)
- [x] `tracing_status()` implemented, tested: correctly reports enabled/disabled based on flag + key presence (4/4 tests passing)
- [ ] Not yet wired into a long-running server — currently used ad-hoc per script/test. Will be wired into the FastAPI layer (step 11).
- [ ] Live LangSmith trace visibility unverified — needs a real API key to confirm end-to-end

## How to test

```
python -m pytest tests/test_persistence.py tests/test_tracing.py -v
```
