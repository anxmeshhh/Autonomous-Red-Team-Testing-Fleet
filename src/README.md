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

Shared Groq model client (`get_model()`) — single model for all agent roles, the locked decision. Reads `GROQ_API_KEY` from `.env`.

## Status

- [x] `sqlite_checkpointer()` implemented, tested: persistence across separate graph instances (simulated restart) and thread_id isolation (2/2 tests passing)
- [ ] Not yet wired into a long-running server — currently used ad-hoc per script/test. Will be wired into the FastAPI layer (step 11).

## How to test

```
python -m pytest tests/test_persistence.py -v
```
