# src/graph

LangGraph Supervisor + 4 specialist nodes.

## What's here

- `supervisor.py` — `route(state)`: reads `state["stage"]` and returns which node runs next (recon → plan → execute → review → done).
- `researcher.py`, `planner.py`, `executor.py`, `reviewer.py` — node functions. **Stubs for now** — pass state through and advance `stage`, no real recon/LLM/scan logic yet.
- `build.py` — `build_graph()` assembles the StateGraph with conditional routing and returns the compiled graph.
- `executor.py` already enforces `require_authorized(target)` even as a stub — the allowlist check is never optional, regardless of how much real logic is behind it.

## Status

- [x] Graph compiles, routes through all 4 stages to `done` (tested)
- [x] Unauthorized target raises `UnauthorizedTargetError` from inside the graph (tested)
- [ ] Real node logic (recon, LLM planning, actual scans, report generation) — later steps

## How to test

```
python -m pytest tests/test_graph_skeleton.py -v
```
