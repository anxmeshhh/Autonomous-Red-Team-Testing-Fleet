# src/graph

LangGraph Supervisor + 4 specialist nodes.

## What's here

- `supervisor.py` — `route(state)`: reads `state["stage"]` and returns which node runs next (recon → plan → execute → review → done).
- `researcher.py` — **real**: port-scans the target (common ports) + HTTP fingerprints any web ports found, writes `ReconFinding`s to state.
- `planner.py`, `executor.py`, `reviewer.py` — still stubs, pass state through and advance `stage`.
- `build.py` — `build_graph()` assembles the StateGraph with conditional routing and returns the compiled graph.
- `executor.py` already enforces `require_authorized(target)` even as a stub — the allowlist check is never optional, regardless of how much real logic is behind it.

## Status

- [x] Graph compiles, routes through all 4 stages to `done` (tested)
- [x] Unauthorized target raises `UnauthorizedTargetError` from inside the graph (tested)
- [x] Researcher: real port scan + HTTP fingerprint, allowlist-checked (tested against a live local server and against your actual machine — found a real open MySQL port on 127.0.0.1)
- [ ] Planner, Executor, Reviewer — still stubs, later steps

## Known limitation

Port scan is sequential (0.5s timeout × up to 15 ports) — a few seconds per target. Fine for now, worth parallelizing before this is used against real infra at scale.

## How to test

```
python -m pytest tests/test_graph_skeleton.py -v
```
