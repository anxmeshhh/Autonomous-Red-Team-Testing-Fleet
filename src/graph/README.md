# src/graph

LangGraph Supervisor + 4 specialist nodes.

## What's here

- `supervisor.py` — `route(state)`: reads `state["stage"]` and returns which node runs next (recon → plan → execute → review → done).
- `researcher.py` — **real**: port-scans the target (common ports) + HTTP fingerprints any web ports found, writes `ReconFinding`s to state.
- `planner.py` — **real**: single Groq LLM call (`src/llm.py`, gpt-oss-120b) turns recon findings into a structured `TestPlan` (Pydantic `with_structured_output`). Skips the LLM call entirely if there are no findings.
- `executor.py`, `reviewer.py` — still stubs, pass state through and advance `stage`.
- `build.py` — `build_graph()` assembles the StateGraph with conditional routing and returns the compiled graph.
- `executor.py` already enforces `require_authorized(target)` even as a stub — the allowlist check is never optional, regardless of how much real logic is behind it.

## Status

- [x] Graph compiles, routes through all 4 stages to `done` (tested)
- [x] Unauthorized target raises `UnauthorizedTargetError` from inside the graph (tested)
- [x] Researcher: real port scan + HTTP fingerprint, allowlist-checked
- [x] Planner: real LLM call, produces a test plan grounded in actual recon findings (verified: found a real MySQL port on the dev machine, LLM proposed a targeted credential test for it — not a generic checklist)
- [ ] Executor, Reviewer — still stubs, next steps

## Known limitations

- Port scan is sequential (0.5s timeout × up to 15 ports) — a few seconds per target. Fine for now, worth parallelizing before this is used against real infra at scale.
- Planner call takes a few seconds (real network round-trip to Groq) — expected, not a bug.

## How to test

```
python -m pytest tests/test_graph_skeleton.py tests/test_researcher.py tests/test_planner.py -v
```

Requires `GROQ_API_KEY` in `.env` for planner tests.
