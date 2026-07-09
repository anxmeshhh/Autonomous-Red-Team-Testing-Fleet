# src/graph

LangGraph Supervisor + 4 specialist nodes.

## What's here

- `supervisor.py` — `route(state)`: reads `state["stage"]` and returns which node runs next (recon → plan → execute → review → done).
- `researcher.py` — **real**: port-scans the target (common ports) + HTTP fingerprints any web ports found, writes `ReconFinding`s to state.
- `planner.py` — **real**: single Groq LLM call (`src/llm.py`, gpt-oss-120b) turns recon findings into a structured `TestPlan`. Skips the LLM call if there are no findings.
- `executor.py` — **real**: runs each planned test through whichever tool matches (keyword-routed: header checks, sensitive-path checks). Test types with no matching tool are marked `"unsupported"` rather than faked — this fleet never reports a check it didn't actually run. Allowlist-checks both the overall target and each per-test target before running anything.
- `reviewer.py` — still a stub.
- `build.py` — `build_graph()` assembles the StateGraph with conditional routing and returns the compiled graph.

## Status

- [x] Graph compiles, routes through all 4 stages to `done` (tested)
- [x] Unauthorized target raises `UnauthorizedTargetError` from inside the graph (tested)
- [x] Researcher: real port scan + HTTP fingerprint, allowlist-checked
- [x] Planner: real LLM call, produces a test plan grounded in actual recon findings
- [x] Executor: real tool dispatch (header/path checks), honest "unsupported" flag for test types with no tool yet, allowlist-checked per test
- [ ] Reviewer — still a stub, next step

## Known limitations

- Port scan is sequential (0.5s timeout × up to 15 ports) — a few seconds per target.
- Only 2 real scan tools exist (missing-headers, exposed-paths) — most Planner-proposed test types (XSS, SQLi, bruteforce) currently come back "unsupported" until real tools (nuclei/sqlmap/hydra) are wired in.
- Planner/Reviewer calls take a few seconds each (real network round-trip to Groq).

## How to test

```
python -m pytest -v
```

Requires `GROQ_API_KEY` in `.env` for planner tests.
