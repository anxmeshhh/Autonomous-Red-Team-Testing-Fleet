# src/graph

LangGraph Supervisor + 4 specialist nodes — **all four are now real**, no stubs remaining.

## What's here

- `supervisor.py` — `route(state)`: reads `state["stage"]` and returns which node runs next (recon → plan → execute → review → done).
- `researcher.py` — port-scans the target (common ports) + HTTP fingerprints any web ports found, writes `ReconFinding`s to state.
- `planner.py` — single Groq LLM call (`src/llm.py`, gpt-oss-120b) turns recon findings into a structured `TestPlan`. Skips the LLM call if there are no findings.
- `executor.py` — runs each planned test through whichever tool matches (keyword-routed: header checks, sensitive-path checks, Redis unauthenticated-access checks). Test types with no matching tool are marked `"unsupported"` rather than faked. Allowlist-checks both the overall target and each per-test target before running anything.
- `reviewer.py` — single Groq LLM call turns raw scan results into a deduped, severity-ranked report with evidence and remediation. Skips the LLM call if nothing was actually executed. Explicitly instructed to never invent findings not evidenced in the raw output, and to ignore `"unsupported"` entries.
- `build.py` — `build_graph()` assembles the StateGraph with conditional routing and returns the compiled graph.

## Verified end-to-end (real, not mocked)

Ran the full pipeline against the dev machine's own `127.0.0.1`:
- Researcher found real open MySQL (3306) and Redis (6379) ports.
- Planner proposed specific tests, including citing real CVEs for the detected MySQL version.
- Executor ran the one test it had a real tool for (Redis unauthenticated check) and honestly flagged the rest (MySQL creds/CVE tests) as unsupported — no fabricated results.
- Reviewer produced a real "high" severity finding: unauthenticated Redis access, with remediation steps.

## Status

- [x] All 4 nodes real and tested (28/28 tests passing)
- [ ] Real nmap/nuclei/sqlmap/hydra tool wrappers via MCP — most Planner-proposed test types still come back "unsupported" until these exist

## Known limitations

- Port scan is sequential (0.5s timeout × up to 15 ports) — a few seconds per target.
- Only 3 real scan tools exist (missing-headers, exposed-paths, Redis unauthenticated) — everything else (SQLi, XSS, MySQL creds, CVE exploitation) is honestly reported as unsupported rather than faked.
- Planner/Reviewer calls take a few seconds each (real network round-trip to Groq).

## How to test

```
python -m pytest -v
```

Requires `GROQ_API_KEY` in `.env` for planner/reviewer tests.
