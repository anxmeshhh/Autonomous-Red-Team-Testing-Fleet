# src/graph

LangGraph Supervisor + 4 specialist nodes — all real, plus a closed-loop follow-up round.

## What's here

- `supervisor.py` — `route(state)`: reads `state["stage"]` and returns which node runs next.
- `researcher.py` — port-scans the target + HTTP fingerprints web ports found, writes `ReconFinding`s.
- `planner.py` — Groq LLM call turns recon findings into a `TestPlan`. On a follow-up round (`iteration > 0`), instead uses the *confirmed report* from the previous round and asks for deeper tests only — stops the loop itself (sets `stage="done"`) if there's nothing further worth testing.
- `executor.py` — dispatches each planned test to a real tool by keyword-matching `test_type`. Keyword matching is deliberately narrow: e.g. a Redis test only routes to the unauthenticated-access check if it specifically names that capability (`unauth`, `auth_bypass`, etc.), and a MySQL test only routes to the default-credentials check if it names credential/login testing (`credential`, `login`, `brute`, `password`) — a bare `"redis"`/`"mysql"` match was found to misroute genuinely different tests (RCE, key dump, CVE exploits, enumeration) onto the wrong check, which would misrepresent unrelated raw output as confirmed evidence. Fixed after catching it in a real end-to-end run. Also normalizes messy LLM-provided targets (`_normalize_target`) — a real follow-up round produced `http://127.0.0.1:8080/admin` instead of `host:port`, which naive parsing turned into a bogus host and tripped the allowlist check. Accumulates `scan_results` across rounds rather than overwriting.
- `reviewer.py` — Groq LLM call dedupes scan results into a severity-ranked report with evidence + remediation, plus an `attack_chains` field (narrative reasoning about how findings combine into a bigger exploit path). Also decides whether to loop back to Planner for a follow-up round (`MAX_ITERATIONS = 2`, hard cap) if there's a real finding worth chasing.
- `build.py` — assembles the StateGraph; the conditional-edge map already allows any node to route to any other, so the follow-up loop needed no graph structural change — just Planner/Reviewer setting `stage` accordingly. `build_graph(checkpointer=None)` optionally takes a checkpointer (see `src/persistence.py`) for SQLite-backed persistence across restarts.

## Closed-loop verified end-to-end (real, not mocked)

Ran the full pipeline against `127.0.0.1`: round 1 found unauthenticated Redis, round 2's Planner proposed genuinely deeper follow-ups (`enumerate_keys`, `rce_via_redis`, `module_enumeration`) grounded in the confirmed finding — the loop mechanism itself works. Executor correctly ran only the one test it has real tooling for and flagged the rest unsupported (no fabricated RCE confirmation).

## Status

- [x] All 4 nodes real, plus closed-loop iteration, attack-chain synthesis, SQLite checkpointing, and a MySQL default-credentials tool, 61/61 tests passing overall
- [ ] Real nmap/nuclei/sqlmap/hydra tool wrappers via MCP — most Planner-proposed test types still come back "unsupported"; more tools means more follow-up rounds actually execute instead of stopping at "unsupported"

## Real bugs caught by actually running this against a live target

Pointed the fleet at a small deliberately-misconfigured Flask app (`test_target/`) plus the dev machine's own MySQL/Redis, which surfaced two real issues fixed in `executor.py`: the Redis/MySQL keyword-misrouting bug above, and the messy-target-format bug above. Both were invisible in unit tests with clean hand-written state — they only showed up once a real LLM was generating real follow-up rounds against a real target with several open services.

## Known limitations

- Port scan is sequential (0.5s timeout × up to 15 ports).
- Only 4 real scan tools exist (headers, sensitive paths, Redis auth, MySQL default creds) — everything else is honestly reported as unsupported. Which specific test types get proposed (and therefore which of these 4 tools fire) varies run to run since the Planner is an LLM reasoning freely, not constrained to known-tool test types.
- Each Planner/Reviewer call is a real network round-trip to Groq (a few seconds); a full 2-round loop takes ~15-20s.
- `MAX_ITERATIONS = 2` is a hardcoded constant in `reviewer.py`, not yet configurable per-scan.

## How to test

```
python -m pytest -v
```

Requires `GROQ_API_KEY` in `.env`.
