# Autonomous Red-Team Testing Fleet

Multi-agent system that continuously tests a target (web app + network/infra) for vulnerabilities, then reports findings.

## Status: 13/15 build-order steps done (Docker + K8s remain). Also expanding real tool coverage beyond the original plan (now 4 real tools: headers, sensitive paths, Redis auth, MySQL default creds), driven by live-testing against `test_target/`

## Architecture

- Topology: Supervisor/hierarchical
- Framework: LangGraph
- State: Shared state/blackboard
- Roles: Planner, Researcher, Executor, Reviewer
- Vector DB: Qdrant
- Checkpoint store: SQLite (now) → Postgres (later)
- Observability: LangSmith
- Tool-calling: MCP
- Model: gpt-oss-120b via Groq (single model, all roles)
- Deployment: Docker + Kubernetes
- API: FastAPI (WebSocket/SSE streaming)
- Front-ends: CLI (CI/CD) + Web dashboard (React + Vite), both thin clients over FastAPI

```
Supervisor
 ├─ Researcher  (recon/OSINT)
 ├─ Planner     (attack/test plan)
 ├─ Executor    (runs scans, allowlist-checked)
 └─ Reviewer    (dedupe/verify, report)
```

## Safety guardrail

- All scan/exploit targets must be listed in `config/allowlist.yaml` (domain/IP/CIDR + optional expiry).
- Executor hard-fails (does not warn-and-continue) on any target not in the allowlist.
- Only test targets you own or have explicit written authorization to test.

## Novelty roadmap

What differentiates this from existing scanner-wrapped-in-chat pentest tools, in priority order:

1. ✅ **Closed-loop iterative testing** — Reviewer routes back to Planner for a follow-up round (capped at 2 total rounds) if there's a real finding worth chasing. Verified real: round 2 proposed genuinely deeper Redis follow-ups grounded in round 1's confirmed finding.
2. ✅ **Attack-chain synthesis** — Reviewer's structured output now includes `attack_chains`: narrative reasoning about how findings combine into a bigger exploit path, not just a flat list.
3. **Cross-run memory via Qdrant** (next) — store findings per target so repeat scans are diff-aware ("new port since last scan," "regressed finding"). Turns this into continuous drift detection, not a one-shot scan.
4. **Self-verification pass** — re-confirm a finding before reporting it, cutting false positives further.
5. **Concurrent multi-target scaling** — parallel worker pods on K8s (already locked in the stack) for multi-tenant use.

## Build order

1. ✅ Safety layer: `src/safety/allowlist.py` + `config/allowlist.yaml` + tests
2. ✅ Shared state schema: `src/state.py`
3. ✅ LangGraph graph skeleton (Supervisor + 4 node stubs)
4. ✅ Recon/scan tools (lightweight built-in stand-ins for nmap/nuclei; real MCP-wrapped tools deferred)
5. ✅ Researcher node (real recon: port scan + HTTP fingerprint)
6. ✅ Planner node (real Groq LLM call, structured test plan from recon findings)
7. ✅ Executor node (real tool dispatch, honest "unsupported" flagging, allowlist-checked per test)
8. ✅ Reviewer node (real Groq LLM call, deduped/severity-ranked report with evidence + remediation)
9. ✅ SQLite checkpointer (`src/persistence.py`, `build_graph(checkpointer)`)
10. ✅ LangSmith tracing (`src/tracing.py`) — wired, needs a real `LANGCHAIN_API_KEY` to verify live traces
11. ✅ FastAPI layer (`/scan`, `/scan/stream`, `/reports`, `/allowlist`) — `src/api/`, run with `uvicorn src.api.main:app --reload`
12. ✅ CLI (`src/cli/`) — `redteam scan/reports/allowlist`, restrained dark-pink branding, ASCII-only output (Windows console safe)
13. ✅ Web dashboard (`frontend/`) — React + Vite, `npm install && npm run dev`, verified live with a real scan through the UI
14. Dockerize
15. K8s manifests

Each step gets its own module `README.md` (facts only) as it's built; this file's status section is updated at every step.

## Try it against a real target

`test_target/` is a small, deliberately-misconfigured Flask app for safely trying the fleet out — see `test_target/README.md`. `127.0.0.1` is already in the default allowlist.

```
python test_target/app.py          # terminal 1
uvicorn src.api.main:app --reload   # terminal 2
redteam scan 127.0.0.1              # terminal 3
```

## Full plan

See `C:\Users\Animesh\.claude\plans\curried-toasting-hellman.md` for the complete design doc.
