# Autonomous Red-Team Testing Fleet

Multi-agent system that continuously tests a target (web app + network/infra) for vulnerabilities, then reports findings.

## Status: step 8 of 15 done — full 4-agent pipeline is real end-to-end (verified against real open MySQL/Redis ports)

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

## Build order

1. ✅ Safety layer: `src/safety/allowlist.py` + `config/allowlist.yaml` + tests
2. ✅ Shared state schema: `src/state.py`
3. ✅ LangGraph graph skeleton (Supervisor + 4 node stubs)
4. ✅ Recon/scan tools (lightweight built-in stand-ins for nmap/nuclei; real MCP-wrapped tools deferred)
5. ✅ Researcher node (real recon: port scan + HTTP fingerprint)
6. ✅ Planner node (real Groq LLM call, structured test plan from recon findings)
7. ✅ Executor node (real tool dispatch, honest "unsupported" flagging, allowlist-checked per test)
8. ✅ Reviewer node (real Groq LLM call, deduped/severity-ranked report with evidence + remediation)
9. SQLite checkpointer
10. LangSmith tracing
11. FastAPI layer (`/scan`, `/reports`, `/allowlist`)
12. CLI (`src/cli/`)
13. Web dashboard (`frontend/`)
14. Dockerize
15. K8s manifests

Each step gets its own module `README.md` (facts only) as it's built; this file's status section is updated at every step.

## Full plan

See `C:\Users\Animesh\.claude\plans\curried-toasting-hellman.md` for the complete design doc.
