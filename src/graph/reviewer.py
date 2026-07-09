"""Reviewer node: LLM turns raw scan results into a deduped, prioritized report.

Also decides whether a closed-loop follow-up round is worth running: if there's
a real finding and the iteration cap hasn't been hit, routes back to Planner
instead of ending, so the fleet can chase a confirmed finding deeper (e.g.
unauthenticated Redis -> enumerate keys next) rather than stopping after one pass.
"""

from pydantic import BaseModel, Field

from src.llm import get_model
from src.state import FleetState

MAX_ITERATIONS = 2  # total rounds allowed (0-indexed) — hard cap, prevents runaway loops

REVIEWER_SYSTEM_PROMPT = """You are a security findings reviewer. Given raw tool output from a \
scan, produce a deduplicated, prioritized list of real findings, plus any attack chains. Rules:
- Only report findings actually supported by the raw output — never invent a vulnerability that \
isn't evidenced in the data given.
- Ignore entries whose raw_output says the test was unsupported/not run — do not report a finding \
for a test that never executed.
- Merge duplicate/overlapping results into a single finding.
- Assign severity (info, low, medium, high, critical) based on real-world impact.
- For each finding, give concrete evidence (quote/reference the raw output) and a specific \
remediation step, not generic advice.
- Separately, identify attack chains: ways two or more findings could be combined by a real \
attacker into a bigger-impact exploit path (e.g. "exposed .env reveals DB creds + open DB port \
= remote data access"). Only report a chain if the findings actually combine — an empty list is \
fine if there's nothing to chain."""


class FindingModel(BaseModel):
    title: str
    severity: str = Field(description="one of: info, low, medium, high, critical")
    target: str
    evidence: str
    remediation: str


class Report(BaseModel):
    findings: list[FindingModel]
    attack_chains: list[str] = Field(default_factory=list, description="narrative chained exploit paths, if any")


def _should_continue(state: FleetState) -> bool:
    iteration = state.get("iteration", 0)
    return iteration < MAX_ITERATIONS - 1 and len(state["report"]) > 0


def reviewer_node(state: FleetState) -> FleetState:
    results = state["scan_results"]
    executed_results = [r for r in results if r["tool_used"] != "none"]

    if not executed_results:
        state["report"] = []
        state["attack_chains"] = []
        state["stage"] = "done"
        return state

    model = get_model().with_structured_output(Report)
    results_text = "\n".join(
        f"- test: {r['test_type']} | target: {r['target']} | tool: {r['tool_used']} | output: {r['raw_output']}"
        for r in executed_results
    )
    report = model.invoke(
        [
            ("system", REVIEWER_SYSTEM_PROMPT),
            ("human", f"Target: {state['target']}\n\nRaw scan results:\n{results_text}"),
        ]
    )

    state["report"] = [finding.model_dump() for finding in report.findings]
    state["attack_chains"] = report.attack_chains

    if _should_continue(state):
        state["iteration"] = state.get("iteration", 0) + 1
        state["stage"] = "plan"
    else:
        state["stage"] = "done"

    return state
