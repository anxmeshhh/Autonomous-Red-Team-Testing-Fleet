"""Reviewer node: LLM turns raw scan results into a deduped, prioritized report."""

from pydantic import BaseModel, Field

from src.llm import get_model
from src.state import FleetState

REVIEWER_SYSTEM_PROMPT = """You are a security findings reviewer. Given raw tool output from a \
scan, produce a deduplicated, prioritized list of real findings. Rules:
- Only report findings actually supported by the raw output — never invent a vulnerability that \
isn't evidenced in the data given.
- Ignore entries whose raw_output says the test was unsupported/not run — do not report a finding \
for a test that never executed.
- Merge duplicate/overlapping results into a single finding.
- Assign severity (info, low, medium, high, critical) based on real-world impact.
- For each finding, give concrete evidence (quote/reference the raw output) and a specific \
remediation step, not generic advice."""


class FindingModel(BaseModel):
    title: str
    severity: str = Field(description="one of: info, low, medium, high, critical")
    target: str
    evidence: str
    remediation: str


class Report(BaseModel):
    findings: list[FindingModel]


def reviewer_node(state: FleetState) -> FleetState:
    results = state["scan_results"]
    executed_results = [r for r in results if r["tool_used"] != "none"]

    if not executed_results:
        state["report"] = []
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
    state["stage"] = "done"
    return state
