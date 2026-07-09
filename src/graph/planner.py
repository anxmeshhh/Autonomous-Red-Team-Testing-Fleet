"""Planner node: LLM turns recon findings into a concrete test plan.

Supports a closed-loop follow-up round: after the first pass, if Reviewer
decided there's something worth chasing further, Planner is called again
with the confirmed findings from the previous round (not raw recon) and
asked to propose deeper follow-up tests, or nothing if there's nothing left.
"""

from pydantic import BaseModel, Field

from src.llm import get_model
from src.state import FleetState

PLANNER_SYSTEM_PROMPT = """You are a security test planner. Given recon findings for an \
authorized target, decide which specific vulnerability tests to run. Only propose tests that \
make sense given the actual findings — do not propose generic tests unrelated to what was found. \
For each test, give a short rationale tying it back to a specific finding."""

FOLLOWUP_SYSTEM_PROMPT = """You are a security test planner doing a follow-up round. A previous \
round of testing already ran and produced confirmed findings (given below). Propose deeper \
follow-up tests that build on those *confirmed* findings only — e.g. if unauthenticated Redis \
access was confirmed, propose enumerating keys or reading config, within the same authorized \
target. If there is nothing further worth testing, return an empty list — do not invent filler \
tests just to have something to propose."""


class PlannedTestModel(BaseModel):
    test_type: str = Field(description="e.g. 'missing_security_headers', 'exposed_sensitive_paths'")
    target: str
    rationale: str = Field(description="which recon finding motivated this test")


class TestPlan(BaseModel):
    tests: list[PlannedTestModel]


def _plan_from_recon(state: FleetState, model) -> list[dict]:
    findings = state["recon_findings"]
    if not findings:
        return []
    findings_text = "\n".join(f"- {f['kind']}: {f['detail']}" for f in findings)
    plan = model.invoke(
        [
            ("system", PLANNER_SYSTEM_PROMPT),
            ("human", f"Target: {state['target']}\n\nRecon findings:\n{findings_text}"),
        ]
    )
    return [test.model_dump() for test in plan.tests]


def _plan_followup(state: FleetState, model) -> list[dict]:
    report = state.get("report", [])
    if not report:
        return []
    findings_text = "\n".join(
        f"- [{f['severity']}] {f['title']} (target: {f['target']}): {f['evidence']}" for f in report
    )
    plan = model.invoke(
        [
            ("system", FOLLOWUP_SYSTEM_PROMPT),
            ("human", f"Target: {state['target']}\n\nConfirmed findings so far:\n{findings_text}"),
        ]
    )
    return [test.model_dump() for test in plan.tests]


def planner_node(state: FleetState) -> FleetState:
    iteration = state.get("iteration", 0)
    model = get_model().with_structured_output(TestPlan)

    tests = _plan_followup(state, model) if iteration > 0 else _plan_from_recon(state, model)

    if iteration > 0 and not tests:
        # nothing further worth testing — keep the existing report as final, stop the loop
        state["planned_tests"] = []
        state["stage"] = "done"
        return state

    state["planned_tests"] = tests
    state["stage"] = "execute"
    return state
