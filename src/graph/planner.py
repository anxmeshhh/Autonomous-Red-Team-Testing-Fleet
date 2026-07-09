"""Planner node: LLM turns recon findings into a concrete test plan."""

from pydantic import BaseModel, Field

from src.llm import get_model
from src.state import FleetState

PLANNER_SYSTEM_PROMPT = """You are a security test planner. Given recon findings for an \
authorized target, decide which specific vulnerability tests to run. Only propose tests that \
make sense given the actual findings — do not propose generic tests unrelated to what was found. \
For each test, give a short rationale tying it back to a specific finding."""


class PlannedTestModel(BaseModel):
    test_type: str = Field(description="e.g. 'missing_security_headers', 'exposed_sensitive_paths'")
    target: str
    rationale: str = Field(description="which recon finding motivated this test")


class TestPlan(BaseModel):
    tests: list[PlannedTestModel]


def planner_node(state: FleetState) -> FleetState:
    findings = state["recon_findings"]

    if not findings:
        state["planned_tests"] = []
        state["stage"] = "execute"
        return state

    model = get_model().with_structured_output(TestPlan)
    findings_text = "\n".join(f"- {f['kind']}: {f['detail']}" for f in findings)
    plan = model.invoke(
        [
            ("system", PLANNER_SYSTEM_PROMPT),
            ("human", f"Target: {state['target']}\n\nRecon findings:\n{findings_text}"),
        ]
    )

    state["planned_tests"] = [test.model_dump() for test in plan.tests]
    state["stage"] = "execute"
    return state
