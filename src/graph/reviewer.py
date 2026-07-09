"""Reviewer node: report generation stub (real logic added in a later step)."""

from src.state import FleetState


def reviewer_node(state: FleetState) -> FleetState:
    state["report"] = state.get("report", [])
    state["stage"] = "done"
    return state
