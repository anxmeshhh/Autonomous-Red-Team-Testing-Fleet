"""Planner node: attack-plan stub (real logic added in a later step)."""

from src.state import FleetState


def planner_node(state: FleetState) -> FleetState:
    state["planned_tests"] = state.get("planned_tests", [])
    state["stage"] = "execute"
    return state
