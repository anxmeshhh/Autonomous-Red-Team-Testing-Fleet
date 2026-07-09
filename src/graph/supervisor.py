"""Supervisor: routes to the next node based on state['stage']."""

from src.state import FleetState

STAGE_TO_NODE = {
    "recon": "researcher",
    "plan": "planner",
    "execute": "executor",
    "review": "reviewer",
}


def route(state: FleetState) -> str:
    if state["stage"] == "done":
        return "__end__"
    return STAGE_TO_NODE[state["stage"]]
