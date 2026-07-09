"""Researcher node: recon stub (real logic added in a later step)."""

from src.state import FleetState


def researcher_node(state: FleetState) -> FleetState:
    state["recon_findings"] = state.get("recon_findings", [])
    state["stage"] = "plan"
    return state
