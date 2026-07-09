"""Executor node: runs scans (real logic added in a later step).

Allowlist check happens here unconditionally — this must never be bypassed,
even while the rest of the node is still a stub.
"""

from src.safety.allowlist import require_authorized
from src.state import FleetState


def executor_node(state: FleetState) -> FleetState:
    require_authorized(state["target"])
    state["scan_results"] = state.get("scan_results", [])
    state["stage"] = "review"
    return state
