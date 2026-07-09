"""Assembles the Supervisor + 4-node LangGraph graph."""

from langgraph.graph import END, StateGraph

from src.graph.executor import executor_node
from src.graph.planner import planner_node
from src.graph.researcher import researcher_node
from src.graph.reviewer import reviewer_node
from src.graph.supervisor import route
from src.state import FleetState


def build_graph(checkpointer=None):
    graph = StateGraph(FleetState)

    graph.add_node("researcher", researcher_node)
    graph.add_node("planner", planner_node)
    graph.add_node("executor", executor_node)
    graph.add_node("reviewer", reviewer_node)

    graph.set_conditional_entry_point(
        route,
        {
            "researcher": "researcher",
            "planner": "planner",
            "executor": "executor",
            "reviewer": "reviewer",
            "__end__": END,
        },
    )
    for node in ("researcher", "planner", "executor", "reviewer"):
        graph.add_conditional_edges(
            node,
            route,
            {
                "researcher": "researcher",
                "planner": "planner",
                "executor": "executor",
                "reviewer": "reviewer",
                "__end__": END,
            },
        )

    return graph.compile(checkpointer=checkpointer)
