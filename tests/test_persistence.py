from src.graph.build import build_graph
from src.persistence import sqlite_checkpointer


def _done_state(target="127.0.0.1"):
    # already at "done" so the graph ends immediately without running any node —
    # this test is about checkpoint persistence mechanics, not agent behavior
    return {
        "target": target,
        "recon_findings": [],
        "planned_tests": [],
        "scan_results": [],
        "report": [],
        "attack_chains": [],
        "iteration": 0,
        "stage": "done",
    }


def test_checkpoint_persists_across_separate_graph_instances(tmp_path):
    db_path = tmp_path / "checkpoints.sqlite"
    config = {"configurable": {"thread_id": "test-thread-1"}}

    with sqlite_checkpointer(db_path) as checkpointer:
        graph = build_graph(checkpointer)
        graph.invoke(_done_state(), config=config)

    # simulate a process restart: brand-new checkpointer + graph, same file, no re-invoke
    with sqlite_checkpointer(db_path) as checkpointer:
        graph = build_graph(checkpointer)
        snapshot = graph.get_state(config)

    assert snapshot.values["stage"] == "done"
    assert snapshot.values["target"] == "127.0.0.1"


def test_different_thread_ids_are_isolated(tmp_path):
    db_path = tmp_path / "checkpoints.sqlite"

    with sqlite_checkpointer(db_path) as checkpointer:
        graph = build_graph(checkpointer)
        graph.invoke(_done_state(target="127.0.0.1"), config={"configurable": {"thread_id": "thread-a"}})
        graph.invoke(_done_state(target="10.0.0.0/24"), config={"configurable": {"thread_id": "thread-b"}})

        state_a = graph.get_state({"configurable": {"thread_id": "thread-a"}})
        state_b = graph.get_state({"configurable": {"thread_id": "thread-b"}})

    assert state_a.values["target"] == "127.0.0.1"
    assert state_b.values["target"] == "10.0.0.0/24"
