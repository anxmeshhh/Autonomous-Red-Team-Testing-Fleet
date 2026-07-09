from src.graph.build import build_graph


def test_graph_routes_through_all_stages_to_done():
    graph = build_graph()
    initial_state = {
        "target": "127.0.0.1",
        "recon_findings": [],
        "planned_tests": [],
        "scan_results": [],
        "report": [],
        "stage": "recon",
    }

    final_state = graph.invoke(initial_state)

    assert final_state["stage"] == "done"
    assert isinstance(final_state["recon_findings"], list)
    assert isinstance(final_state["planned_tests"], list)  # Planner is real now
    assert isinstance(final_state["scan_results"], list)  # Executor is real now
    assert final_state["report"] == []  # Reviewer is still a stub


def test_graph_rejects_unauthorized_target():
    from src.safety.allowlist import UnauthorizedTargetError

    graph = build_graph()
    initial_state = {
        "target": "evil.example.com",
        "recon_findings": [],
        "planned_tests": [],
        "scan_results": [],
        "report": [],
        "stage": "recon",
    }

    try:
        graph.invoke(initial_state)
        assert False, "expected UnauthorizedTargetError"
    except UnauthorizedTargetError:
        pass
