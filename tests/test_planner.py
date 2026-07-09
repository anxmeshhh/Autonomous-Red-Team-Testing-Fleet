from src.graph.planner import planner_node


def test_planner_skips_llm_call_when_no_findings():
    state = {
        "target": "127.0.0.1",
        "recon_findings": [],
        "planned_tests": [],
        "scan_results": [],
        "report": [],
        "stage": "plan",
    }
    result = planner_node(state)
    assert result["planned_tests"] == []
    assert result["stage"] == "execute"


def test_planner_produces_tests_from_real_findings():
    state = {
        "target": "127.0.0.1",
        "recon_findings": [
            {"kind": "open_port", "detail": "port 8080 open", "source_host": "127.0.0.1"},
            {
                "kind": "http_endpoint",
                "detail": "http endpoint on port 8080 (status 200), missing Content-Security-Policy header",
                "source_host": "127.0.0.1",
            },
        ],
        "planned_tests": [],
        "scan_results": [],
        "report": [],
        "stage": "plan",
    }

    result = planner_node(state)

    assert result["stage"] == "execute"
    assert len(result["planned_tests"]) > 0
    for test in result["planned_tests"]:
        assert "test_type" in test
        assert "target" in test
        assert "rationale" in test


def test_planner_followup_round_proposes_deeper_tests_from_confirmed_finding():
    state = {
        "target": "127.0.0.1",
        "recon_findings": [],
        "planned_tests": [],
        "scan_results": [],
        "report": [
            {
                "title": "Unauthenticated Redis access",
                "severity": "high",
                "target": "127.0.0.1:6379",
                "evidence": "Redis responded to PING with no authentication required",
                "remediation": "Enable requirepass or bind to localhost only",
            }
        ],
        "attack_chains": [],
        "iteration": 1,
        "stage": "plan",
    }

    result = planner_node(state)

    # should propose a deeper follow-up test tied to the confirmed Redis finding, or stop cleanly
    assert result["stage"] in {"execute", "done"}
    if result["stage"] == "execute":
        assert len(result["planned_tests"]) > 0


def test_planner_followup_round_stops_when_no_report():
    state = {
        "target": "127.0.0.1",
        "recon_findings": [],
        "planned_tests": [],
        "scan_results": [],
        "report": [],
        "attack_chains": [],
        "iteration": 1,
        "stage": "plan",
    }

    result = planner_node(state)

    assert result["planned_tests"] == []
    assert result["stage"] == "done"
