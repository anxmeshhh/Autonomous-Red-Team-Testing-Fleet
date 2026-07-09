from src.graph.reviewer import reviewer_node


def _base_state(scan_results, iteration=0):
    return {
        "target": "127.0.0.1",
        "recon_findings": [],
        "planned_tests": [],
        "scan_results": scan_results,
        "report": [],
        "attack_chains": [],
        "iteration": iteration,
        "stage": "review",
    }


def test_reviewer_skips_llm_call_when_nothing_executed():
    state = _base_state(
        [{"test_type": "sqli", "target": "127.0.0.1", "raw_output": "unsupported: no tool", "tool_used": "none"}]
    )
    result = reviewer_node(state)
    assert result["report"] == []
    assert result["stage"] == "done"


def test_reviewer_produces_findings_from_real_scan_results():
    state = _base_state(
        [
            {
                "test_type": "missing_security_headers_check",
                "target": "127.0.0.1:8080",
                "raw_output": '{"reachable": true, "missing_headers": ["Content-Security-Policy", "X-Frame-Options"]}',
                "tool_used": "check_missing_security_headers",
            },
            {
                "test_type": "exposed_sensitive_paths",
                "target": "127.0.0.1:8080",
                "raw_output": '{"exposed_paths": ["/.env"]}',
                "tool_used": "check_exposed_sensitive_paths",
            },
        ]
    )

    result = reviewer_node(state)

    # first round with real findings should loop back for a follow-up round
    assert result["stage"] == "plan"
    assert result["iteration"] == 1
    assert len(result["report"]) > 0
    for finding in result["report"]:
        assert finding["severity"] in {"info", "low", "medium", "high", "critical"}
        assert finding["evidence"]
        assert finding["remediation"]
    # the exposed .env should be flagged as a serious finding, not info/low
    env_findings = [f for f in result["report"] if ".env" in f["evidence"] or ".env" in f["title"].lower()]
    assert any(f["severity"] in {"high", "critical"} for f in env_findings)


def test_reviewer_stops_looping_at_max_iterations():
    state = _base_state(
        [
            {
                "test_type": "exposed_sensitive_paths",
                "target": "127.0.0.1:8080",
                "raw_output": '{"exposed_paths": ["/.env"]}',
                "tool_used": "check_exposed_sensitive_paths",
            },
        ],
        iteration=1,  # already at the last allowed round
    )

    result = reviewer_node(state)

    assert result["stage"] == "done"
    assert len(result["report"]) > 0
