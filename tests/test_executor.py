import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from src.graph.executor import executor_node
from src.safety.allowlist import UnauthorizedTargetError


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/.env":
            self.send_response_only(200)
            self.end_headers()
            self.wfile.write(b"SECRET=1")
            return
        self.send_response_only(200)
        self.end_headers()
        self.wfile.write(b"hello")

    def log_message(self, *args):
        pass


TEST_PORT = 8080


@pytest.fixture(scope="module")
def test_server():
    server = HTTPServer(("127.0.0.1", TEST_PORT), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield TEST_PORT
    server.shutdown()


def _base_state(target="127.0.0.1", planned_tests=None):
    return {
        "target": target,
        "recon_findings": [],
        "planned_tests": planned_tests or [],
        "scan_results": [],
        "report": [],
        "stage": "execute",
    }


def test_executor_runs_header_check(test_server):
    state = _base_state(
        planned_tests=[
            {
                "test_type": "missing_security_headers_check",
                "target": f"127.0.0.1:{test_server}",
                "rationale": "test",
            }
        ]
    )
    result = executor_node(state)
    assert len(result["scan_results"]) == 1
    assert result["scan_results"][0]["tool_used"] == "check_missing_security_headers"
    assert "Content-Security-Policy" in result["scan_results"][0]["raw_output"]
    assert result["stage"] == "review"


def test_executor_runs_sensitive_path_check(test_server):
    state = _base_state(
        planned_tests=[
            {"test_type": "exposed_sensitive_paths", "target": f"127.0.0.1:{test_server}", "rationale": "test"}
        ]
    )
    result = executor_node(state)
    assert result["scan_results"][0]["tool_used"] == "check_exposed_sensitive_paths"
    assert "/.env" in result["scan_results"][0]["raw_output"]


def test_executor_flags_unsupported_test_type(test_server):
    state = _base_state(
        planned_tests=[
            {"test_type": "mysql_bruteforce_caching_sha2_password", "target": "127.0.0.1", "rationale": "test"}
        ]
    )
    result = executor_node(state)
    assert result["scan_results"][0]["tool_used"] == "none"
    assert "unsupported" in result["scan_results"][0]["raw_output"]


def test_executor_rejects_unauthorized_target():
    state = _base_state(target="evil.example.com")
    with pytest.raises(UnauthorizedTargetError):
        executor_node(state)


def test_executor_rejects_unauthorized_test_target_mid_plan():
    state = _base_state(
        target="127.0.0.1",
        planned_tests=[{"test_type": "missing_security_headers_check", "target": "evil.example.com", "rationale": "x"}],
    )
    with pytest.raises(UnauthorizedTargetError):
        executor_node(state)
