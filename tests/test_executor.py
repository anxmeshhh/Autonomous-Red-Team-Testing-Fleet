import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pymysql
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


FAKE_REDIS_PORT = 16379


def _serve_one_pong(server_socket):
    conn, _ = server_socket.accept()
    conn.recv(64)
    conn.sendall(b"+PONG\r\n")
    conn.close()


@pytest.fixture()
def fake_redis_server():
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind(("127.0.0.1", FAKE_REDIS_PORT))
    server_socket.listen(1)
    thread = threading.Thread(target=_serve_one_pong, args=(server_socket,), daemon=True)
    thread.start()
    yield FAKE_REDIS_PORT
    server_socket.close()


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


def test_executor_handles_full_url_target_not_just_host_port(test_server):
    """Real bug caught in a live run: a follow-up-round Planner produced a full URL
    like 'http://127.0.0.1:8080/admin' instead of 'host:port'. Naive `.split(":")`
    parsing turned that into host='http', which then failed the allowlist check on
    a bogus host instead of running the test."""
    state = _base_state(
        planned_tests=[
            {
                "test_type": "missing_security_headers_check",
                "target": f"http://127.0.0.1:{test_server}/admin",
                "rationale": "test",
            }
        ]
    )
    result = executor_node(state)
    assert result["scan_results"][0]["tool_used"] == "check_missing_security_headers"
    assert "Content-Security-Policy" in result["scan_results"][0]["raw_output"]


def test_executor_runs_sensitive_path_check(test_server):
    state = _base_state(
        planned_tests=[
            {"test_type": "exposed_sensitive_paths", "target": f"127.0.0.1:{test_server}", "rationale": "test"}
        ]
    )
    result = executor_node(state)
    assert result["scan_results"][0]["tool_used"] == "check_exposed_sensitive_paths"
    assert "/.env" in result["scan_results"][0]["raw_output"]


def test_executor_runs_redis_check(fake_redis_server):
    state = _base_state(
        planned_tests=[
            {
                "test_type": "redis_unauthenticated_access",
                "target": f"127.0.0.1:{fake_redis_server}",
                "rationale": "test",
            }
        ]
    )
    result = executor_node(state)
    assert result["scan_results"][0]["tool_used"] == "check_redis_unauthenticated"
    assert "unauthenticated_access" in result["scan_results"][0]["raw_output"]
    assert "true" in result["scan_results"][0]["raw_output"].lower()


def test_executor_does_not_misroute_other_redis_tests_onto_auth_check():
    """A redis-flavored test that isn't about unauthenticated access must not be
    silently answered by the PING check — that would misrepresent unrelated raw
    output as evidence for a test that never ran (e.g. RCE, key dump, module load).
    No server needed: this must never dispatch a real connection in the first place."""
    state = _base_state(
        planned_tests=[
            {"test_type": "redis_lua_rce", "target": "127.0.0.1:6379", "rationale": "test"},
            {"test_type": "redis_enumerate_keys", "target": "127.0.0.1:6379", "rationale": "test"},
        ]
    )
    result = executor_node(state)
    assert all(r["tool_used"] == "none" for r in result["scan_results"])
    assert all("unsupported" in r["raw_output"] for r in result["scan_results"])


def test_executor_runs_mysql_default_credentials_check(monkeypatch):
    def fake_connect(*, host, port, user, password, connect_timeout):
        raise pymysql.err.OperationalError(1045, "Access denied")

    monkeypatch.setattr(pymysql, "connect", fake_connect)

    state = _base_state(
        planned_tests=[
            {"test_type": "mysql_default_credentials", "target": "127.0.0.1:3306", "rationale": "test"}
        ]
    )
    result = executor_node(state)
    assert result["scan_results"][0]["tool_used"] == "check_mysql_default_credentials"
    assert "vulnerable" in result["scan_results"][0]["raw_output"]


def test_executor_does_not_misroute_other_mysql_tests_onto_credentials_check():
    """A mysql-flavored test that isn't about default credentials (e.g. a CVE exploit
    or enumeration) must not be answered by the credentials check - same principle as
    the Redis fix above."""
    state = _base_state(
        planned_tests=[
            {"test_type": "mysql_cve_2023_21839_exploit", "target": "127.0.0.1:3306", "rationale": "test"},
            {"test_type": "mysql_user_enumeration", "target": "127.0.0.1:3306", "rationale": "test"},
        ]
    )
    result = executor_node(state)
    assert all(r["tool_used"] == "none" for r in result["scan_results"])


def test_executor_flags_unsupported_test_type(test_server):
    state = _base_state(
        planned_tests=[{"test_type": "reflected_xss_probe", "target": "127.0.0.1", "rationale": "test"}]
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
