import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from src.graph.researcher import researcher_node
from src.safety.allowlist import UnauthorizedTargetError


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response_only(200)
        self.send_header("Server", "TestServer/1.0")
        self.end_headers()
        self.wfile.write(b"hello")

    def log_message(self, *args):
        pass


TEST_PORT = 8080  # must be one of src.tools.recon.COMMON_PORTS for researcher_node to probe it


@pytest.fixture(scope="module")
def test_server():
    server = HTTPServer(("127.0.0.1", TEST_PORT), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield TEST_PORT
    server.shutdown()


def test_researcher_finds_open_port_and_fingerprint(test_server):
    state = {
        "target": "127.0.0.1",
        "recon_findings": [],
        "planned_tests": [],
        "scan_results": [],
        "report": [],
        "stage": "recon",
    }

    result = researcher_node(state)

    kinds = {f["kind"] for f in result["recon_findings"]}
    assert "open_port" in kinds
    assert "tech_fingerprint" in kinds
    assert any("TestServer/1.0" in f["detail"] for f in result["recon_findings"])
    assert result["stage"] == "plan"


def test_researcher_rejects_unauthorized_target():
    state = {
        "target": "evil.example.com",
        "recon_findings": [],
        "planned_tests": [],
        "scan_results": [],
        "report": [],
        "stage": "recon",
    }
    with pytest.raises(UnauthorizedTargetError):
        researcher_node(state)
