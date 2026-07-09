import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from src.tools.recon import http_fingerprint, port_scan
from src.tools.scan import check_exposed_sensitive_paths, check_missing_security_headers


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/.env":
            self.send_response_only(200)
            self.end_headers()
            self.wfile.write(b"SECRET=1")
            return
        self.send_response_only(200)
        self.send_header("Server", "TestServer/1.0")
        self.end_headers()
        self.wfile.write(b"hello")

    def log_message(self, *args):
        pass  # silence test server logging


@pytest.fixture(scope="module")
def test_server():
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield port
    server.shutdown()


def test_port_scan_finds_open_test_server_port(test_server):
    results = port_scan("127.0.0.1", ports=[test_server, test_server + 1000])
    by_port = {r["port"]: r["open"] for r in results}
    assert by_port[test_server] is True
    assert by_port[test_server + 1000] is False


def test_http_fingerprint_reads_server_header(test_server):
    result = http_fingerprint("127.0.0.1", port=test_server)
    assert result["reachable"] is True
    assert result["server"] == "TestServer/1.0"


def test_missing_security_headers_detected(test_server):
    result = check_missing_security_headers(f"http://127.0.0.1:{test_server}")
    assert result["reachable"] is True
    assert "Content-Security-Policy" in result["missing_headers"]


def test_exposed_sensitive_path_detected(test_server):
    result = check_exposed_sensitive_paths(f"http://127.0.0.1:{test_server}")
    assert "/.env" in result["exposed_paths"]
