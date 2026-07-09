import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pymysql
import pytest

from src.tools.recon import http_fingerprint, port_scan
from src.tools.scan import (
    check_exposed_sensitive_paths,
    check_missing_security_headers,
    check_mysql_default_credentials,
    check_redis_unauthenticated,
)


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
    closed_port = 1  # privileged, essentially guaranteed closed/filtered in test environments
    results = port_scan("127.0.0.1", ports=[test_server, closed_port])
    by_port = {r["port"]: r["open"] for r in results}
    assert by_port[test_server] is True
    assert by_port[closed_port] is False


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


def test_redis_unauthenticated_detected():
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind(("127.0.0.1", 0))
    port = server_socket.getsockname()[1]
    server_socket.listen(1)

    def respond():
        conn, _ = server_socket.accept()
        conn.recv(64)
        conn.sendall(b"+PONG\r\n")
        conn.close()

    threading.Thread(target=respond, daemon=True).start()

    result = check_redis_unauthenticated("127.0.0.1", port)
    server_socket.close()

    assert result["reachable"] is True
    assert result["unauthenticated_access"] is True


def test_redis_unreachable_reported():
    result = check_redis_unauthenticated("127.0.0.1", 1)  # nothing listening
    assert result["reachable"] is False


def test_mysql_unreachable_reported():
    result = check_mysql_default_credentials("127.0.0.1", 1)  # nothing listening
    assert result["reachable"] is False


def test_mysql_default_credentials_detected(monkeypatch):
    def fake_connect(*, host, port, user, password, connect_timeout):
        if user == "root" and password == "root":  # second pair tried
            return _FakeConnection()
        raise pymysql.err.OperationalError(1045, f"Access denied for user '{user}'@'host'")

    monkeypatch.setattr(pymysql, "connect", fake_connect)

    result = check_mysql_default_credentials("127.0.0.1", 3306)

    assert result["reachable"] is True
    assert result["vulnerable"] is True
    assert result["credentials_that_worked"] == {"user": "root", "password": "root"}


def test_mysql_no_default_credentials_work(monkeypatch):
    def fake_connect(*, host, port, user, password, connect_timeout):
        raise pymysql.err.OperationalError(1045, f"Access denied for user '{user}'@'host'")

    monkeypatch.setattr(pymysql, "connect", fake_connect)

    result = check_mysql_default_credentials("127.0.0.1", 3306)

    assert result["reachable"] is True
    assert result["vulnerable"] is False
    assert result["credentials_that_worked"] is None


class _FakeConnection:
    def close(self):
        pass
