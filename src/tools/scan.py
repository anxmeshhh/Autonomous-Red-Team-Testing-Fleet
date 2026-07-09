"""Lightweight, zero-external-binary vulnerability checks.

Stand-ins for nuclei/nikto/sqlmap so the pipeline works with no external
installs. Swap for real tool wrappers later without changing the
Executor node's interface (same input/output shape).
"""

from __future__ import annotations

import socket

import pymysql
import requests

# Small, well-known default-credential pairs — enough to catch the common case
# without behaving like a brute-force flood against an authorized target.
MYSQL_DEFAULT_CREDENTIALS = [
    ("root", ""),
    ("root", "root"),
    ("root", "toor"),
    ("root", "password"),
    ("admin", "admin"),
]

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Strict-Transport-Security",
]

SENSITIVE_PATHS = ["/.env", "/.git/config", "/admin", "/wp-admin", "/.git/HEAD", "/server-status"]


def check_missing_security_headers(url: str) -> dict:
    try:
        response = requests.get(url, timeout=3)
    except requests.RequestException as exc:
        return {"reachable": False, "error": str(exc)}
    missing = [h for h in SECURITY_HEADERS if h not in response.headers]
    return {"reachable": True, "missing_headers": missing}


def check_exposed_sensitive_paths(base_url: str) -> dict:
    exposed = []
    for path in SENSITIVE_PATHS:
        try:
            response = requests.get(f"{base_url}{path}", timeout=3, allow_redirects=False)
        except requests.RequestException:
            continue
        if response.status_code == 200:
            exposed.append(path)
    return {"exposed_paths": exposed}


def check_redis_unauthenticated(host: str, port: int = 6379, timeout: float = 3) -> dict:
    """Connects to Redis with no credentials and sends PING (RESP protocol, no redis client needed)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((host, port))
            sock.sendall(b"PING\r\n")
            response = sock.recv(64).decode(errors="ignore").strip()
    except OSError as exc:
        return {"reachable": False, "error": str(exc)}
    return {"reachable": True, "unauthenticated_access": response.startswith("+PONG"), "raw_response": response}


def check_mysql_default_credentials(host: str, port: int = 3306, timeout: float = 3) -> dict:
    """Tries a short list of well-known default credential pairs. Connects only — no
    queries run, nothing read or modified — to confirm auth bypass without acting on it."""
    reachable = False
    for user, password in MYSQL_DEFAULT_CREDENTIALS:
        try:
            connection = pymysql.connect(
                host=host, port=port, user=user, password=password, connect_timeout=timeout
            )
        except pymysql.err.OperationalError as exc:
            if "Can't connect" in str(exc) or "timed out" in str(exc):
                return {"reachable": False, "error": str(exc)}
            reachable = True  # server responded, just rejected these creds
            continue
        else:
            reachable = True
            connection.close()
            return {
                "reachable": True,
                "vulnerable": True,
                "credentials_that_worked": {"user": user, "password": password or "(blank)"},
            }
    return {"reachable": reachable, "vulnerable": False, "credentials_that_worked": None}
