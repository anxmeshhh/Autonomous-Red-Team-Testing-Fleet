"""Lightweight, zero-external-binary recon tools.

These are stand-ins for nmap/subfinder so the pipeline works with no
external installs. Swap for real tool wrappers later without changing
the Researcher node's interface (same input/output shape).
"""

from __future__ import annotations

import socket

import requests

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 3306, 3389, 5432, 6379, 8080, 8443]


def port_scan(host: str, ports: list[int] | None = None, timeout: float = 0.5) -> list[dict]:
    """Returns [{"port": int, "open": bool, "banner": str}] for each probed port."""
    results = []
    for port in ports or COMMON_PORTS:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            is_open = sock.connect_ex((host, port)) == 0
            banner = ""
            if is_open:
                try:
                    sock.settimeout(timeout)
                    banner = sock.recv(128).decode(errors="ignore").strip()
                except (socket.timeout, OSError):
                    banner = ""
            results.append({"port": port, "open": is_open, "banner": banner})
    return results


def http_fingerprint(host: str, port: int = 80, use_https: bool = False) -> dict:
    """Returns basic tech-stack signals from HTTP response headers."""
    scheme = "https" if use_https else "http"
    url = f"{scheme}://{host}:{port}"
    try:
        response = requests.get(url, timeout=3, allow_redirects=True)
    except requests.RequestException as exc:
        return {"reachable": False, "error": str(exc)}
    return {
        "reachable": True,
        "status_code": response.status_code,
        "server": response.headers.get("Server", ""),
        "powered_by": response.headers.get("X-Powered-By", ""),
        "headers": dict(response.headers),
    }
