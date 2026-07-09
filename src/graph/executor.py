"""Executor node: runs each planned test, allowlist-checked, against real tools.

Only test types this fleet actually has a tool for are run. Anything else is
marked unsupported rather than faked — a security tool must never report a
finding (or a clean bill of health) it didn't actually check.
"""

import json

from src.safety.allowlist import require_authorized
from src.state import FleetState
from src.tools.scan import (
    check_exposed_sensitive_paths,
    check_missing_security_headers,
    check_redis_unauthenticated,
)

HEADER_KEYWORDS = ("header", "csp", "clickjack", "mime")
PATH_KEYWORDS = ("path", "traversal", "sensitive", "exposed", "directory")
REDIS_KEYWORDS = ("redis",)


def _target_url(target: str) -> tuple[str, str]:
    """Splits 'host:port' into (host, url). Assumes http; falls back to bare host."""
    host = target.split(":")[0]
    return host, f"http://{target}" if ":" in target else f"http://{target}"


def _target_host_port(target: str, default_port: int) -> tuple[str, int]:
    host, _, port = target.partition(":")
    return host, int(port) if port else default_port


def _run_test(test: dict) -> dict:
    test_type = test["test_type"].lower()
    host, url = _target_url(test["target"])

    if any(kw in test_type for kw in HEADER_KEYWORDS):
        result = check_missing_security_headers(url)
        return {
            "test_type": test["test_type"],
            "target": test["target"],
            "raw_output": json.dumps(result),
            "tool_used": "check_missing_security_headers",
        }

    if any(kw in test_type for kw in PATH_KEYWORDS):
        result = check_exposed_sensitive_paths(url)
        return {
            "test_type": test["test_type"],
            "target": test["target"],
            "raw_output": json.dumps(result),
            "tool_used": "check_exposed_sensitive_paths",
        }

    if any(kw in test_type for kw in REDIS_KEYWORDS):
        redis_host, redis_port = _target_host_port(test["target"], default_port=6379)
        result = check_redis_unauthenticated(redis_host, redis_port)
        return {
            "test_type": test["test_type"],
            "target": test["target"],
            "raw_output": json.dumps(result),
            "tool_used": "check_redis_unauthenticated",
        }

    return {
        "test_type": test["test_type"],
        "target": test["target"],
        "raw_output": "unsupported: no tool wired for this test type yet "
        "(would need e.g. sqlmap/nuclei/hydra)",
        "tool_used": "none",
    }


def executor_node(state: FleetState) -> FleetState:
    require_authorized(state["target"])

    results = []
    for test in state["planned_tests"]:
        host, _ = _target_url(test["target"])
        require_authorized(host)
        results.append(_run_test(test))

    state["scan_results"] = results
    state["stage"] = "review"
    return state
