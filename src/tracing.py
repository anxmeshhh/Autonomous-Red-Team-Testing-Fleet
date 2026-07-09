"""LangSmith tracing (locked observability decision).

LangChain/LangGraph auto-trace every model call once LANGCHAIN_TRACING_V2 and
LANGCHAIN_API_KEY are set in the environment — no code changes needed at each
call site. This module just makes that config explicit and inspectable
instead of silent ambient env-var magic, and sets a stable project name.
"""

from __future__ import annotations

import os

from dotenv import load_dotenv

load_dotenv()

PROJECT_NAME = "redteam-fleet"

os.environ.setdefault("LANGCHAIN_PROJECT", PROJECT_NAME)


def tracing_status() -> dict:
    """Reports whether tracing is actually active, for health checks / CLI diagnostics."""
    enabled = os.environ.get("LANGCHAIN_TRACING_V2", "").lower() == "true"
    api_key_set = bool(os.environ.get("LANGCHAIN_API_KEY") or os.environ.get("LANGSMITH_API_KEY"))
    return {
        "enabled": enabled and api_key_set,
        "tracing_v2_flag": enabled,
        "api_key_set": api_key_set,
        "project": os.environ.get("LANGCHAIN_PROJECT", PROJECT_NAME),
    }
