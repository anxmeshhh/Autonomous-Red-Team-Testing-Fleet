"""Lightweight report history — separate from LangGraph's own checkpoint DB.

LangGraph checkpoints are keyed by thread_id and store full graph state for
resuming a run; this store is just a simple, queryable log of completed scans
for the /reports API (list past scans, fetch one by id).
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_DB_PATH = Path(__file__).resolve().parents[2] / "data" / "reports.sqlite"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    thread_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    report_json TEXT NOT NULL,
    attack_chains_json TEXT NOT NULL
);
"""


def _resolve_path(path: Path | str | None) -> Path:
    # resolved at call time, not baked into a function's default arg at def time — see
    # src/safety/allowlist.py for why this matters for testability
    return Path(path) if path is not None else DEFAULT_DB_PATH


def _connect(path: Path | str | None) -> sqlite3.Connection:
    path = _resolve_path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.execute(_SCHEMA)
    return conn


def save_report(
    target: str,
    thread_id: str,
    report: list[dict],
    attack_chains: list[str],
    path: Path | str | None = None,
) -> int:
    with _connect(path) as conn:
        cursor = conn.execute(
            "INSERT INTO reports (target, thread_id, created_at, report_json, attack_chains_json) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                target,
                thread_id,
                datetime.now(timezone.utc).isoformat(),
                json.dumps(report),
                json.dumps(attack_chains),
            ),
        )
        return cursor.lastrowid


def list_reports(path: Path | str | None = None) -> list[dict]:
    with _connect(path) as conn:
        rows = conn.execute(
            "SELECT id, target, thread_id, created_at, report_json FROM reports ORDER BY id DESC"
        ).fetchall()
    return [
        {
            "id": row[0],
            "target": row[1],
            "thread_id": row[2],
            "created_at": row[3],
            "finding_count": len(json.loads(row[4])),
        }
        for row in rows
    ]


def get_report(report_id: int, path: Path | str | None = None) -> dict | None:
    with _connect(path) as conn:
        row = conn.execute(
            "SELECT id, target, thread_id, created_at, report_json, attack_chains_json "
            "FROM reports WHERE id = ?",
            (report_id,),
        ).fetchone()
    if row is None:
        return None
    return {
        "id": row[0],
        "target": row[1],
        "thread_id": row[2],
        "created_at": row[3],
        "report": json.loads(row[4]),
        "attack_chains": json.loads(row[5]),
    }
