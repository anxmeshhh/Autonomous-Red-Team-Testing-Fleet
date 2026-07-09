"""SQLite checkpointing so a scan's state survives a process restart.

Swap for Postgres later (locked decision: SQLite now -> Postgres before
production) without changing callers — they only ever get a checkpointer
via `sqlite_checkpointer()` and pass it to `build_graph()`.
"""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path

from langgraph.checkpoint.sqlite import SqliteSaver

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "checkpoints.sqlite"


@contextmanager
def sqlite_checkpointer(path: Path | str | None = None):
    # resolved at call time, not baked into the default arg at def time, so tests can
    # monkeypatch DEFAULT_DB_PATH without risk of touching the real checkpoint file
    path = Path(path) if path is not None else DEFAULT_DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    with SqliteSaver.from_conn_string(str(path)) as checkpointer:
        yield checkpointer
