"""FastAPI backend — the single API both the CLI and web dashboard talk to.

No business logic lives here: this layer only wires HTTP/SSE around the
existing graph, allowlist, and reports_store modules.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime
from typing import Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel

from src.api import reports_store
from src.graph.build import build_graph
from src.persistence import sqlite_checkpointer
from src.safety.allowlist import UnauthorizedTargetError, add_entry, load_allowlist, remove_entry
from src.tracing import tracing_status

app = FastAPI(title="Autonomous Red-Team Testing Fleet")

# Dev-permissive CORS so the web dashboard (separate origin, e.g. Vite on :5173)
# can call this API. Tighten allow_origins to the deployed dashboard's real
# origin before this goes anywhere near production.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(UnauthorizedTargetError)
def unauthorized_target_handler(request: Request, exc: UnauthorizedTargetError):
    return JSONResponse(status_code=403, content={"detail": str(exc)})


class ScanRequest(BaseModel):
    target: str


class AllowlistEntryRequest(BaseModel):
    host: str
    note: Optional[str] = None
    expires: Optional[str] = None  # YYYY-MM-DD


def _initial_state(target: str) -> dict:
    return {
        "target": target,
        "recon_findings": [],
        "planned_tests": [],
        "scan_results": [],
        "report": [],
        "attack_chains": [],
        "iteration": 0,
        "stage": "recon",
    }


@app.get("/health")
def health():
    return {"status": "ok", "tracing": tracing_status()}


@app.post("/scan")
def run_scan(request: ScanRequest):
    """Blocking: runs the full pipeline and returns the final report."""
    thread_id = f"{request.target}-{uuid.uuid4().hex[:8]}"
    with sqlite_checkpointer() as checkpointer:
        graph = build_graph(checkpointer)
        config = {"configurable": {"thread_id": thread_id}}
        final_state = graph.invoke(_initial_state(request.target), config=config)

    report_id = reports_store.save_report(
        target=request.target,
        thread_id=thread_id,
        report=final_state["report"],
        attack_chains=final_state["attack_chains"],
    )
    return {
        "report_id": report_id,
        "thread_id": thread_id,
        "target": request.target,
        "report": final_state["report"],
        "attack_chains": final_state["attack_chains"],
    }


@app.get("/scan/stream")
def stream_scan(target: str):
    """SSE: streams each stage's state as the pipeline runs, then persists the final report."""

    def event_source():
        thread_id = f"{target}-{uuid.uuid4().hex[:8]}"
        with sqlite_checkpointer() as checkpointer:
            graph = build_graph(checkpointer)
            config = {"configurable": {"thread_id": thread_id}}
            final_state = None
            for state in graph.stream(_initial_state(target), config=config, stream_mode="values"):
                final_state = state
                yield f"data: {json.dumps({'stage': state['stage'], 'state': state})}\n\n"

        if final_state is not None:
            report_id = reports_store.save_report(
                target=target,
                thread_id=thread_id,
                report=final_state["report"],
                attack_chains=final_state["attack_chains"],
            )
            yield f"data: {json.dumps({'stage': 'persisted', 'report_id': report_id})}\n\n"

    return StreamingResponse(event_source(), media_type="text/event-stream")


@app.get("/reports")
def get_reports():
    return reports_store.list_reports()


@app.get("/reports/{report_id}")
def get_report(report_id: int):
    report = reports_store.get_report(report_id)
    if report is None:
        raise HTTPException(status_code=404, detail="report not found")
    return report


@app.get("/allowlist")
def get_allowlist():
    entries = load_allowlist()
    return [
        {"host": e.host, "note": e.note, "expires": e.expires.isoformat() if e.expires else None}
        for e in entries
    ]


@app.post("/allowlist")
def post_allowlist(entry: AllowlistEntryRequest):
    expires = datetime.strptime(entry.expires, "%Y-%m-%d").date() if entry.expires else None
    add_entry(entry.host, note=entry.note, expires=expires)
    return get_allowlist()


@app.delete("/allowlist/{host:path}")
def delete_allowlist(host: str):
    removed = remove_entry(host)
    if not removed:
        raise HTTPException(status_code=404, detail=f"'{host}' not found in allowlist")
    return get_allowlist()
