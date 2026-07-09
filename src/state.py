"""Shared LangGraph state — the blackboard every node reads from and writes to."""

from __future__ import annotations

from typing import Literal, TypedDict


class ReconFinding(TypedDict):
    kind: Literal["open_port", "subdomain", "tech_fingerprint", "http_endpoint"]
    detail: str
    source_host: str


class PlannedTest(TypedDict):
    test_type: str  # e.g. "auth_bruteforce", "sqli", "missing_security_headers"
    target: str
    rationale: str  # why Planner picked this, tied to a ReconFinding


class ScanResult(TypedDict):
    test_type: str
    target: str
    raw_output: str
    tool_used: str


class Finding(TypedDict):
    title: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    target: str
    evidence: str
    remediation: str


class FleetState(TypedDict):
    target: str
    recon_findings: list[ReconFinding]
    planned_tests: list[PlannedTest]
    scan_results: list[ScanResult]
    report: list[Finding]
    attack_chains: list[str]
    iteration: int
    stage: Literal["recon", "plan", "execute", "review", "done"]
