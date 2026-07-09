"""Researcher node: real recon logic — port scan + HTTP fingerprinting."""

from src.safety.allowlist import require_authorized
from src.state import FleetState
from src.tools.recon import http_fingerprint, port_scan

WEB_PORTS = {80, 443, 8080, 8443}


def researcher_node(state: FleetState) -> FleetState:
    target = state["target"]
    require_authorized(target)

    findings = []

    scan_results = port_scan(target)
    for result in scan_results:
        if not result["open"]:
            continue
        detail = f"port {result['port']} open"
        if result["banner"]:
            detail += f" (banner: {result['banner']})"
        findings.append({"kind": "open_port", "detail": detail, "source_host": target})

        if result["port"] in WEB_PORTS:
            fingerprint = http_fingerprint(target, port=result["port"], use_https=result["port"] in {443, 8443})
            if fingerprint.get("reachable"):
                tech = fingerprint.get("server") or fingerprint.get("powered_by")
                if tech:
                    findings.append(
                        {
                            "kind": "tech_fingerprint",
                            "detail": f"port {result['port']}: {tech}",
                            "source_host": target,
                        }
                    )
                findings.append(
                    {
                        "kind": "http_endpoint",
                        "detail": f"http endpoint on port {result['port']} (status {fingerprint['status_code']})",
                        "source_host": target,
                    }
                )

    state["recon_findings"] = findings
    state["stage"] = "plan"
    return state
