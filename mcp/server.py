"""
4D MCP Server (FIX 5) — MCP SDK v2.x (MCPServer API)
Exposes 4D orchestrator data to Claude via stdio.

Tools:
  list_targets, get_coverage, get_gaps,
  get_findings, get_latest_report, explain_route,
  get_remediation_brief

Resources:
  ledger://{target}, report://{target}/latest

Run:
  cd /home/Thanmai/projects/4d/mcp
  source .venv/bin/activate
  python server.py
"""
from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
from mcp.server.mcpserver import MCPServer

ORCHESTRATOR_BASE = "http://localhost:8000"
_http = httpx.Client(timeout=10.0)

app = MCPServer("4d-pentest")


# ── HTTP helpers ──────────────────────────────────────────────────────────────

def _get(path: str, params: dict | None = None) -> Any:
    r = _http.get(f"{ORCHESTRATOR_BASE}{path}", params=params)
    r.raise_for_status()
    return r.json()


def _post(path: str, body: dict) -> Any:
    r = _http.post(f"{ORCHESTRATOR_BASE}{path}", json=body)
    r.raise_for_status()
    return r.json()


def _get_text(path: str, params: dict | None = None) -> str:
    r = _http.get(f"{ORCHESTRATOR_BASE}{path}", params=params)
    r.raise_for_status()
    return r.text


# ── Tools ─────────────────────────────────────────────────────────────────────

@app.tool(description="List all targets known to the 4D orchestrator with scope verification status and coverage.")
def list_targets() -> str:
    try:
        try:
            data = _get("/targets")
            targets = data.get("targets", [])
            if not targets:
                return json.dumps({"targets": [], "message": "No targets yet. Visit a target page and let 4D recon it."}, indent=2)
            return json.dumps({"targets": targets, "count": len(targets)}, indent=2)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code != 404:
                raise
        # Fallback for older orchestrator versions without /targets
        ledger = _get("/ledger")
        target = ledger.get("target", "")
        if not target:
            result = {"targets": [], "message": "No targets yet. Visit a target page and let 4D recon it."}
        else:
            result = {"targets": [{
                "target": target,
                "scope_verified": ledger.get("scope_verified", False),
                "routes": len(ledger.get("routes", [])),
                "findings": len(ledger.get("findings", [])),
                "auth_states": ledger.get("auth_states", []),
            }]}
        return json.dumps(result, indent=2)
    except Exception as e:
        return json.dumps({"error": str(e)})


@app.tool(description="Coverage summary for a target: route count, avg coverage score, per-route breakdown.")
def get_coverage(target: str) -> str:
    try:
        ledger = _get("/ledger", params={"target": target})
        routes = ledger.get("routes", [])
        if not routes:
            return json.dumps({"target": target, "routes": 0, "message": "No routes yet."})
        scores = [r.get("coverage_score", 0.0) for r in routes]
        avg = round(sum(scores) / len(scores), 4) if scores else 0.0
        result = {
            "target": target,
            "scope_verified": ledger.get("scope_verified", False),
            "auth_states": ledger.get("auth_states", []),
            "total_routes": len(routes),
            "avg_coverage_pct": f"{round(avg * 100, 1)}%",
            "fully_covered_routes": sum(1 for s in scores if s >= 1.0),
            "zero_coverage_routes": sum(1 for s in scores if s == 0.0),
            "per_route": [
                {"path": r["path"], "score": r.get("coverage_score", 0.0), "methods": r.get("methods", [])}
                for r in routes
            ],
        }
        return json.dumps(result, indent=2)
    except Exception as e:
        return json.dumps({"error": str(e)})


@app.tool(description="Return top untested (method × auth × param) combinations sorted by risk score.")
def get_gaps(target: str) -> str:
    try:
        plan = _post("/plan", {"target": target})
        tasks = plan.get("tasks", [])
        result = {
            "target": target,
            "reasoning": plan.get("reasoning", ""),
            "gap_count": len(tasks),
            "top_gaps": tasks[:10],
        }
        return json.dumps(result, indent=2)
    except Exception as e:
        return json.dumps({"error": str(e)})


@app.tool(description="All findings for a target with severity, evidence, and verification status.")
def get_findings(target: str) -> str:
    try:
        ledger = _get("/ledger", params={"target": target})
        findings = ledger.get("findings", [])
        by_severity: dict[str, int] = {}
        for f in findings:
            sev = f.get("severity", "info")
            by_severity[sev] = by_severity.get(sev, 0) + 1
        result = {
            "target": target,
            "total": len(findings),
            "by_severity": by_severity,
            "findings": findings,
        }
        return json.dumps(result, indent=2)
    except Exception as e:
        return json.dumps({"error": str(e)})


@app.tool(description="Retrieve the latest Markdown penetration test report for a target.")
def get_latest_report(target: str) -> str:
    try:
        report_text = _get_text("/report/latest", params={"target": target})
        return json.dumps({"target": target, "report": report_text}, indent=2)
    except Exception as e:
        return json.dumps({"error": str(e)})


@app.tool(
    description=(
        "Show all tested and untested (method × auth × param) combinations for a single route "
        "to explain why its coverage score is what it is."
    )
)
def explain_route(target: str, route: str) -> str:
    try:
        ledger = _get("/ledger", params={"target": target})
        routes = ledger.get("routes", [])
        auth_states = ledger.get("auth_states", ["anon"])
        route_data = next((r for r in routes if r["path"] == route), None)
        if not route_data:
            return json.dumps({"error": f"Route '{route}' not found for {target}"})
        tested = route_data.get("tested", [])
        params = route_data.get("params", []) or [None]
        methods = route_data.get("methods", ["GET"])
        combos = []
        for m in methods:
            for a in auth_states:
                for p in (params if params else [None]):
                    match = next(
                        (t for t in tested
                         if t["method"] == m and t["auth"] == a
                         and (t.get("param") or "").split("=")[0] == (p or "")),
                        None
                    )
                    combos.append({
                        "method": m, "auth": a, "param": p,
                        "depth": match["depth"] if match else "untested",
                        "status_code": match.get("status") if match else None,
                    })
        result = {
            "target": target,
            "route": route,
            "coverage_score": route_data.get("coverage_score", 0.0),
            "combinations": combos,
            "tested_count": sum(1 for c in combos if c["depth"] == "full"),
            "untested_count": sum(1 for c in combos if c["depth"] == "untested"),
        }
        return json.dumps(result, indent=2)
    except Exception as e:
        return json.dumps({"error": str(e)})


@app.tool(
    description=(
        "Blue-Team remediation brief for a target: returns ONLY replay-verified findings sorted by severity, "
        "grouped by vulnerability class, plus zero-coverage routes needing defensive review."
    )
)
def get_remediation_brief(target: str) -> str:
    try:
        ledger = _get("/ledger", params={"target": target})
        routes = ledger.get("routes", []) or []
        findings = ledger.get("findings", []) or []
        sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        verified = sorted(
            [f for f in findings if f.get("verified") is True],
            key=lambda f: (sev_rank.get((f.get("severity") or "info").lower(), 99), f.get("route", "")),
        )
        grouped: dict[str, list[dict[str, Any]]] = {}
        for f in verified:
            vtype = f.get("type", "unknown")
            grouped.setdefault(vtype, []).append({
                "id": f.get("id"),
                "route": f.get("route"),
                "severity": f.get("severity"),
                "verification_details": f.get("verification_details"),
            })
        zero_cov = [r["path"] for r in routes if (r.get("coverage_score") or 0.0) == 0.0]
        result = {
            "target": target,
            "scope_verified": ledger.get("scope_verified", False),
            "verified_findings_count": len(verified),
            "false_positives_filtered": sum(1 for f in findings if f.get("verified") is False),
            "unverified_pending": sum(1 for f in findings if f.get("verified") is None),
            "by_vuln_class": grouped,
            "zero_coverage_routes": zero_cov,
        }
        return json.dumps(result, indent=2)
    except Exception as e:
        return json.dumps({"error": str(e)})


# ── Resources ─────────────────────────────────────────────────────────────────

@app.resource("ledger://{target}", description="Full Contract-1 coverage ledger JSON for a target.")
def resource_ledger(target: str) -> str:
    data = _get("/ledger", params={"target": target})
    return json.dumps(data, indent=2)


@app.resource("report://{target}/latest", description="Latest Markdown penetration test report.")
def resource_report(target: str) -> str:
    return _get_text("/report/latest", params={"target": target})


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    asyncio.run(app.run_stdio_async())
