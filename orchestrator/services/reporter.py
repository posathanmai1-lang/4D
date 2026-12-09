"""
4D Report Generation Engine (PHASE 7).
Produces operator-grade Markdown and SARIF 2.1.0 outputs.
Applies rigorous redaction of PII, tokens, and credentials.
"""

from __future__ import annotations

import datetime
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from services import db, critic


REPORTS_DIR = Path(__file__).resolve().parent.parent / "reports"


def sanitize_slug(target: str) -> str:
    cleaned = re.sub(r"^https?://", "", target.lower())
    cleaned = re.sub(r"[^a-z0-9_-]", "_", cleaned)
    return cleaned.strip("_")


def redact_sensitive(text: str) -> str:
    """
    Pass over evidence, headers, and logs to strip secrets and PII.
    """
    if not text:
        return ""
    # Redact Authorization header values
    text = re.sub(r"(Authorization:\s*(?:Bearer|Basic)\s+)[^\r\n]+", r"\1[REDACTED_SECRET]", text, flags=re.IGNORECASE)
    # Redact Bearer tokens in URLs/params
    text = re.sub(r"(bearer=)[^&\s]+", r"\1[REDACTED_TOKEN]", text, flags=re.IGNORECASE)
    # Redact password params
    text = re.sub(r"(password=)[^&\s]+", r"\1[REDACTED_PASSWORD]", text, flags=re.IGNORECASE)
    # Redact email addresses
    text = re.sub(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,7}\b", "[REDACTED_EMAIL]", text)
    # Redact JWTs
    text = re.sub(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b", "[REDACTED_JWT]", text)
    # Redact API keys and Cookie headers
    text = re.sub(r"((?:api[_-]?key|x-api-key|apikey)\s*[:=]\s*)[^&\s;\r\n]+", r"\1[REDACTED_API_KEY]", text, flags=re.IGNORECASE)
    text = re.sub(r"((?:Set-Cookie|Cookie):\s*)[^\r\n]+", r"\1[REDACTED_COOKIE_HEADER]", text, flags=re.IGNORECASE)
    # Redact session cookies
    text = re.sub(r"((?:session|token|jwt|auth|sid)=)[^;\s&]+", r"\1[REDACTED_SESSION]", text, flags=re.IGNORECASE)
    return text


def generate_poc_curl(target: str, finding: dict[str, Any]) -> str:
    origin = target.rstrip("/")
    route = finding.get("route", "/")
    evidence = finding.get("evidence", "")
    payload_match = re.search(r"payload:\s*'([^']+)'|probe:\s*'([^']+)'", evidence)
    payload = (payload_match.group(1) or payload_match.group(2)) if payload_match else None
    
    if payload:
        if "=" in payload:
            return f"curl -i -s -k '{origin}{route}?{payload}'"
        else:
            return f"curl -i -s -k '{origin}{route}' -d '{payload}'"
    return f"curl -i -s -k '{origin}{route}'"


def calculate_cvss(severity: str, vuln_type: str) -> float:
    # Deterministic CVSS v3.1 base scoring
    mapping = {
        "sqli_error": 8.6,
        "sqli": 8.6,
        "auth_boundary": 7.5,
        "idor": 7.5,
        "bola": 7.5,
        "reflected_xss": 6.1,
        "xss": 6.1,
        "open_redirect": 6.1,
        "missing_security_headers": 3.1,
        "waf_detected": 0.0,
        "info_leak": 4.3,
    }
    if vuln_type.lower() in mapping:
        return mapping[vuln_type.lower()]
    base = {
        "critical": 9.8,
        "high": 7.5,
        "medium": 5.3,
        "low": 3.1,
        "info": 0.0
    }.get(severity.lower(), 3.0)
    return base



def get_patch_guidance(vuln_type: str) -> str:
    guidance = {
        "missing_security_headers": (
            "1. Configure web server or reverse proxy to inject defensive headers:\n"
            "   - `Content-Security-Policy: default-src 'self'`\n"
            "   - `X-Content-Type-Options: nosniff`\n"
            "   - `X-Frame-Options: DENY`\n"
            "   - `Strict-Transport-Security: max-age=31536000; includeSubDomains`\n"
            "2. Validate headers across all response codes including error handlers."
        ),
        "auth_boundary": (
            "1. Enforce strict server-side authorization checks on all mutating methods.\n"
            "2. Implement role-based access control (RBAC) middleware before request dispatch.\n"
            "3. Reject unauthenticated requests with HTTP 401 and unauthorized requests with HTTP 403."
        ),
        "sqli": (
            "1. Utilize parameterized queries / prepared statements for all database access.\n"
            "2. Enforce strict input validation and type checking on parameter inputs."
        ),
        "sqli_error": (
            "1. Replace string-interpolated SQL with parameterized queries / prepared statements.\n"
            "2. Suppress raw database error messages in production responses and enforce least-privilege DB roles."
        ),
        "xss": (
            "1. Contextually encode all user-supplied outputs before HTML/JS rendering.\n"
            "2. Enforce a robust Content Security Policy preventing inline script execution."
        ),
        "reflected_xss": (
            "1. Apply context-aware output encoding (HTML body, attribute, JS) for every reflected parameter.\n"
            "2. Enforce a strict Content-Security-Policy (CSP) disallowing unsafe-inline scripts and set HttpOnly on session cookies."
        ),
        "open_redirect": (
            "1. Validate redirect targets against a strict server-side allowlist of relative paths or trusted hosts.\n"
            "2. Reject protocol-relative URLs (//host) and external authorities in redirect parameters."
        ),
        "info_leak": (
            "1. Strip or normalize verbose Server / X-Powered-By version banners at the edge proxy or web server.\n"
            "2. Disable debug stack traces and verbose error responses in production."
        ),
        "idor": (
            "1. Enforce object-level ownership checks on the server using the authenticated session subject for every request.\n"
            "2. Avoid trusting client-supplied object IDs without authorization middleware."
        ),
        "bola": (
            "1. Enforce object-level ownership checks on the server using the authenticated session subject for every request.\n"
            "2. Log and alert on repeated cross-tenant object access denials."
        ),
        "business_logic": (
            "1. Implement server-side state machine verification on multi-step workflows.\n"
            "2. Require re-authentication or CSRF token validation on sensitive state updates."
        ),
    }
    return guidance.get(vuln_type, "Enforce defensive validation, strict authentication gates, and principle of least privilege.")


async def generate_markdown_report(target: str) -> Tuple[str, Path]:
    ledger = await db.get_ledger(target)
    task_logs = await db.get_task_logs(target)
    now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    slug = sanitize_slug(target)
    filename = f"{slug}-{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d-%H%M%S')}.md"
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    report_path = REPORTS_DIR / filename

    routes = ledger.get("routes", []) or []
    findings = ledger.get("findings", []) or []
    auth_states = ledger.get("auth_states", ["anon"]) or ["anon"]

    # Calculate overall metrics
    total_routes = len(routes)
    total_tested_routes = sum(1 for r in routes if len(r.get("tested", [])) > 0)
    scores = [r.get("coverage_score", 0.0) for r in routes]
    avg_coverage = (sum(scores) / len(scores)) if scores else 0.0
    coverage_pct = f"{round(avg_coverage * 100, 1)}%"

    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    verified_findings = sorted(
        [f for f in findings if f.get("verified") is True],
        key=lambda f: (severity_rank.get((f.get("severity") or "info").lower(), 99), f.get("route", ""), f.get("id", "")),
    )
    false_positives = [f for f in findings if f.get("verified") is False]
    unverified_findings = [f for f in findings if f.get("verified") is None]

    lines = []
    lines.append(f"# 4D Enterprise Coverage & Security Assessment Report")
    lines.append(f"**Target:** `{target}`  ")
    lines.append(f"**Generated:** `{now_str}`  ")
    lines.append(f"**Scope Authorization Status:** `{'VERIFIED' if ledger.get('scope_verified') else 'TEST OVERRIDE / UNVERIFIED'}`  ")
    lines.append("")

    # Executive Summary
    lines.append("## 1. Executive Summary")
    lines.append(
        f"4D executed an automated, depth-first coverage audit across **{total_routes} routes** mapped on `{target}`. "
        f"The audit walked route-by-route combinations across methods, authentication contexts, and input parameters, "
        f"achieving an aggregate coverage depth of **{coverage_pct}**."
    )
    lines.append("")
    lines.append(f"- **Total Endpoints Audited:** {total_routes}")
    lines.append(f"- **Coverage Score:** {coverage_pct}")
    lines.append(f"- **Candidate Findings:** {len(findings)}")
    lines.append(f"- **Replay-Verified Findings (Included Below):** {len(verified_findings)}")
    lines.append(f"- **False Positives Filtered Out:** {len(false_positives)}")
    lines.append(f"- **Unverified Pending Replay:** {len(unverified_findings)}")
    lines.append("")

    # Top Risks
    lines.append("### Key Risks Identified")
    if verified_findings:
        for idx, vf in enumerate(verified_findings[:3], 1):
            lines.append(f"{idx}. **{vf.get('type').replace('_', ' ').title()}** on `{vf.get('route')}` ({vf.get('severity').upper()}) — {redact_sensitive(vf.get('evidence'))}")
    else:
        lines.append("- No critical or high exploit surfaces reproduced; standard configuration hardening recommended.")
    lines.append("")

    # Coverage Map
    lines.append("## 2. Route Coverage Map")
    lines.append("| Route | Methods | Params | Tests Recorded | Coverage Score |")
    lines.append("| :--- | :--- | :--- | :--- | :--- |")
    for r in routes:
        m_str = ", ".join(r.get("methods", []))
        p_str = ", ".join(r.get("params", [])) if r.get("params") else "—"
        test_cnt = len(r.get("tested", []))
        score_pct = f"{round(r.get('coverage_score', 0.0) * 100)}%"
        lines.append(f"| `{r.get('path')}` | {m_str} | {p_str} | {test_cnt} | **{score_pct}** |")
    lines.append("")

    # Findings Table (strictly verified findings per 4D reporting contract)
    lines.append("## 3. Findings Summary (Verified Only)")
    if verified_findings:
        lines.append("| ID | Route | Vulnerability Class | Severity | CVSS | Verified |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for f in verified_findings:
            cvss = calculate_cvss(f.get("severity", "low"), f.get("type", ""))
            v_badge = "YES (Confirmed)"
            lines.append(f"| `{f.get('id')}` | `{f.get('route')}` | {f.get('type')} | {f.get('severity').upper()} | {cvss} | {v_badge} |")
        lines.append("")

        lines.append("## 4. Finding Details & Remediation Guidance")
        for f in verified_findings:
            lines.append(f"### Finding {f.get('id')}: {f.get('type').replace('_', ' ').title()} on `{f.get('route')}`")
            lines.append(f"- **Severity:** `{f.get('severity').upper()}` (CVSS: {calculate_cvss(f.get('severity'), f.get('type'))})")
            lines.append(f"- **Replay Verification:** `{f.get('verified')}`")
            if f.get("verification_details"):
                lines.append(f"- **Verification Evidence:** {redact_sensitive(f.get('verification_details'))}")
            lines.append(f"- **Evidence Observed:** {redact_sensitive(f.get('evidence'))}")
            lines.append("")
            poc_cmd = generate_poc_curl(target, f)
            lines.append("**Reproducible Proof-of-Concept:**")
            lines.append(f"```bash\n{poc_cmd}\n```")
            lines.append("")
            lines.append("**Remediation Steps:**")
            lines.append(get_patch_guidance(f.get("type")))
            lines.append("")
    else:
        lines.append("No security vulnerabilities detected during the scan window.")
        lines.append("")

    # Methodology
    lines.append("## 5. Scope & Methodology Statement")
    lines.append(
        "This assessment was performed strictly using 4D's non-destructive pentest engine under enterprise defensive scope. "
        "All tests adhered to the following non-negotiable guardrails:\n"
        "- **Safe Mode Guardrail:** State-changing methods (POST, PUT, DELETE, PATCH) were restricted from active mutation unless explicitly released.\n"
        "- **Rate Limiting:** Regulated at max 5 requests/sec with exponential backoff on server pressure signals.\n"
        "- **Data Plane Isolation:** No credentials, cookies values, or PII were stored or transmitted.\n"
        "- **Coverage Guarantee:** Evaluated route exhaustiveness across discoverable (method × auth × param) vectors."
    )
    lines.append("")

    # Appendix: Task Log
    lines.append("## 6. Appendix — Task Execution Audit Log")
    lines.append(f"Recorded **{len(task_logs)} execution events** in immutable audit log.")
    lines.append("")
    lines.append("| Task ID | Method | Route | Status | Depth | HTTP Status | Duration | Unlock / Note |")
    lines.append("| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |")
    for tl in task_logs[:100]:
        code = tl.get("response_code") or "—"
        dur = f"{tl.get('duration_ms')}ms" if tl.get("duration_ms") is not None else "—"
        unlock = f"`{tl.get('unlock_id')}`" if tl.get("unlock_id") else (tl.get("reason") or "—")
        lines.append(f"| `{tl.get('task_id')}` | {tl.get('method')} | `{tl.get('route')}` | {tl.get('status')} | {tl.get('depth')} | {code} | {dur} | {unlock} |")

    content = "\n".join(lines)
    report_path.write_text(content, encoding="utf-8")
    return content, report_path


async def generate_sarif_report(target: str) -> Path:
    ledger = await db.get_ledger(target)
    slug = sanitize_slug(target)
    filename = f"{slug}-{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d-%H%M%S')}.sarif"
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    report_path = REPORTS_DIR / filename

    all_findings = ledger.get("findings", []) or []
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings = sorted(
        [f for f in all_findings if f.get("verified") is True],
        key=lambda f: (severity_rank.get((f.get("severity") or "info").lower(), 99), f.get("route", ""), f.get("id", "")),
    )

    sarif_rules = []
    sarif_results = []

    seen_rules = set()
    for f in findings:
        rule_id = f"4D-{f.get('type', 'SEC').upper().replace('_', '-')}"
        if rule_id not in seen_rules:
            seen_rules.add(rule_id)
            sarif_rules.append({
                "id": rule_id,
                "name": f.get("type"),
                "shortDescription": {
                    "text": f"4D Security Probe: {f.get('type').replace('_', ' ').title()}"
                },
                "helpUri": f"https://cwe.mitre.org",
                "defaultConfiguration": {
                    "level": "error" if f.get("severity") in {"critical", "high"} else "warning"
                }
            })

        sarif_results.append({
            "ruleId": rule_id,
            "level": "error" if f.get("severity") in {"critical", "high"} else "warning",
            "message": {
                "text": redact_sensitive(f.get("evidence", "Security vulnerability observed."))
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": f"{target}{f.get('route', '/')}"
                        }
                    }
                }
            ]
        })

    sarif_doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "4D-Coverage-Engine",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/4D-Security/4D",
                        "rules": sarif_rules
                    }
                },
                "results": sarif_results
            }
        ]
    }

    report_path.write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")
    return report_path


async def get_latest_markdown_report(target: str) -> Optional[str]:
    slug = sanitize_slug(target)
    if not REPORTS_DIR.exists():
        return None
    matches = sorted(list(REPORTS_DIR.glob(f"{slug}-*.md")), key=lambda p: p.stat().st_mtime, reverse=True)
    if matches:
        return matches[0].read_text(encoding="utf-8")
    # Fallback to any recent md report
    all_reports = sorted(list(REPORTS_DIR.glob("*.md")), key=lambda p: p.stat().st_mtime, reverse=True)
    if all_reports:
        return all_reports[0].read_text(encoding="utf-8")
    return None
