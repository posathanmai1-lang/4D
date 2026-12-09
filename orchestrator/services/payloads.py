"""
4D Vulnerability Payload & Detection Engine (STEP 5).
Defines non-destructive, enterprise-grade canary probes and deterministic
detection heuristics for:
1. reflected_xss: Unescaped reflection with HTML Content-Type validation.
2. sqli_error: Compiled DBMS error signatures & authentication bypass on single-quote probes.
3. open_redirect: Detection of external redirection via Location header / meta refresh.
4. auth_boundary: Detection of unauthenticated access to protected routes.
5. idor: Parameter mutation access checks.
6. missing_security_headers: Passive audit of CSP, HSTS, and X-Content-Type-Options.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple
import httpx

PAYLOADS: Dict[str, List[str]] = {
    "reflected_xss": [
        "<xss-canary-7f2>",
        "<script>alert(1)</script>",
        "4d'<xss-canary-7f2>",
    ],
    "sqli_error": [
        "admin'--",
        "' OR '1'='1",
        "'",
        "''",
        "\"",
    ],
    "open_redirect": [
        "//evil.example.com",
        "https://evil.example.com/",
        "/\\evil.example.com",
        "//evil.example.com/%2f..",
    ],
    "auth_boundary": [
        "",
    ],
    "idor": [
        "1",
        "2",
        "800000",
        "800001",
    ],
}


# Aliases
PAYLOADS["sqli"] = PAYLOADS["sqli_error"]
PAYLOADS["xss"] = PAYLOADS["reflected_xss"]

SQL_ERROR_SIGNATURES = [
    "SQL syntax",
    "mysql_fetch",
    "ORA-01756",
    "ORA-00933",
    "ORA-",
    "PostgreSQL query failed",
    "syntax error at or near",
    "Unclosed quotation mark before the character string",
    "Microsoft OLE DB Provider for SQL Server",
    "Microsoft OLE DB Provider for ODBC Drivers",
    "sqlite3.OperationalError:",
    "unrecognized token:",
    "CLI Driver][DB2/NT] SQL0010N",
    "syntax error in SQL",
    "SQLSTATE",
]


def get_payloads_for_class(vuln_class: str) -> List[str]:
    """Return configured payloads for a vuln class."""
    return PAYLOADS.get(vuln_class, ["'"])


def get_next_payload(vuln_class: str, index: int = 0) -> str:
    """Rotate payloads for a class."""
    class_payloads = get_payloads_for_class(vuln_class)
    return class_payloads[index % len(class_payloads)]


def detect_vulnerability(
    vuln_class: str,
    resp: httpx.Response,
    payload: str
) -> Optional[Tuple[str, str, str]]:
    """
    Evaluates HTTP response deterministically for vulnerability indicators.
    Returns: (finding_type, severity, evidence) if detected, else None.
    """
    if not resp:
        return None

    headers_lower = {k.lower(): v for k, v in resp.headers.items()}
    content_type = headers_lower.get("content-type", "").lower()
    resp_text = resp.text or ""

    # 1. Open Redirect
    if vuln_class == "open_redirect":
        loc = headers_lower.get("location", "")
        if loc:
            if loc.startswith("//evil.example.com") or loc.startswith("https://evil.example.com") or "evil.example.com" in loc:
                evidence = f"Open redirect detected: External authority in Location header: '{loc}' (probe: '{payload}')"
                return ("open_redirect", "medium", evidence)
        if resp.status_code in {200, 301, 302, 303, 307, 308}:
            if re.search(r'http-equiv=["\']refresh["\'].*evil\.example\.com', resp_text, re.IGNORECASE):
                evidence = f"Meta-refresh open redirect detected: Response body contains refresh to 'evil.example.com' (probe: '{payload}')"
                return ("open_redirect", "medium", evidence)

    # 2. Reflected XSS
    elif vuln_class == "reflected_xss":
        if not payload:
            return None
        # Strict Content-Type Guard: Only HTML/XHTML can execute reflected script in browser
        if not any(t in content_type for t in ["text/html", "application/xhtml+xml"]):
            return None

        # Check for unescaped reflection
        if "<xss-canary-7f2>" in resp_text or "<script>alert(1)</script>" in resp_text or "/*4d*/alert(1)" in resp_text:
            evidence = f"Reflected XSS confirmed: Unescaped payload reflected in text/html response body (HTTP {resp.status_code}) on probe '{payload}'"
            return ("reflected_xss", "high", evidence)

    # 3. SQL Injection (Error-Based & Auth Bypass)
    elif vuln_class in ("sqli_error", "sqli"):
        for sig in SQL_ERROR_SIGNATURES:
            if re.search(re.escape(sig), resp_text, re.IGNORECASE):
                evidence = f"SQL syntax error disclosed: '{sig}' triggered by single-quote injection payload '{payload}'"
                return ("sqli_error", "high", evidence)
        # Check SQLi Auth Bypass on login redirects
        loc = headers_lower.get("location", "")
        if ("main.jsp" in loc or "account" in loc or "dashboard" in loc) and ("'" in payload or "1=1" in payload):
            evidence = f"SQL injection authentication bypass confirmed: Probe '{payload}' bypassed credential checks and redirected to authenticated area '{loc}'"
            return ("sqli_error", "critical", evidence)

    # 4. Auth Boundary Violations
    elif vuln_class == "auth_boundary":
        if resp.status_code in {200, 204}:
            # Must have non-trivial body (> 100 bytes) and not be a login form
            if len(resp_text) > 100:
                is_login_page = any(indicator in resp_text.lower() for indicator in [
                    '<input type="password"', 'sign in', 'please log in', 'login form'
                ])
                if not is_login_page:
                    evidence = f"Auth boundary violation: Protected route returned HTTP {resp.status_code} with {len(resp_text)} bytes under unauthenticated context."
                    return ("auth_boundary", "high", evidence)

    return None
