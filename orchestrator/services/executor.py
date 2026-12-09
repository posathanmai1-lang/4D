"""
4D Attack Engine / Task Executor (PHASE 5 & FIXES 1 & 4).
Executes TaskBatches against scope-verified targets.
Enforces Scope gate, Time-boxed Safe mode unlock checks, Token Bucket rate limiting,
full exception diagnostics logging (error_detail), and ledger coverage recomputation.
"""

from __future__ import annotations

import hashlib
import time
import traceback
from typing import Any, Dict, List, Optional
import httpx

from models import Task, TaskBatch
from services import db, scope, rate_limit, critic
from services import payloads as payload_lib

USER_AGENT = "4D-Pentest/0.1 (+enterprise-authorized-scan)"


def _stable_finding_id(prefix: str, key: str) -> str:
    """Deterministic finding ID stable across process restarts."""
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:8].upper()
    return f"F-{prefix}-{digest}"


async def execute_task(target: str, task: Task, client: httpx.AsyncClient) -> Dict[str, Any]:
    """
    Execute a single task with guardrails, diagnostics, and unlock evaluation.
    """
    origin = target.rstrip("/")
    method = task.method.upper()
    route = task.route if task.route.startswith("/") else f"/{task.route}"
    url = f"{origin}{route}"

    clean_param = None
    if task.payload:
        if "=" in task.payload:
            clean_param = task.payload.split("=")[0].strip()
        else:
            clean_param = task.payload.strip()

    unlock_id: Optional[str] = None
    is_state_changing = method in {"POST", "PUT", "DELETE", "PATCH"}

    # Check for active time-boxed safe-mode unlock (FIX 4)
    if is_state_changing and task.safe_mode:
        active_unlock = await db.get_active_unlock(origin, task.vuln_class)
        if active_unlock:
            unlock_id = active_unlock["unlock_id"]
        else:
            reason = "safe_mode: state-changing method blocked by default guardrail"
            await db.log_task_execution(
                target=origin,
                task_id=task.id,
                method=method,
                route=task.route,
                payload=task.payload,
                status="blocked",
                depth="none",
                reason=reason,
                error_detail=None,
                unlock_id=None,
                response_code=None,
                response_size=None,
                duration_ms=0.0,
            )
            await db.record_route_test(
                target=origin,
                route_path=task.route,
                method=method,
                auth=task.auth,
                param=clean_param,
                status=None,
                depth="none",
            )
            return {
                "task_id": task.id,
                "route": task.route,
                "method": method,
                "status": "blocked",
                "depth": "none",
                "reason": reason,
                "unlock_id": None,
            }

    # Acquire rate limit token
    await rate_limit.acquire(origin)

    start_time = time.monotonic()
    response_code = None
    response_size = None
    error_reason = None
    error_detail_str = None
    depth = "full"
    status_str = "executed"

    try:
        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "*/*",
        }

        # Ephemeral Session Cookie Injection for user/admin tasks
        if task.auth in {"user", "admin"}:
            try:
                import main
                sess_cookie = main.get_session_cookie(origin)
                if sess_cookie:
                    headers["Cookie"] = sess_cookie
            except Exception:
                pass

        params_dict = {}
        data_body = None

        if method == "GET" and task.payload:
            for pair in task.payload.split("&"):
                if "=" in pair:
                    k, v = pair.split("=", 1)
                    params_dict[k] = v
        elif is_state_changing and task.payload:
            # Send payload as form urlencoded
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            data_body = task.payload

        resp = await client.request(
            method=method,
            url=url,
            params=params_dict if params_dict else None,
            data=data_body,
            headers=headers,
            timeout=10.0,
            follow_redirects=False,
        )
        duration_ms = round((time.monotonic() - start_time) * 1000, 2)
        response_code = resp.status_code
        response_size = len(resp.content)

        # Depth semantics evaluation (PHASE 9 FIX 1 & STEP 2)
        if response_code in {200, 201, 202, 204}:
            # Soft-404 detection against canary baseline
            canary = await db.get_target_canary(origin)
            is_soft_404 = False
            if canary and response_code == 200:
                c_len = canary.get("content_length", 0)
                c_title = canary.get("title", "")
                body_len = len(resp.text)
                if c_len > 0 and abs(body_len - c_len) / max(c_len, 1) < 0.05:
                    if c_title and c_title in resp.text:
                        is_soft_404 = True
            if is_soft_404:
                depth = "none"
                status_str = "executed"
                error_reason = "soft_404_detected"
            else:
                depth = "full"
                status_str = "executed"
        elif response_code in {301, 302, 303, 307, 308}:
            depth = "full"
            status_str = "executed"
            loc = resp.headers.get("Location") or resp.headers.get("location") or ""
            error_reason = f"redirect: {loc}" if loc else "redirect"
        elif response_code in {400, 401, 403, 422}:
            body_text = resp.text.strip() if resp.text else ""
            if len(body_text) >= 10:
                depth = "full"
                status_str = "executed"
            else:
                depth = "none"
                status_str = "executed"
                error_reason = "trivial_response_body"
        elif response_code == 404:
            depth = "none"
            status_str = "executed"
            error_reason = "route_not_found"
        elif response_code == 405:
            depth = "untestable"
            status_str = "executed"
            error_reason = "method_not_allowed"
        elif response_code == 501:
            depth = "none"
            status_str = "executed"
            error_reason = "not_implemented"
        elif 500 <= response_code <= 599:
            depth = "none"
            status_str = "executed"
            error_reason = "server_error"
        else:
            depth = "none"
            status_str = "executed"
            error_reason = f"http_{response_code}"

        # WAF Signature Detection & Adaptive Backoff
        resp_headers_lower = {k.lower(): v for k, v in resp.headers.items()}
        has_waf_header = any(h in resp_headers_lower for h in ["cf-ray", "x-amz-cf-id", "x-akamai-request-id", "x-sucuri-id", "x-imperva"])
        server_val = resp_headers_lower.get("server", "").lower()
        has_waf_server = any(w in server_val for w in ["cloudflare", "akamai", "awselb", "cloudfront"])
        text_sample = resp.text[:1000] if resp.text else ""
        has_waf_body = any(phrase in text_sample for phrase in [
            "Attention Required! | Cloudflare",
            "Cloudflare Ray ID",
            "Security Check by Cloudflare",
            "AWS WAF",
            "Imperva"
        ])
        if (has_waf_header or has_waf_server or has_waf_body) and response_code in {403, 429, 503}:
            depth = "none"
            status_str = "waf_blocked"
            error_reason = "target_protected_by_waf"
            rate_limit.trigger_waf_throttle(origin, delay_sec=3.0)
            det_finding_id = _stable_finding_id("WAF", f"{origin}")
            await db.upsert_finding(
                target=origin,
                finding_id=det_finding_id,
                route=task.route,
                vuln_type="waf_detected",
                severity="info",
                evidence=f"Target protected by WAF. Request blocked on route '{task.route}' (HTTP {response_code}). Scanner throttled to 0.33 RPS.",
                verified=True,
                verification_details="WAF challenge/block header or signature detected on HTTP 403/429/503 response.",
            )

        if response_code in {429, 503}:
            retry_header = resp.headers.get("Retry-After")
            retry_sec = float(retry_header) if retry_header and retry_header.isdigit() else 3.0
            rate_limit.backoff(origin, retry_sec)

        await perform_passive_checks(origin, task.route, resp)

        # Payload-based vulnerability detection (FIX 2)
        v_norm = "sqli_error" if task.vuln_class in ("sqli", "sqli_error") else ("reflected_xss" if task.vuln_class in ("xss", "reflected_xss") else task.vuln_class)
        if (v_norm in payload_lib.PAYLOADS or task.vuln_class in payload_lib.PAYLOADS) and task.payload:
            detection = payload_lib.detect_vulnerability(v_norm, resp, task.payload)
            
            if detection:
                det_type, det_severity, det_evidence = detection
                det_finding_id = _stable_finding_id(det_type.upper(), f"{origin}|{task.route}|{det_type}|{clean_param or task.payload}")
                await db.upsert_finding(
                    target=origin,
                    finding_id=det_finding_id,
                    route=task.route,
                    vuln_type=det_type,
                    severity=det_severity,
                    evidence=det_evidence,
                    verified=None,
                    verification_details=None,
                )

    except httpx.TimeoutException as exc:
        duration_ms = round((time.monotonic() - start_time) * 1000, 2)
        status_str = "timeout"
        depth = "none"
        error_reason = f"timeout: {exc}"
        error_detail_str = f"httpx.TimeoutException: {str(exc)}\n{traceback.format_exc()}"
    except httpx.ConnectError as exc:
        duration_ms = round((time.monotonic() - start_time) * 1000, 2)
        status_str = "connection_error"
        depth = "none"
        error_reason = f"connection_error: {exc}"
        error_detail_str = f"httpx.ConnectError: {str(exc)}\n{traceback.format_exc()}"
    except Exception as exc:
        duration_ms = round((time.monotonic() - start_time) * 1000, 2)
        status_str = "error"
        depth = "none"
        error_reason = f"{type(exc).__name__}: {str(exc)}"
        error_detail_str = f"{type(exc).__name__}: {str(exc)}\n{traceback.format_exc()}"

    # Audit everything with error_detail and unlock_id
    _payload_used = task.payload if task.vuln_class in payload_lib.PAYLOADS else None
    await db.log_task_execution(
        target=origin,
        task_id=task.id,
        method=method,
        route=task.route,
        payload=task.payload,
        status=status_str,
        depth=depth,
        reason=error_reason,
        error_detail=error_detail_str,
        unlock_id=unlock_id,
        response_code=response_code,
        response_size=response_size,
        duration_ms=duration_ms,
        payload_used=_payload_used,
    )

    # Route test recording
    await db.record_route_test(
        target=origin,
        route_path=task.route,
        method=method,
        auth=task.auth,
        param=clean_param,
        status=response_code,
        depth=depth,
    )

    return {
        "task_id": task.id,
        "route": task.route,
        "method": method,
        "status": status_str,
        "depth": depth,
        "response_code": response_code,
        "duration_ms": duration_ms,
        "reason": error_reason,
        "unlock_id": unlock_id,
    }


async def perform_passive_checks(target: str, route: str, resp: httpx.Response) -> None:
    headers_lower = {k.lower(): v for k, v in resp.headers.items()}
    missing_headers = []

    if "content-security-policy" not in headers_lower:
        missing_headers.append("Content-Security-Policy")
    if "x-content-type-options" not in headers_lower:
        missing_headers.append("X-Content-Type-Options")
    if "x-frame-options" not in headers_lower and "content-security-policy" not in headers_lower:
        missing_headers.append("X-Frame-Options")
    if target.startswith("https://") and "strict-transport-security" not in headers_lower:
        missing_headers.append("Strict-Transport-Security")

    if missing_headers and resp.status_code == 200:
        finding_id = _stable_finding_id("HDR", f"{target}|{route}")
        evidence = f"HTTP {resp.status_code} on {route} missing standard defensive security headers: {', '.join(missing_headers)}"
        await db.upsert_finding(
            target=target,
            finding_id=finding_id,
            route=route,
            vuln_type="missing_security_headers",
            severity="low",
            evidence=evidence,
            verified=None,
            verification_details=None,
        )

    if "server" in headers_lower:
        server_val = headers_lower["server"]
        finding_id = _stable_finding_id("INF", f"{target}|{route}")
        evidence = f"HTTP response on {route} discloses infrastructure server banner: Server: {server_val}"
        await db.upsert_finding(
            target=target,
            finding_id=finding_id,
            route=route,
            vuln_type="info_leak",
            severity="info",
            evidence=evidence,
            verified=None,
            verification_details=None,
        )


async def execute_batch(
    target: str,
    batch: TaskBatch,
    progress_callback: Optional[Any] = None
) -> Dict[str, Any]:
    """
    Executes all tasks in the batch against the target.
    Optionally calls progress_callback(done_count, total_count, last_result) for background jobs.
    """
    origin = scope.assert_in_scope(target)

    is_verified = await scope.is_target_verified_db(origin)
    if not is_verified:
        raise PermissionError(
            f"Scope gate: target {origin} is not scope verified (scope_verified=false). Active testing forbidden."
        )

    results = []
    executed_count = 0
    blocked_count = 0

    limits = httpx.Limits(max_connections=5, max_keepalive_connections=2)
    async with httpx.AsyncClient(limits=limits) as client:
        for idx, task in enumerate(batch.tasks, 1):
            res = await execute_task(origin, task, client)
            results.append(res)
            if res["status"] == "blocked":
                blocked_count += 1
            else:
                executed_count += 1

            if progress_callback:
                await progress_callback(idx, len(batch.tasks), res)

    ledger = await db.get_ledger(origin)
    auth_states = ledger.get("auth_states", ["anon"]) or ["anon"]
    for route in ledger.get("routes", []):
        combos = critic.enumerate_combinations(route, auth_states)
        new_score = critic.calculate_route_coverage(combos)
        await db.update_route_coverage(origin, route["path"], new_score)

    updated_ledger = await db.get_ledger(origin)
    return {
        "ok": True,
        "target": origin,
        "round": batch.round,
        "total_tasks": len(batch.tasks),
        "executed": executed_count,
        "blocked_by_safe_mode": blocked_count,
        "results": results,
        "ledger": updated_ledger,
    }
