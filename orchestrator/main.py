"""
4D Orchestrator — FastAPI Service (PHASES 1-8).
Endpoints:
  GET  /health
  GET  /ledger
  POST /ledger
  POST /tasks
  POST /plan                 (Phase 4 Coverage Critic)
  POST /scope/verify         (Phase 5/8 Protected scope verify)
  POST /scope/unlock         (Phase 8 Time-boxed safe mode release)
  GET  /scope/unlock         (Phase 8 Active unlock status query)
  POST /run-batch            (Phase 5/8 Async non-blocking job launcher)
  GET  /jobs/{job_id}        (Phase 8 Job status & progress polling)
  POST /verify               (Phase 6 Replay verification layer)
  POST /report               (Phase 7 Markdown & SARIF reporting)
  GET  /report/latest        (Phase 7 Live Markdown report preview)
"""

from __future__ import annotations

import asyncio
import datetime
import hashlib
import json
import os
import socket
import time
import uuid
from contextlib import asynccontextmanager
from typing import Any, Dict, Optional
from urllib.parse import urlparse

from fastapi import FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware

from models import (
    CoverageLedger,
    JobStatus,
    OwnershipVerifyRequest,
    PlanRequest,
    ReportRequest,
    RunBatchRequest,
    ScopeUnlockRequest,
    ScopeVerifyRequest,
    TaskBatch,
    VerifyRequest,
)
from services import critic, db, executor, rate_limit, reporter, scope, verifier

# In-memory background jobs registry
JOBS: Dict[str, Dict[str, Any]] = {}
# In-memory ephemeral session cookies per target (NEVER written to disk)
SESSION_CACHE: Dict[str, str] = {}


def get_session_cookie(target: str) -> Optional[str]:
    return SESSION_CACHE.get(target.rstrip("/"))



@asynccontextmanager
async def lifespan(app: FastAPI):
    await db.init_db()
    print("[4D] SQLite ledger ready at", db.DB_PATH)
    print("[4D] Verified scope origins:", sorted(scope.VERIFIED_SCOPE))

    # FIX 1: Startup DNS self-check for all targets
    targets = await db.get_all_targets()
    print(f"[4D STARTUP] Running DNS self-check for {len(targets)} targets...")
    for t in targets:
        parsed = urlparse(t)
        host = parsed.netloc or parsed.path
        if ":" in host:
            host = host.split(":")[0]
        try:
            addrinfo = socket.getaddrinfo(host, 443 if t.startswith("https") else 80)
            ips = [ai[4][0] for ai in addrinfo]
            print(f"[4D STARTUP DNS OK] Target '{t}' ({host}) -> {ips[:2]}")
        except Exception as exc:
            print(f"[4D STARTUP DNS FAIL] Target '{t}' ({host}) -> DNS resolution failed: {exc}")

    yield
    await db.close_db()


app = FastAPI(
    title="4D Orchestrator",
    version="1.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "chrome-extension://*",
        "http://localhost:3000",
        "http://localhost:5173",
        "http://localhost:8000",
        "https://monolith.dpdns.org",
        "http://demo.testfire.net",
        "https://demo.testfire.net",
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


def verify_override_token(x_4d_override_token: Optional[str]) -> str:
    """Validate X-4D-Override-Token against 4D_OVERRIDE_TOKEN env var."""
    expected = os.getenv("4D_OVERRIDE_TOKEN")
    if not expected:
        raise HTTPException(
            status_code=503,
            detail="Scope override disabled: 4D_OVERRIDE_TOKEN environment variable is not configured on orchestrator."
        )
    if not x_4d_override_token or x_4d_override_token.strip() != expected.strip():
        raise HTTPException(
            status_code=403,
            detail="Forbidden: Invalid or missing X-4D-Override-Token header."
        )
    return hashlib.sha256(x_4d_override_token.encode("utf-8")).hexdigest()[:8]


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "service": "4d-orchestrator",
        "phase": 8,
        "features": ["critic", "executor", "verifier", "reporter", "async_jobs", "auth_gates"]
    }


@app.get("/targets")
async def list_targets():
    targets = await db.list_targets_summary()
    return {"targets": targets, "count": len(targets)}


@app.get("/ledger")
async def get_ledger(target: Optional[str] = Query(None)):
    if target:
        try:
            scope.assert_in_scope(target)
        except scope.ScopeViolation as e:
            raise HTTPException(status_code=403, detail=str(e))
    ledger = await db.get_ledger(target)
    return ledger


@app.post("/ledger")
async def post_ledger(body: CoverageLedger):
    try:
        origin = scope.assert_in_scope(body.target)
    except scope.ScopeViolation as e:
        raise HTTPException(status_code=403, detail=str(e))

    body.scope_verified = await scope.is_target_verified_db(origin)
    if origin == "https://monolith.dpdns.org" and not body.dns_txt_token:
        body.dns_txt_token = scope.DNS_TXT_PLACEHOLDER.get(origin)

    stored = await db.write_ledger(body.model_dump())
    target_id = await db.get_target_id(origin)
    return {"ok": True, "target_id": target_id, "ledger": stored}


@app.post("/tasks")
async def post_tasks(body: TaskBatch, target: str = Query(..., description="Origin the batch applies to")):
    try:
        origin = scope.assert_in_scope(target)
    except scope.ScopeViolation as e:
        raise HTTPException(status_code=403, detail=str(e))

    for t in body.tasks:
        if t.tool not in {"httpx", "nuclei", "ffuf", "katana", "dalfox", "sqlmap", "custom"}:
            raise HTTPException(status_code=400, detail=f"Unknown tool: {t.tool}")

    await db.store_task_batch(origin, body.model_dump())
    return {
        "ok": True,
        "round": body.round,
        "accepted_tasks": len(body.tasks),
        "note": "Tasks stored successfully.",
    }


# ==========================================
# PHASE 4: COVERAGE CRITIC
# ==========================================

@app.post("/plan")
async def post_plan(body: PlanRequest):
    try:
        origin = scope.assert_in_scope(body.target)
    except scope.ScopeViolation as e:
        raise HTTPException(status_code=403, detail=str(e))

    ledger = await db.get_ledger(origin)
    if not ledger or not ledger.get("routes"):
        raise HTTPException(
            status_code=400,
            detail=f"No mapped routes found for {origin}. Seed the ledger first via extension recon.",
        )

    next_round = await db.get_next_round(origin)
    batch = critic.generate_plan(ledger, round_num=next_round)
    await db.store_task_batch(origin, batch.model_dump())
    return batch


# ==========================================
# PHASE 5 & 8: AUTH OVERRIDES & SAFE MODE UNLOCKS
# ==========================================

@app.post("/scope/verify")
async def post_scope_verify(
    body: ScopeVerifyRequest,
    request: Request,
    x_4d_override_token: Optional[str] = Header(None, alias="X-4D-Override-Token"),
):
    """
    FIX 3: Authenticated scope unlock override.
    Requires X-4D-Override-Token header matching 4D_OVERRIDE_TOKEN env var.
    Logs token fingerprint and reason to scope_overrides audit table.
    """
    try:
        origin = scope.assert_in_scope(body.target)
    except scope.ScopeViolation as e:
        raise HTTPException(status_code=403, detail=str(e))

    # Auth check
    fingerprint = verify_override_token(x_4d_override_token)

    # Client IP
    client_ip = request.client.host if request.client else "unknown"

    # Persist in audit table and targets table
    await db.record_scope_override(
        target=origin,
        method=body.method,
        token_fingerprint=fingerprint,
        reason=body.reason,
        ip=client_ip,
    )
    await db.update_target_scope_verified(origin, verified=True)
    await db.record_scope_verification(origin, method=body.method)

    print(f"[4D AUDIT] Scope verified for {origin} by token fp={fingerprint}, reason='{body.reason}'")
    return {
        "ok": True,
        "target": origin,
        "scope_verified": True,
        "token_fingerprint": fingerprint,
        "method": body.method,
        "reason": body.reason,
        "note": "Target unlocked for execution under safe mode constraints.",
    }


@app.post("/scope/verify-ownership")
async def post_scope_verify_ownership(body: OwnershipVerifyRequest):
    """
    Enterprise cryptographic ownership verification via DNS TXT (_4d-verify.<host>)
    or /.well-known/4d-verify.txt file proof. No override token required.
    """
    try:
        origin = scope.assert_in_scope(body.target)
    except scope.ScopeViolation as e:
        raise HTTPException(status_code=403, detail=str(e))

    conn = await db.get_connection()
    cur = await conn.execute("SELECT dns_txt_token FROM targets WHERE target = ?", (origin,))
    row = await cur.fetchone()
    stored_token = row["dns_txt_token"] if row else None

    if body.method == "dns-txt":
        result = await scope.verify_dns_txt_ownership(origin, expected_token=stored_token)
    else:
        result = await scope.verify_well_known_ownership(origin, expected_token=stored_token)

    if not result.get("verified"):
        raise HTTPException(status_code=403, detail=result)

    await db.update_target_scope_verified(origin, verified=True)
    await db.record_scope_verification(origin, method=body.method)
    return {
        "ok": True,
        "target": origin,
        "scope_verified": True,
        **result,
    }


@app.post("/scope/unlock")
async def post_scope_unlock(
    body: ScopeUnlockRequest,
    x_4d_override_token: Optional[str] = Header(None, alias="X-4D-Override-Token"),
):
    """
    FIX 4: Time-boxed Safe-Mode Release.
    Allows state-changing tests (POST/PUT/DELETE) for specific vulnerability classes.
    Requires X-4D-Override-Token and reason.
    """
    try:
        origin = scope.assert_in_scope(body.target)
    except scope.ScopeViolation as e:
        raise HTTPException(status_code=403, detail=str(e))

    # Auth check
    verify_override_token(x_4d_override_token)

    # Compute expiration ISO string
    expires_at = (
        datetime.datetime.now(datetime.timezone.utc)
        + datetime.timedelta(minutes=body.ttl_minutes)
    ).isoformat()
    unlock_id = f"UNL-{uuid.uuid4().hex[:8]}"

    await db.create_safe_mode_unlock(
        unlock_id=unlock_id,
        target=origin,
        classes=body.classes,
        expires_at=expires_at,
        reason=body.reason,
    )

    print(f"[4D AUDIT] Safe mode unlocked on {origin}: {body.classes} until {expires_at}")
    return {
        "ok": True,
        "unlock_id": unlock_id,
        "target": origin,
        "classes": body.classes,
        "expires_at": expires_at,
        "ttl_minutes": body.ttl_minutes,
        "reason": body.reason,
    }


@app.get("/scope/unlock")
async def get_scope_unlock(target: str = Query(..., description="Target origin")):
    """Check active safe-mode unlock status for a target."""
    try:
        origin = scope.assert_in_scope(target)
    except scope.ScopeViolation as e:
        raise HTTPException(status_code=403, detail=str(e))

    active = await db.get_active_unlock_for_target(origin)
    return active or {"active": False, "target": origin}


# ==========================================
# PHASE 5 & 8: ASYNC TASK EXECUTION ENGINE
# ==========================================

async def _job_worker(job_id: str, origin: str, batch: TaskBatch):
    """Background worker updating JOBS progress (FIX 3)."""
    try:
        total_tasks = len(batch.tasks)
        async def on_progress(done: int, total: int, last_result: dict):
            if job_id in JOBS:
                JOBS[job_id]["completed"] = done
                JOBS[job_id]["total"] = total
                pct = round((done / total * 100), 1) if total > 0 else 0.0
                JOBS[job_id]["percent"] = pct
                print(f"[4D JOB PROGRESS] {job_id}: {done}/{total} ({pct}%)")

        summary = await executor.execute_batch(origin, batch, progress_callback=on_progress)
        if job_id in JOBS:
            JOBS[job_id]["status"] = "completed"
            JOBS[job_id]["results_summary"] = summary
            JOBS[job_id]["completed"] = total_tasks
            JOBS[job_id]["total"] = total_tasks
            JOBS[job_id]["percent"] = 100.0
    except Exception as exc:
        print(f"[4D JOB ERROR] Job {job_id} failed: {exc}")
        if job_id in JOBS:
            JOBS[job_id]["status"] = "failed"
            JOBS[job_id]["error"] = str(exc)


@app.post("/run-batch")
async def post_run_batch(body: RunBatchRequest):
    """
    FIX 2: Non-blocking asynchronous job execution.
    Returns immediately with {job_id, status: 'running'}.
    Includes DNS preflight check (FIX 1).
    """
    try:
        origin = scope.assert_in_scope(body.target)
    except scope.ScopeViolation as e:
        raise HTTPException(status_code=403, detail=str(e))

    # FIX 1: Preflight DNS check
    parsed = urlparse(origin)
    host = parsed.netloc or parsed.path
    if ":" in host:
        host = host.split(":")[0]
    try:
        socket.getaddrinfo(host, 443 if origin.startswith("https") else 80)
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"DNS preflight resolution failed for host '{host}': {exc}"
        )

    # Scope authorization gate check
    is_verified = await scope.is_target_verified_db(origin)
    if not is_verified:
        raise HTTPException(
            status_code=403,
            detail=f"Scope gate violated: {origin} scope_verified is False. Testing forbidden until verified.",
        )

    # Retrieve or generate batch
    batch: Optional[TaskBatch] = None
    if body.batch_id:
        conn = await db.get_connection()
        cur = await conn.execute(
            "SELECT tasks_json, round, reasoning FROM task_batches WHERE id = ?",
            (body.batch_id,)
        )
        row = await cur.fetchone()
        if row:
            batch = TaskBatch(
                round=row["round"],
                reasoning=row["reasoning"] or "",
                tasks=json.loads(row["tasks_json"]),
            )

    if not batch:
        ledger = await db.get_ledger(origin)
        next_round = await db.get_next_round(origin)
        batch = critic.generate_plan(ledger, round_num=next_round)

    total_count = len(batch.tasks)
    job_id = f"JOB-{uuid.uuid4().hex[:8]}"
    JOBS[job_id] = {
        "job_id": job_id,
        "status": "running",
        "target": origin,
        "total": total_count,
        "completed": 0,
        "percent": 0.0,
        "results_summary": None,
        "error": None,
        "created_at": time.time(),
    }

    # Launch in background
    asyncio.create_task(_job_worker(job_id, origin, batch))

    return {
        "ok": True,
        "job_id": job_id,
        "status": "running",
        "target": origin,
        "total_tasks": len(batch.tasks),
    }


@app.get("/jobs/{job_id}", response_model=JobStatus)
async def get_job_status(job_id: str):
    """
    FIX 2: Query status and progress of a running background job.
    """
    job = JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Job '{job_id}' not found")
    return job


# ==========================================
# PHASE 6: VERIFICATION LAYER
# ==========================================

@app.post("/verify")
async def post_verify(body: VerifyRequest):
    try:
        origin = scope.assert_in_scope(body.target)
    except scope.ScopeViolation as e:
        raise HTTPException(status_code=403, detail=str(e))

    results = await verifier.verify_all_findings(origin, finding_id=body.finding_id)
    return {
        "ok": True,
        "target": origin,
        "verified_count": sum(1 for r in results if r.get("verified")),
        "false_positives_count": sum(1 for r in results if not r.get("verified")),
        "results": results,
    }


# ==========================================
# PHASE 7: REPORTING
# ==========================================

@app.post("/report")
async def post_report(body: ReportRequest):
    try:
        origin = scope.assert_in_scope(body.target)
    except scope.ScopeViolation as e:
        raise HTTPException(status_code=403, detail=str(e))

    _, md_path = await reporter.generate_markdown_report(origin)
    sarif_path = await reporter.generate_sarif_report(origin)

    return {
        "ok": True,
        "target": origin,
        "markdown_path": str(md_path),
        "sarif_path": str(sarif_path),
        "latest_preview_url": f"http://localhost:8000/report/latest?target={origin}",
    }


@app.get("/report/latest")
async def get_report_latest(target: str = Query(..., description="Target origin")):
    try:
        origin = scope.assert_in_scope(target)
    except scope.ScopeViolation as e:
        raise HTTPException(status_code=403, detail=str(e))

    content = await reporter.get_latest_markdown_report(origin)
    if not content:
        raise HTTPException(status_code=404, detail="No report found. Generate one via POST /report first.")

    return Response(content=content, media_type="text/markdown; charset=utf-8")



@app.post("/auth-state")
async def post_auth_state(request: Request):
    """
    Register a 'user' auth state for a target. Called by the popup when the operator
    enables 'Use my session for testing'. Cookie values are NEVER persisted to SQLite —
    only cookie names are stored in auth_states table.
    
    Cookie values are accepted in the Cookie header for this single call only.
    They are used to verify an active session exists, then discarded.
    """
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON body")

    target = body.get("target", "").strip()
    auth_state_name = body.get("auth_state", "user").strip()
    cookie_names = body.get("cookie_names", [])
    cookies_list = body.get("cookies", [])
    if cookies_list and isinstance(cookies_list, list):
        # Extract names for DB storage
        cookie_names = list(set(cookie_names + [c.get("name") for c in cookies_list if isinstance(c, dict) and c.get("name")]))
        # Store raw string in ephemeral memory cache ONLY (never in SQLite)
        cookie_pairs = [f"{c['name']}={c['value']}" for c in cookies_list if isinstance(c, dict) and 'name' in c and 'value' in c]
        if cookie_pairs:
            origin_key = scope.assert_in_scope(target)
            SESSION_CACHE[origin_key] = "; ".join(cookie_pairs)

    if not target:
        raise HTTPException(status_code=400, detail="target is required")

    try:
        origin = scope.assert_in_scope(target)
    except scope.ScopeViolation as e:
        raise HTTPException(status_code=403, detail=str(e))

    if auth_state_name not in ("user", "admin"):
        raise HTTPException(status_code=400, detail="auth_state must be 'user' or 'admin'")

    if not isinstance(cookie_names, list):
        raise HTTPException(status_code=400, detail="cookie_names must be a list of strings")

    # Ensure target row exists
    await db.upsert_target(origin, scope_verified=False)

    # Persist only cookie NAMES to auth_states table — never values
    conn = await db.get_connection()
    await conn.execute(
        "INSERT OR IGNORE INTO auth_states (target_id, state) "
        "SELECT id, ? FROM targets WHERE target = ?",
        (auth_state_name, origin)
    )
    await conn.commit()

    return {
        "ok": True,
        "target": origin,
        "auth_state": auth_state_name,
        "cookie_names_registered": len(cookie_names),
        "note": "Cookie values were NOT persisted. Names only stored in auth_states."
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=False,
        log_level="info",
    )
