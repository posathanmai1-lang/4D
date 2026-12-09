"""
Database service for 4D Orchestrator.
Uses aiosqlite singleton to back Contract 1 & Contract 2 persistence.
Includes task_log (with error_detail, unlock_id), scope_overrides audit,
and time-boxed safe_mode_unlocks state.
"""

from __future__ import annotations

import datetime
import re
import json
from pathlib import Path
from typing import Any, List, Optional

import aiosqlite

DB_PATH = Path(__file__).resolve().parent.parent / "4d_ledger.db"
SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schema.sql"

_conn: Optional[aiosqlite.Connection] = None


async def get_connection() -> aiosqlite.Connection:
    global _conn
    if _conn is None:
        _conn = await aiosqlite.connect(DB_PATH)
        _conn.row_factory = aiosqlite.Row
        await _conn.execute("PRAGMA foreign_keys = ON")
        await _conn.execute("PRAGMA journal_mode=WAL")
        await _conn.commit()
    return _conn


async def init_db() -> None:
    """Create tables if they do not exist and ensure schema compatibility."""
    schema = SCHEMA_PATH.read_text(encoding="utf-8")
    conn = await get_connection()
    await conn.executescript(schema)

    # Safe migrations for task_log table
    cursor = await conn.execute("PRAGMA table_info(task_log)")
    cols = [r["name"] for r in await cursor.fetchall()]
    if "error_detail" not in cols:
        await conn.execute("ALTER TABLE task_log ADD COLUMN error_detail TEXT DEFAULT NULL")
    if "unlock_id" not in cols:
        await conn.execute("ALTER TABLE task_log ADD COLUMN unlock_id TEXT DEFAULT NULL")
    if "payload_used" not in cols:
        await conn.execute("ALTER TABLE task_log ADD COLUMN payload_used TEXT DEFAULT NULL")

    # Safe migrations for routes table
    cursor = await conn.execute("PRAGMA table_info(routes)")
    r_cols = [r["name"] for r in await cursor.fetchall()]
    if "source" not in r_cols:
        await conn.execute("ALTER TABLE routes ADD COLUMN source TEXT DEFAULT 'recon'")

    # Safe migrations for targets table
    cursor = await conn.execute("PRAGMA table_info(targets)")
    t_cols = [r["name"] for r in await cursor.fetchall()]
    if "soft_404_fingerprint" not in t_cols:
        await conn.execute("ALTER TABLE targets ADD COLUMN soft_404_fingerprint TEXT DEFAULT NULL")


    # Table for write_endpoints (FIX 2)
    await conn.execute("""
    CREATE TABLE IF NOT EXISTS write_endpoints (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        target_id   INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
        method      TEXT NOT NULL,
        path        TEXT NOT NULL,
        params_json TEXT NOT NULL DEFAULT '[]',
        source      TEXT NOT NULL DEFAULT 'network',
        created_at  TEXT NOT NULL DEFAULT (datetime('now')),
        UNIQUE(target_id, method, path)
    )
    """)

    # Safe migrations for findings table
    cursor = await conn.execute("PRAGMA table_info(findings)")
    f_cols = [r["name"] for r in await cursor.fetchall()]
    if "verified" not in f_cols:
        await conn.execute("ALTER TABLE findings ADD COLUMN verified INTEGER DEFAULT NULL")
    if "verification_details" not in f_cols:
        await conn.execute("ALTER TABLE findings ADD COLUMN verification_details TEXT DEFAULT NULL")

    await conn.commit()


async def close_db() -> None:
    """Close the singleton connection. Called from FastAPI lifespan shutdown."""
    global _conn
    if _conn is not None:
        await _conn.close()
        _conn = None



def normalize_route_path(path: str) -> str:
    """Canonicalize dynamic path segments (IDs, UUIDs, hashes) to :id, :uuid, :hash."""
    if not path or path == "/":
        return "/"
    clean = path.split("?")[0].split("#")[0]
    parts = [p for p in clean.split("/") if p]
    norm_parts = []
    for seg in parts:
        if re.match(r"^v\d+$", seg, re.IGNORECASE):
            norm_parts.append(seg)
        elif re.match(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", seg):
            norm_parts.append(":uuid")
        elif re.match(r"^\d+$", seg):
            norm_parts.append(":id")
        elif re.match(r"^[0-9a-fA-F]{16,}$", seg):
            norm_parts.append(":hash")
        else:
            norm_parts.append(seg)
    return "/" + "/".join(norm_parts)


async def get_target_id(target: str) -> Optional[int]:
    conn = await get_connection()
    cursor = await conn.execute("SELECT id FROM targets WHERE target = ?", (target,))
    row = await cursor.fetchone()
    return int(row["id"]) if row else None


async def get_all_targets() -> List[str]:
    conn = await get_connection()
    cursor = await conn.execute("SELECT target FROM targets")
    rows = await cursor.fetchall()
    return [r["target"] for r in rows]


async def upsert_target(target: str, scope_verified: bool, dns_txt_token: Optional[str] = None) -> int:
    conn = await get_connection()
    await conn.execute(
        """
        INSERT INTO targets (target, scope_verified, dns_txt_token, updated_at)
        VALUES (?, ?, ?, datetime('now'))
        ON CONFLICT(target) DO UPDATE SET
            scope_verified = excluded.scope_verified,
            dns_txt_token  = COALESCE(excluded.dns_txt_token, targets.dns_txt_token),
            updated_at     = datetime('now')
        """,
        (target, int(scope_verified), dns_txt_token),
    )
    await conn.commit()
    cursor = await conn.execute("SELECT id FROM targets WHERE target = ?", (target,))
    row = await cursor.fetchone()
    return int(row["id"])



async def update_target_canary(target: str, fingerprint: dict[str, Any]) -> None:
    conn = await get_connection()
    await conn.execute(
        "UPDATE targets SET soft_404_fingerprint = ?, updated_at = datetime('now') WHERE target = ?",
        (json.dumps(fingerprint), target),
    )
    await conn.commit()


async def get_target_canary(target: str) -> Optional[dict[str, Any]]:
    conn = await get_connection()
    cursor = await conn.execute(
        "SELECT soft_404_fingerprint FROM targets WHERE target = ?", (target,)
    )
    row = await cursor.fetchone()
    if row and row["soft_404_fingerprint"]:
        try:
            return json.loads(row["soft_404_fingerprint"])
        except Exception:
            return None
    return None

async def update_target_scope_verified(target: str, verified: bool) -> None:
    conn = await get_connection()
    await conn.execute(
        "UPDATE targets SET scope_verified = ?, updated_at = datetime('now') WHERE target = ?",
        (int(verified), target),
    )
    await conn.commit()


async def record_scope_verification(target: str, method: str) -> None:
    conn = await get_connection()
    await conn.execute(
        "INSERT INTO scope_verifications (target, method) VALUES (?, ?)",
        (target, method),
    )
    await conn.commit()


async def record_scope_override(
    target: str,
    method: str,
    token_fingerprint: str,
    reason: str,
    ip: Optional[str] = None,
) -> None:
    """Audit every scope override invocation with truncated token fingerprint."""
    conn = await get_connection()
    await conn.execute(
        """
        INSERT INTO scope_overrides (target, method, token_fingerprint, reason, ip)
        VALUES (?, ?, ?, ?, ?)
        """,
        (target, method, token_fingerprint, reason, ip or "unknown"),
    )
    await conn.commit()


async def create_safe_mode_unlock(
    unlock_id: str,
    target: str,
    classes: List[str],
    expires_at: str,
    reason: str,
) -> None:
    conn = await get_connection()
    await conn.execute(
        """
        INSERT INTO safe_mode_unlocks (id, target, classes_json, expires_at, reason)
        VALUES (?, ?, ?, ?, ?)
        """,
        (unlock_id, target, json.dumps(classes), expires_at, reason),
    )
    await conn.commit()


async def get_active_unlock(target: str, vuln_class: str) -> Optional[dict[str, Any]]:
    """
    Check if a non-expired unlock exists for this target permitting the given vulnerability class.
    """
    conn = await get_connection()
    cursor = await conn.execute(
        """
        SELECT id, classes_json, expires_at, reason FROM safe_mode_unlocks
        WHERE target = ? AND expires_at > datetime('now')
        ORDER BY created_at DESC
        """,
        (target,),
    )
    rows = await cursor.fetchall()
    now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
    for row in rows:
        exp = row["expires_at"]
        if exp > now_utc:
            classes = json.loads(row["classes_json"])
            if vuln_class in classes or "*" in classes:
                return {
                    "unlock_id": row["id"],
                    "expires_at": exp,
                    "reason": row["reason"],
                    "classes": classes,
                }
    return None


async def get_active_unlock_for_target(target: str) -> Optional[dict[str, Any]]:
    conn = await get_connection()
    cursor = await conn.execute(
        """
        SELECT id, classes_json, expires_at, reason FROM safe_mode_unlocks
        WHERE target = ?
        ORDER BY created_at DESC LIMIT 1
        """,
        (target,),
    )
    row = await cursor.fetchone()
    if not row:
        return None
    now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
    if row["expires_at"] > now_utc:
        return {
            "unlock_id": row["id"],
            "classes": json.loads(row["classes_json"]),
            "expires_at": row["expires_at"],
            "reason": row["reason"],
            "active": True,
        }
    return None


async def get_ledger(target: Optional[str] = None) -> dict[str, Any]:
    conn = await get_connection()
    if target:
        cursor = await conn.execute(
            "SELECT * FROM targets WHERE target = ?", (target,)
        )
    else:
        cursor = await conn.execute(
            "SELECT * FROM targets ORDER BY updated_at DESC LIMIT 1"
        )
    trow = await cursor.fetchone()
    if not trow:
        return {
            "target": "",
            "scope_verified": False,
            "auth_states": [],
            "routes": [],
            "findings": [],
        }

    target_id = trow["id"]

    cursor = await conn.execute(
        "SELECT state FROM auth_states WHERE target_id = ? ORDER BY state",
        (target_id,),
    )
    auth_states = [r["state"] for r in await cursor.fetchall()]

    cursor = await conn.execute(
        "SELECT * FROM routes WHERE target_id = ? ORDER BY path", (target_id,)
    )
    route_rows = await cursor.fetchall()
    routes = []
    for rr in route_rows:
        cursor = await conn.execute(
            "SELECT method, auth, param, status, depth FROM route_tests WHERE route_id = ?",
            (rr["id"],),
        )
        tests = [
            {
                "method": tr["method"],
                "auth": tr["auth"],
                "param": tr["param"],
                "status": tr["status"],
                "depth": tr["depth"],
            }
            for tr in await cursor.fetchall()
        ]
        routes.append(
            {
                "path": rr["path"],
                "methods": json.loads(rr["methods_json"]),
                "params": json.loads(rr["params_json"]),
                "tested": tests,
                "vuln_classes_checked": json.loads(rr["vuln_classes_json"]),
                "coverage_score": rr["coverage_score"],
            }
        )

    cursor = await conn.execute(
        "SELECT id, route, type, severity, evidence, verified, verification_details FROM findings WHERE target_id = ? ORDER BY id",
        (target_id,),
    )
    findings = [
        {
            "id": fr["id"],
            "route": fr["route"],
            "type": fr["type"],
            "severity": fr["severity"],
            "evidence": fr["evidence"],
            "verified": bool(fr["verified"]) if fr["verified"] is not None else None,
            "verification_details": fr["verification_details"],
        }
        for fr in await cursor.fetchall()
    ]

    cursor = await conn.execute(
        "SELECT method, path, params_json, source FROM write_endpoints WHERE target_id = ? ORDER BY path",
        (target_id,),
    )
    we_rows = await cursor.fetchall()
    write_endpoints_list = [
        {
            "method": r["method"],
            "path": r["path"],
            "params": json.loads(r["params_json"]),
            "from": r["source"],
        }
        for r in we_rows
    ]

    return {
        "target": trow["target"],
        "scope_verified": bool(trow["scope_verified"]),
        "auth_states": auth_states,
        "routes": routes,
        "findings": findings,
        "write_endpoints": write_endpoints_list,
    }


async def write_ledger(ledger: dict[str, Any]) -> dict[str, Any]:
    target = ledger["target"]
    scope_verified = bool(ledger.get("scope_verified", False))
    dns_token = ledger.get("dns_txt_token")

    target_id = await upsert_target(target, scope_verified, dns_token)

    conn = await get_connection()
    for state in ledger.get("auth_states", []):
        await conn.execute(
            "INSERT OR IGNORE INTO auth_states (target_id, state) VALUES (?, ?)",
            (target_id, state),
        )

    # FIX 2: Process and upsert write_endpoints
    for we in ledger.get("write_endpoints", []) or []:
        we_method = (we.get("method") or "POST").upper()
        we_path = normalize_route_path(we.get("path"))
        if not we_path:
            continue
        we_params = we.get("params") or []
        we_src = "network-discovered"

        await conn.execute(
            """
            INSERT INTO write_endpoints (target_id, method, path, params_json, source)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(target_id, method, path) DO UPDATE SET
                params_json = excluded.params_json,
                source = excluded.source
            """,
            (target_id, we_method, we_path, json.dumps(sorted(we_params)), we_src),
        )

        # Upsert into routes as well
        cur = await conn.execute(
            "SELECT id, methods_json, params_json FROM routes WHERE target_id = ? AND path = ?",
            (target_id, we_path),
        )
        row = await cur.fetchone()
        if row:
            curr_methods = set(json.loads(row["methods_json"]))
            curr_methods.add(we_method)
            curr_params = set(json.loads(row["params_json"]))
            curr_params.update(we_params)
            await conn.execute(
                """
                UPDATE routes
                SET methods_json = ?, params_json = ?, source = 'network-discovered'
                WHERE id = ?
                """,
                (json.dumps(sorted(curr_methods)), json.dumps(sorted(curr_params)), row["id"]),
            )
        else:
            await conn.execute(
                """
                INSERT INTO routes (target_id, path, methods_json, params_json, vuln_classes_json, coverage_score, source)
                VALUES (?, ?, ?, ?, '[]', 0.0, 'network-discovered')
                """,
                (target_id, we_path, json.dumps([we_method]), json.dumps(sorted(we_params))),
            )

    for route in ledger.get("routes", []):
        await conn.execute(
            """
            INSERT INTO routes (target_id, path, methods_json, params_json,
                               vuln_classes_json, coverage_score)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(target_id, path) DO UPDATE SET
                methods_json      = excluded.methods_json,
                params_json       = excluded.params_json,
                vuln_classes_json = excluded.vuln_classes_json,
                coverage_score    = excluded.coverage_score
            """,
            (
                target_id,
                route["path"],
                json.dumps(route.get("methods", [])),
                json.dumps(route.get("params", [])),
                json.dumps(route.get("vuln_classes_checked", [])),
                float(route.get("coverage_score", 0.0)),
            ),
        )
        cursor = await conn.execute(
            "SELECT id FROM routes WHERE target_id = ? AND path = ?",
            (target_id, route["path"]),
        )
        route_id = (await cursor.fetchone())["id"]

        for test in route.get("tested", []):
            await conn.execute(
                """
                INSERT INTO route_tests (route_id, method, auth, param, status, depth)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(route_id, method, auth, param) DO UPDATE SET
                    status = excluded.status,
                    depth  = excluded.depth,
                    tested_at = datetime('now')
                """,
                (
                    route_id,
                    test["method"],
                    test["auth"],
                    test.get("param"),
                    test.get("status"),
                    test.get("depth", "partial"),
                ),
            )

    for finding in ledger.get("findings", []):
        await conn.execute(
            """
            INSERT INTO findings (id, target_id, route, type, severity, evidence, verified, verification_details)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                route                = excluded.route,
                type                 = excluded.type,
                severity             = excluded.severity,
                evidence             = excluded.evidence,
                verified             = COALESCE(excluded.verified, findings.verified),
                verification_details = COALESCE(excluded.verification_details, findings.verification_details)
            """,
            (
                finding["id"],
                target_id,
                finding["route"],
                finding["type"],
                finding["severity"],
                finding["evidence"],
                int(finding["verified"]) if finding.get("verified") is not None else None,
                finding.get("verification_details"),
            ),
        )

    await conn.commit()
    return await get_ledger(target)


async def store_task_batch(target: str, batch: dict[str, Any]) -> None:
    conn = await get_connection()
    cursor = await conn.execute("SELECT id FROM targets WHERE target = ?", (target,))
    row = await cursor.fetchone()
    if not row:
        raise ValueError(f"No target row for {target}")
    target_id = row["id"]
    await conn.execute(
        """
        INSERT INTO task_batches (target_id, round, reasoning, tasks_json)
        VALUES (?, ?, ?, ?)
        """,
        (
            target_id,
            batch.get("round", 0),
            batch.get("reasoning", ""),
            json.dumps(batch.get("tasks", [])),
        ),
    )
    await conn.commit()


async def log_task_execution(
    target: str,
    task_id: str,
    method: str,
    route: str,
    payload: Optional[str],
    status: str,
    depth: str,
    reason: Optional[str] = None,
    error_detail: Optional[str] = None,
    unlock_id: Optional[str] = None,
    response_code: Optional[int] = None,
    response_size: Optional[int] = None,
    duration_ms: Optional[float] = None,
    payload_used: Optional[str] = None,
) -> None:
    """Audit log every task execution into task_log table including full error_detail, unlock_id, payload_used."""
    conn = await get_connection()
    target_id = await get_target_id(target)
    if not target_id:
        target_id = await upsert_target(target, scope_verified=False)

    await conn.execute(
        """
        INSERT INTO task_log (
            target_id, task_id, method, route, payload, status, depth,
            reason, error_detail, unlock_id, response_code, response_size, duration_ms, payload_used
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            target_id,
            task_id,
            method,
            route,
            payload or "",
            status,
            depth,
            reason,
            error_detail,
            unlock_id,
            response_code,
            response_size,
            duration_ms,
            payload_used,
        ),
    )
    await conn.commit()


async def record_route_test(
    target: str,
    route_path: str,
    method: str,
    auth: str,
    param: Optional[str],
    status: Optional[int],
    depth: str,
) -> None:
    conn = await get_connection()
    target_id = await get_target_id(target)
    if not target_id:
        return
    cursor = await conn.execute(
        "SELECT id FROM routes WHERE target_id = ? AND path = ?", (target_id, route_path)
    )
    r_row = await cursor.fetchone()
    if not r_row:
        await conn.execute(
            """
            INSERT INTO routes (target_id, path, methods_json, params_json, vuln_classes_json, coverage_score)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (target_id, route_path, json.dumps([method]), json.dumps([param] if param else []), "[]", 0.0),
        )
        cursor = await conn.execute(
            "SELECT id FROM routes WHERE target_id = ? AND path = ?", (target_id, route_path)
        )
        r_row = await cursor.fetchone()

    route_id = r_row["id"]
    await conn.execute(
        """
        INSERT INTO route_tests (route_id, method, auth, param, status, depth)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(route_id, method, auth, param) DO UPDATE SET
            status    = excluded.status,
            depth     = excluded.depth,
            tested_at = datetime('now')
        """,
        (route_id, method, auth, param, status, depth),
    )
    await conn.commit()


async def update_route_coverage(target: str, route_path: str, coverage_score: float) -> None:
    conn = await get_connection()
    target_id = await get_target_id(target)
    if not target_id:
        return
    await conn.execute(
        "UPDATE routes SET coverage_score = ? WHERE target_id = ? AND path = ?",
        (coverage_score, target_id, route_path),
    )
    await conn.commit()


async def upsert_finding(
    target: str,
    finding_id: str,
    route: str,
    vuln_type: str,
    severity: str,
    evidence: str,
    verified: Optional[bool] = None,
    verification_details: Optional[str] = None,
) -> None:
    conn = await get_connection()
    target_id = await get_target_id(target)
    if not target_id:
        target_id = await upsert_target(target, scope_verified=False)

    await conn.execute(
        """
        INSERT INTO findings (id, target_id, route, type, severity, evidence, verified, verification_details)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            route                = excluded.route,
            type                 = excluded.type,
            severity             = excluded.severity,
            evidence             = excluded.evidence,
            verified             = COALESCE(excluded.verified, findings.verified),
            verification_details = COALESCE(excluded.verification_details, findings.verification_details)
        """,
        (
            finding_id,
            target_id,
            route,
            vuln_type,
            severity,
            evidence,
            int(verified) if verified is not None else None,
            verification_details,
        ),
    )
    await conn.commit()


async def update_finding_verification(
    finding_id: str,
    verified: bool,
    details: str,
) -> None:
    conn = await get_connection()
    await conn.execute(
        "UPDATE findings SET verified = ?, verification_details = ? WHERE id = ?",
        (int(verified), details, finding_id),
    )
    await conn.commit()


async def get_task_logs(target: str) -> List[dict[str, Any]]:
    conn = await get_connection()
    target_id = await get_target_id(target)
    if not target_id:
        return []
    cursor = await conn.execute(
        "SELECT * FROM task_log WHERE target_id = ? ORDER BY id ASC", (target_id,)
    )
    rows = await cursor.fetchall()
    return [dict(r) for r in rows]


async def get_next_round(target: str) -> int:
    """Return the next monotonic round number for a target's task batches."""
    conn = await get_connection()
    target_id = await get_target_id(target)
    if not target_id:
        return 1
    cursor = await conn.execute(
        "SELECT COALESCE(MAX(round), 0) AS max_round FROM task_batches WHERE target_id = ?",
        (target_id,),
    )
    row = await cursor.fetchone()
    return int(row["max_round"] or 0) + 1


async def list_targets_summary() -> List[dict[str, Any]]:
    """Return summary metadata for every target in the ledger."""
    conn = await get_connection()
    cursor = await conn.execute(
        "SELECT id, target, scope_verified, dns_txt_token, updated_at FROM targets ORDER BY updated_at DESC"
    )
    target_rows = await cursor.fetchall()
    results: List[dict[str, Any]] = []
    for trow in target_rows:
        tid = trow["id"]
        rcur = await conn.execute(
            "SELECT COUNT(*) AS cnt, COALESCE(AVG(coverage_score), 0.0) AS avg_cov FROM routes WHERE target_id = ?",
            (tid,),
        )
        rinfo = await rcur.fetchone()

        fcur = await conn.execute(
            "SELECT COUNT(*) AS total, SUM(CASE WHEN verified = 1 THEN 1 ELSE 0 END) AS verified_cnt "
            "FROM findings WHERE target_id = ?",
            (tid,),
        )
        finfo = await fcur.fetchone()

        acur = await conn.execute(
            "SELECT state FROM auth_states WHERE target_id = ? ORDER BY state",
            (tid,),
        )
        auth_states = [a["state"] for a in await acur.fetchall()]

        results.append({
            "target": trow["target"],
            "scope_verified": bool(trow["scope_verified"]),
            "routes": int(rinfo["cnt"] or 0),
            "avg_coverage_pct": f"{round(float(rinfo['avg_cov'] or 0.0) * 100, 1)}%",
            "findings": int(finfo["total"] or 0),
            "verified_findings": int(finfo["verified_cnt"] or 0),
            "auth_states": auth_states,
            "updated_at": trow["updated_at"],
        })
    return results
