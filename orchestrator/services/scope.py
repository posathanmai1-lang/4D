"""
Hard scope enforcer for 4D orchestrator.
Any request whose target origin is not in VERIFIED_SCOPE is refused.
DNS TXT placeholder for monolith.dpdns.org is present; real verification lands later.
Includes DB verification lookup for manual operator unlock.
"""

from __future__ import annotations

from urllib.parse import urlparse
from typing import FrozenSet

VERIFIED_SCOPE: FrozenSet[str] = frozenset({
    "https://monolith.dpdns.org",
    "http://demo.testfire.net",
    "https://demo.testfire.net",
    "http://localhost:3000",
    "http://localhost:5173",
    "http://localhost:8000",
})

DNS_TXT_PLACEHOLDER: dict[str, str] = {
    "https://monolith.dpdns.org": "4d-scope-pending-REPLACE-ME",
}


class ScopeViolation(Exception):
    """Raised when a target falls outside the verified scope list."""


def extract_origin(url: str) -> str:
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError(f"Cannot extract origin from: {url!r}")
    return f"{parsed.scheme}://{parsed.netloc}"


def assert_in_scope(target: str) -> str:
    """
    Validate target and return its origin.
    Raises ScopeViolation if the origin is not in VERIFIED_SCOPE.
    """
    origin = extract_origin(target) if "://" in target else target
    origin = origin.rstrip("/")
    if origin not in VERIFIED_SCOPE:
        raise ScopeViolation(
            f"Target {origin!r} is not in the verified scope list. "
            f"Refusing. Allowed: {sorted(VERIFIED_SCOPE)}"
        )
    return origin


def is_scope_verified(origin: str) -> bool:
    """
    Synchronous static check for scope verification.
    """
    origin = origin.rstrip("/")
    if origin.startswith("http://localhost:") or origin.startswith("https://localhost:"):
        return True
    if origin == "https://monolith.dpdns.org":
        token = DNS_TXT_PLACEHOLDER.get(origin)
        return bool(token and token != "4d-scope-pending-REPLACE-ME")
    return False


async def is_target_verified_db(origin: str) -> bool:
    """
    Async check checking both static rules and database targets table.
    """
    if is_scope_verified(origin):
        return True
    try:
        from services import db
        conn = await db.get_connection()
        cursor = await conn.execute(
            "SELECT scope_verified FROM targets WHERE target = ?", (origin.rstrip("/"),)
        )
        row = await cursor.fetchone()
        if row and bool(row["scope_verified"]):
            return True
    except Exception:
        pass
    return False


import uuid
import re
import httpx
from typing import Any, Optional


async def preflight_target_check(target: str) -> Optional[dict[str, Any]]:
    """
    Issues a GET request to a random non-existent path to fingerprint soft-404 behavior.
    If the target returns HTTP 200 for a non-existent path, records baseline status, length, and title.
    Returns fingerprint dict if soft-404 detected, else None.
    """
    origin = assert_in_scope(target)
    canary_path = f"/.well-known/4d-canary-{uuid.uuid4().hex[:8]}"
    url = f"{origin}{canary_path}"
    try:
        async with httpx.AsyncClient(timeout=5.0, follow_redirects=True) as client:
            resp = await client.get(url, headers={"User-Agent": "4D-Canary-Probe/1.0"})
            if resp.status_code == 200:
                title_match = re.search(r"<title>(.*?)</title>", resp.text, re.IGNORECASE)
                title = title_match.group(1).strip() if title_match else ""
                fingerprint = {
                    "status_code": 200,
                    "content_length": len(resp.text),
                    "title": title[:100],
                    "sample": resp.text[:150].strip()
                }
                return fingerprint
    except Exception:
        pass
    return None


import asyncio
import hashlib


def expected_ownership_token(origin: str, stored_token: Optional[str] = None) -> str:
    """
    Return the expected verification token for an origin.
    Uses a non-placeholder stored_token if present, otherwise derives a deterministic
    token from the canonical origin so customers have a stable DNS TXT / file value.
    """
    norm = assert_in_scope(origin)
    if stored_token and stored_token.strip() and stored_token != "4d-scope-pending-REPLACE-ME":
        return stored_token.strip()
    digest = hashlib.sha256(f"4d-ownership:{norm}".encode("utf-8")).hexdigest()[:24]
    return f"4d-verify={digest}"


async def _default_dns_txt_resolver(record_host: str) -> list[str]:
    """Query DNS TXT records via system dig without external Python dependencies."""
    try:
        proc = await asyncio.create_subprocess_exec(
            "dig", "+short", "TXT", record_host,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5.0)
        if proc.returncode != 0:
            return []
        records: list[str] = []
        for line in stdout.decode("utf-8", errors="ignore").splitlines():
            cleaned = line.strip().strip('"').replace('" "', "")
            if cleaned:
                records.append(cleaned)
        return records
    except Exception:
        return []


async def verify_dns_txt_ownership(
    target: str,
    expected_token: Optional[str] = None,
    resolver: Optional[Any] = None,
) -> dict[str, Any]:
    """
    Verify domain ownership via TXT record at _4d-verify.<host> (or apex <host>).
    Deterministic check; never delegates scope decisions to an LLM.
    """
    origin = assert_in_scope(target)
    token = expected_ownership_token(origin, expected_token)
    parsed = urlparse(origin)
    host = parsed.hostname or ""
    if not host:
        return {"verified": False, "method": "dns-txt", "reason": "invalid_host", "expected_token": token}

    lookup_fn = resolver or _default_dns_txt_resolver
    checked_hosts = [f"_4d-verify.{host}", host]
    observed: list[str] = []
    for candidate_host in checked_hosts:
        recs = await lookup_fn(candidate_host)
        observed.extend(recs)
        if any(token in r for r in recs):
            return {
                "verified": True,
                "method": "dns-txt",
                "record_host": candidate_host,
                "expected_token": token,
                "observed_records": recs,
            }

    return {
        "verified": False,
        "method": "dns-txt",
        "record_host": f"_4d-verify.{host}",
        "expected_token": token,
        "observed_records": observed,
        "instructions": f"Publish DNS TXT record at _4d-verify.{host} containing '{token}'",
    }


async def verify_well_known_ownership(
    target: str,
    expected_token: Optional[str] = None,
    client: Optional[httpx.AsyncClient] = None,
) -> dict[str, Any]:
    """
    Verify domain ownership via HTTPS/HTTP file proof at /.well-known/4d-verify.txt.
    """
    origin = assert_in_scope(target)
    token = expected_ownership_token(origin, expected_token)
    proof_url = f"{origin}/.well-known/4d-verify.txt"

    try:
        if client is not None:
            resp = await client.get(proof_url, timeout=5.0, follow_redirects=False)
        else:
            async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as temp_client:
                resp = await temp_client.get(proof_url, headers={"User-Agent": "4D-Scope-Verifier/1.0"})
        body = (resp.text or "").strip()
        if resp.status_code == 200 and token in body.splitlines():
            return {
                "verified": True,
                "method": "well-known-file",
                "proof_url": proof_url,
                "expected_token": token,
            }
        return {
            "verified": False,
            "method": "well-known-file",
            "proof_url": proof_url,
            "status_code": resp.status_code,
            "expected_token": token,
            "instructions": f"Serve '{token}' at {proof_url} with HTTP 200",
        }
    except Exception as exc:
        return {
            "verified": False,
            "method": "well-known-file",
            "proof_url": proof_url,
            "expected_token": token,
            "error": str(exc),
        }
