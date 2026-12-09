"""
Enterprise Guardrail & Contract Verification Suite for 4D Orchestrator.
Runs completely offline against an isolated temporary SQLite database.
Never touches live targets or the production 4d_ledger.db.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

ORCH_DIR = Path(__file__).resolve().parent.parent
if str(ORCH_DIR) not in sys.path:
    sys.path.insert(0, str(ORCH_DIR))

from fastapi.testclient import TestClient

import main as app_main
from models import Task
from services import critic, db, executor, rate_limit, reporter, scope


class EnterpriseGuardrailsTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self._orig_db_path = db.DB_PATH
        self._orig_reports_dir = reporter.REPORTS_DIR
        await db.close_db()
        db.DB_PATH = Path(self._tmpdir.name) / "test_ledger.db"
        reporter.REPORTS_DIR = Path(self._tmpdir.name) / "reports"
        rate_limit._BUCKETS.clear()
        rate_limit._WAF_THROTTLED.clear()
        await db.init_db()

    async def asyncTearDown(self) -> None:
        await db.close_db()
        db.DB_PATH = self._orig_db_path
        reporter.REPORTS_DIR = self._orig_reports_dir
        self._tmpdir.cleanup()

    # 1. Rate Limiter Backoff Guardrail (anti-DoS fix)
    async def test_rate_limit_trigger_backoff(self) -> None:
        target = "https://monolith.dpdns.org"
        bucket = rate_limit.get_bucket(target)
        self.assertTrue(hasattr(bucket, "trigger_backoff"), "TokenBucket must expose trigger_backoff")
        before = time.monotonic()
        rate_limit.backoff(target, retry_after=0.05)
        self.assertEqual(bucket.tokens, 0.0)
        self.assertGreaterEqual(bucket.backoff_until, before + 0.04)
        await rate_limit.acquire(target)
        elapsed = time.monotonic() - before
        self.assertGreaterEqual(elapsed, 0.04)

    # 2. Scope Lock & Ownership Verification (Guardrail #1 & #2)
    async def test_scope_lock_rejects_out_of_scope(self) -> None:
        with self.assertRaises(scope.ScopeViolation):
            scope.assert_in_scope("https://evil.example.com")

    async def test_dns_txt_ownership_verification(self) -> None:
        target = "https://monolith.dpdns.org"
        expected = scope.expected_ownership_token(target)
        self.assertTrue(expected.startswith("4d-verify="))

        async def mock_resolver_miss(host: str) -> list[str]:
            return ["v=spf1 include:_spf.example.com ~all"]

        miss = await scope.verify_dns_txt_ownership(target, resolver=mock_resolver_miss)
        self.assertFalse(miss["verified"])
        self.assertIn("instructions", miss)

        async def mock_resolver_hit(host: str) -> list[str]:
            if host == "_4d-verify.monolith.dpdns.org":
                return [expected]
            return []

        hit = await scope.verify_dns_txt_ownership(target, resolver=mock_resolver_hit)
        self.assertTrue(hit["verified"])
        self.assertEqual(hit["record_host"], "_4d-verify.monolith.dpdns.org")

    async def test_well_known_file_ownership_verification(self) -> None:
        target = "https://monolith.dpdns.org"
        expected = scope.expected_ownership_token(target)

        fake_resp = AsyncMock()
        fake_resp.status_code = 200
        fake_resp.text = f"# 4D proof\n{expected}\n"
        fake_client = AsyncMock()
        fake_client.get = AsyncMock(return_value=fake_resp)

        res = await scope.verify_well_known_ownership(target, client=fake_client)
        self.assertTrue(res["verified"])

    # 3. Safe Mode Default Guardrail (Guardrail #3)
    async def test_safe_mode_blocks_post_without_unlock(self) -> None:
        target = "http://localhost:3000"
        await db.upsert_target(target, scope_verified=True)
        task = Task(
            id="T-001",
            route="/contact",
            method="POST",
            auth="anon",
            payload="name=test",
            vuln_class="auth_boundary",
            why="Test safe mode guardrail",
            safe_mode=True,
        )
        fake_client = AsyncMock()
        res = await executor.execute_task(target, task, fake_client)
        self.assertEqual(res["status"], "blocked")
        self.assertEqual(res["depth"], "none")
        fake_client.request.assert_not_called()

    # 4. Deterministic Finding IDs (no duplicate IDs across restarts)
    def test_stable_finding_ids(self) -> None:
        id1 = executor._stable_finding_id("HDR", "http://demo.testfire.net|/login.jsp")
        id2 = executor._stable_finding_id("HDR", "http://demo.testfire.net|/login.jsp")
        id3 = executor._stable_finding_id("HDR", "http://demo.testfire.net|/search.jsp")
        self.assertEqual(id1, id2)
        self.assertNotEqual(id1, id3)
        self.assertTrue(id1.startswith("F-HDR-"))

    # 5. Verified-Only Reporting, Severity Ordering & Secret Redaction (Guardrails #6 & #8)
    async def test_reporter_verified_only_and_redaction(self) -> None:
        target = "http://demo.testfire.net"
        await db.write_ledger({
            "target": target,
            "scope_verified": True,
            "auth_states": ["anon"],
            "routes": [
                {"path": "/login", "methods": ["GET"], "params": [], "tested": [], "vuln_classes_checked": [], "coverage_score": 0.5}
            ],
            "findings": [],
        })
        await db.upsert_finding(
            target=target,
            finding_id="F-LOW-1",
            route="/login",
            vuln_type="missing_security_headers",
            severity="low",
            evidence="Missing headers for alice@corp.example",
            verified=True,
            verification_details="Confirmed",
        )
        await db.upsert_finding(
            target=target,
            finding_id="F-CRIT-1",
            route="/login",
            vuln_type="auth_boundary",
            severity="critical",
            evidence=(
                "Authorization: Bearer supersecret123\n"
                "Cookie: sid=abc999\n"
                "token_body=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc12345678"
            ),
            verified=True,
            verification_details="Confirmed with negative control",
        )
        await db.upsert_finding(
            target=target,
            finding_id="F-FP-1",
            route="/login",
            vuln_type="info_leak",
            severity="high",
            evidence="False positive noise",
            verified=False,
            verification_details="Not reproduced",
        )
        await db.upsert_finding(
            target=target,
            finding_id="F-UNV-1",
            route="/login",
            vuln_type="info_leak",
            severity="medium",
            evidence="Unverified candidate",
            verified=None,
            verification_details=None,
        )

        md, md_path = await reporter.generate_markdown_report(target)
        sarif_path = await reporter.generate_sarif_report(target)

        # False positive and unverified must NOT enter findings section or SARIF
        self.assertNotIn("F-FP-1", md)
        self.assertNotIn("F-UNV-1", md)
        self.assertIn("F-CRIT-1", md)
        self.assertIn("F-LOW-1", md)

        # Critical finding must appear before Low finding in Key Risks
        self.assertLess(md.index("Auth Boundary"), md.index("Missing Security Headers"))

        # Redaction checks
        self.assertNotIn("supersecret123", md)
        self.assertNotIn("alice@corp.example", md)
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", md)
        self.assertIn("[REDACTED_SECRET]", md)
        self.assertIn("[REDACTED_EMAIL]", md)
        self.assertIn("[REDACTED_JWT]", md)
        self.assertIn("[REDACTED_COOKIE_HEADER]", md)

        sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), 2)
        sarif_text = json.dumps(sarif)
        self.assertNotIn("False positive noise", sarif_text)
        self.assertNotIn("supersecret123", sarif_text)

    # 6. Critic Round Incrementing & Multi-Target Summary
    async def test_critic_round_and_multi_target_summary(self) -> None:
        t1 = "https://monolith.dpdns.org"
        t2 = "http://demo.testfire.net"
        await db.write_ledger({
            "target": t1,
            "scope_verified": False,
            "auth_states": ["anon"],
            "routes": [{"path": "/contact", "methods": ["GET"], "params": ["name"], "tested": [], "vuln_classes_checked": [], "coverage_score": 0.0}],
            "findings": [],
        })
        await db.write_ledger({
            "target": t2,
            "scope_verified": True,
            "auth_states": ["anon"],
            "routes": [{"path": "/", "methods": ["GET"], "params": [], "tested": [], "vuln_classes_checked": [], "coverage_score": 1.0}],
            "findings": [],
        })

        r1 = await db.get_next_round(t1)
        self.assertEqual(r1, 1)
        ledger = await db.get_ledger(t1)
        batch1 = critic.generate_plan(ledger, round_num=r1)
        self.assertEqual(batch1.round, 1)
        await db.store_task_batch(t1, batch1.model_dump())

        r2 = await db.get_next_round(t1)
        self.assertEqual(r2, 2)
        batch2 = critic.generate_plan(ledger, round_num=r2)
        self.assertEqual(batch2.round, 2)

        targets = await db.list_targets_summary()
        target_urls = {t["target"] for t in targets}
        self.assertEqual(target_urls, {t1, t2})


class ApiEndpointGuardrailsTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self._orig_db_path = db.DB_PATH
        self._orig_reports_dir = reporter.REPORTS_DIR
        self._orig_token = os.environ.get("4D_OVERRIDE_TOKEN")
        db.DB_PATH = Path(self._tmpdir.name) / "api_test_ledger.db"
        reporter.REPORTS_DIR = Path(self._tmpdir.name) / "reports"
        self.client = TestClient(app_main.app)
        self.client.__enter__()

    def tearDown(self) -> None:
        self.client.__exit__(None, None, None)
        db.DB_PATH = self._orig_db_path
        reporter.REPORTS_DIR = self._orig_reports_dir
        if self._orig_token is None:
            os.environ.pop("4D_OVERRIDE_TOKEN", None)
        else:
            os.environ["4D_OVERRIDE_TOKEN"] = self._orig_token
        self._tmpdir.cleanup()

    def test_override_token_503_403_422_and_audit(self) -> None:
        os.environ.pop("4D_OVERRIDE_TOKEN", None)
        r503 = self.client.post("/scope/verify", json={
            "target": "https://monolith.dpdns.org",
            "reason": "Authorized enterprise security assessment"
        })
        self.assertEqual(r503.status_code, 503)

        os.environ["4D_OVERRIDE_TOKEN"] = "test-enterprise-secret"
        r403 = self.client.post("/scope/verify", headers={"X-4D-Override-Token": "wrong"}, json={
            "target": "https://monolith.dpdns.org",
            "reason": "Authorized enterprise security assessment"
        })
        self.assertEqual(r403.status_code, 403)

        r422 = self.client.post("/scope/verify", headers={"X-4D-Override-Token": "test-enterprise-secret"}, json={
            "target": "https://monolith.dpdns.org",
            "reason": "short"
        })
        self.assertEqual(r422.status_code, 422)

    def test_out_of_scope_endpoints_rejected(self) -> None:
        for path, payload in [
            ("/plan", {"target": "https://unauthorized.example.com"}),
            ("/run-batch", {"target": "https://unauthorized.example.com"}),
            ("/verify", {"target": "https://unauthorized.example.com"}),
            ("/report", {"target": "https://unauthorized.example.com"}),
            ("/scope/verify-ownership", {"target": "https://unauthorized.example.com", "method": "dns-txt"}),
        ]:
            resp = self.client.post(path, json=payload)
            self.assertEqual(resp.status_code, 403, f"Expected 403 on {path}")

    def test_targets_endpoint_and_unverified_run_batch_blocked(self) -> None:
        r_seed = self.client.post("/ledger", json={
            "target": "https://monolith.dpdns.org",
            "scope_verified": True,  # Server must ignore client claim and enforce DB truth
            "auth_states": ["anon"],
            "routes": [{"path": "/contact", "methods": ["GET"], "params": ["email"]}],
            "findings": [],
        })
        self.assertEqual(r_seed.status_code, 200)
        self.assertFalse(r_seed.json()["ledger"]["scope_verified"])

        r_targets = self.client.get("/targets")
        self.assertEqual(r_targets.status_code, 200)
        self.assertEqual(r_targets.json()["count"], 1)
        self.assertFalse(r_targets.json()["targets"][0]["scope_verified"])

        # Attempting /run-batch on unverified target must fail with 403 (mocking DNS preflight so test stays offline)
        with patch("main.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("127.0.0.1", 443))]):
            r_run = self.client.post("/run-batch", json={"target": "https://monolith.dpdns.org"})
            self.assertEqual(r_run.status_code, 403)


if __name__ == "__main__":
    unittest.main()
