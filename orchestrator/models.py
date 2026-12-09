"""
Pydantic models that mirror Contract 1 (Coverage Ledger) and Contract 2 (Task Batch).
Includes job status, scope override and time-boxed unlock models.
"""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field


# ---------- Contract 1 ----------

class TestedEntry(BaseModel):
    method: str
    auth: str
    param: Optional[str] = None
    status: Optional[int] = None
    depth: Literal["partial", "full", "none", "untestable"] = "partial"


class Route(BaseModel):
    path: str
    methods: List[str] = Field(default_factory=list)
    params: List[str] = Field(default_factory=list)
    tested: List[TestedEntry] = Field(default_factory=list)
    vuln_classes_checked: List[str] = Field(default_factory=list)
    coverage_score: float = 0.0


class Finding(BaseModel):
    id: str
    route: str
    type: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    evidence: str
    verified: Optional[bool] = None
    verification_details: Optional[str] = None


class CoverageLedger(BaseModel):
    target: str
    scope_verified: bool = False
    auth_states: List[str] = Field(default_factory=list)
    routes: List[Route] = Field(default_factory=list)
    findings: List[Finding] = Field(default_factory=list)
    dns_txt_token: Optional[str] = None
    write_endpoints: Optional[List[Dict[str, Any]]] = None


# ---------- Contract 2 ----------

class Task(BaseModel):
    id: str
    route: str
    method: str
    auth: str
    payload: str
    vuln_class: str
    why: str
    tool: str = "httpx"
    safe_mode: bool = True


class TaskBatch(BaseModel):
    round: int
    reasoning: str
    tasks: List[Task] = Field(default_factory=list)


# ---------- API Requests & Responses ----------

class PlanRequest(BaseModel):
    target: str


class ScopeVerifyRequest(BaseModel):
    target: str
    method: str = "manual-operator-override"
    reason: str = Field(..., min_length=10, description="Mandatory reason for operator override (min 10 chars)")


class ScopeUnlockRequest(BaseModel):
    target: str
    classes: List[str] = Field(default_factory=lambda: ["auth_boundary", "injection"])
    ttl_minutes: int = 15
    reason: str = Field(..., min_length=10, description="Mandatory reason for safe mode release (min 10 chars)")


class RunBatchRequest(BaseModel):
    target: str
    batch_id: Optional[int] = None


class JobStatus(BaseModel):
    job_id: str
    status: Literal["running", "completed", "failed"]
    target: str
    total: int = 0
    completed: int = 0
    percent: float = 0.0
    results_summary: Optional[Dict[str, Any]] = None
    error: Optional[str] = None


class VerifyRequest(BaseModel):
    target: str
    finding_id: Optional[str] = None


class ReportRequest(BaseModel):
    target: str


class OwnershipVerifyRequest(BaseModel):
    target: str
    method: Literal["dns-txt", "well-known-file"] = "dns-txt"
