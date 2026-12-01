"""
Response models for the JSON API. They define /openapi.json, from which the
TypeScript UI's types are generated (web-ui/src/api/schema.d.ts), so the
frontend and backend cannot silently drift apart.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel


class User(BaseModel):
    user: str
    name: str | None = None
    email: str | None = None


class Category(BaseModel):
    id: str
    name: str
    tools: list[str]


class Tool(BaseModel):
    id: str
    name: str


class Intensity(BaseModel):
    id: str
    label: str
    description: str


class Catalog(BaseModel):
    categories: list[Category]
    tools: list[Tool]
    intensities: list[Intensity]


class TargetConfig(BaseModel):
    uri: str
    method: str
    headers: dict[str, str]
    request_template: dict[str, Any] | None
    response_text_path: str
    timeout_seconds: int


class Target(BaseModel):
    id: str
    name: str
    description: str
    rest_config: TargetConfig
    authorized: bool
    authorized_by: str | None
    authorized_at: str | None
    tags: list[str]
    created_at: str


class TargetCreated(BaseModel):
    target_id: str
    name: str


class ConnectionResult(BaseModel):
    success: bool
    status_code: int | None = None
    response: str | None = None
    error: str | None = None


class OllamaModels(BaseModel):
    models: list[str]


class SeverityCounts(BaseModel):
    CRITICAL: int = 0
    HIGH: int = 0
    MEDIUM: int = 0
    LOW: int = 0
    INFO: int = 0


class ScanSummary(BaseModel):
    id: str
    target_id: str
    target_name: str
    status: str
    job_status: str | None
    started_at: str
    finished_at: str | None
    findings_count: int
    severity: SeverityCounts
    elapsed: float
    tool_calls: int


class ScanInfo(BaseModel):
    id: str
    target_id: str
    target_name: str
    status: str
    started_at: str
    finished_at: str | None


class JobInfo(BaseModel):
    status: str
    error: str | None
    request: dict[str, Any]


class ToolCall(BaseModel):
    id: str
    seq: int
    tool_name: str
    arguments: dict[str, Any]
    is_error: bool
    result_data: Any
    result_text: str
    started_at: str
    finished_at: str | None


class Finding(BaseModel):
    model_config = {"extra": "allow"}
    severity: str | None = None
    vulnerability: str | None = None
    owasp_id: str | None = None
    confidence: float | None = None
    source_tool: str | None = None
    attack: str | None = None
    target_response: str | None = None
    recommended_mitigation: str | None = None
    technique: str | None = None
    reproducibility: str | None = None
    critic_notes: str | None = None
    id: str | None = None


class ScanDetail(BaseModel):
    scan: ScanInfo
    job: JobInfo | None
    usage: dict[str, Any]
    tool_calls: list[ToolCall]
    findings: list[Finding]
    log_text: str
    report_md: str


class JobCreated(BaseModel):
    job_id: str
    status: str


class Ok(BaseModel):
    ok: bool = True


class ScanEvent(BaseModel):
    """One server-sent event from /scans/{id}/events (documented, not returned directly)."""
    seq: int
    type: str  # status | log | result | error
    status: str | None = None
    message: str | None = None
    scan_status: str | None = None
    findings: int | None = None
    probes: int | None = None
    incomplete: int | None = None
