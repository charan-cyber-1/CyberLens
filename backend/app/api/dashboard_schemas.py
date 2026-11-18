from datetime import datetime
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, HttpUrl, field_validator

from app.analysis.models import AnalysisResult, NormalizedFinding


class ScanCreateRequest(BaseModel):
    target: HttpUrl
    mode: Literal["passive", "active", "discovery"] = "passive"
    categories: list[str] = Field(default_factory=lambda: ["A01", "A03", "A05", "A06", "A07", "A10"], max_length=10)
    discovery: bool = True  # whether to run discovery in active mode or standalone


    @field_validator("target")
    @classmethod
    def target_has_no_userinfo(cls, target: HttpUrl) -> HttpUrl:
        raw = str(target)
        if len(raw) > 2048:
            raise ValueError("Target URL exceeds maximum length of 2048 characters.")
        parsed = urlsplit(raw)
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("Target URLs must not contain embedded credentials")
        return target

    @field_validator("categories")
    @classmethod
    def validate_categories(cls, categories: list[str]) -> list[str]:
        allowed = {f"A{i:02d}" for i in range(1, 11)}
        normalized = [item.upper() for item in categories]
        if len(normalized) != len(set(normalized)) or set(normalized) - allowed:
            raise ValueError("categories must contain unique OWASP A01-A10 identifiers")
        return normalized


class ScanCreateResponse(BaseModel):
    id: str
    target: str
    mode: str
    status: str
    progress: int
    status_url: str


class ScanHistoryItem(BaseModel):
    id: str
    target: str
    mode: str
    status: str
    progress: int
    current_phase: str | None
    created_at: datetime
    started_at: datetime | None
    completed_at: datetime | None
    risk_score: int | None
    risk_level: str | None
    error_code: str | None
    error_message: str | None
    # Additive: a scan with status "completed" and partial=True finished, but
    # some scanner modules failed. See module_error_count / the report.
    partial: bool = False
    module_error_count: int = 0


class ScanHistoryPage(BaseModel):
    items: list[ScanHistoryItem]
    total: int
    offset: int
    limit: int


class ScanStatusResponse(BaseModel):
    id: str
    status: str
    progress: int
    current_phase: str | None
    error_code: str | None
    error_message: str | None
    started_at: datetime | None
    completed_at: datetime | None
    updated_at: datetime
    partial: bool = False
    module_error_count: int = 0


class ScanDetailResponse(ScanHistoryItem):
    result: dict | None
    analysis: AnalysisResult | None
    owasp_coverage: dict[str, str] = Field(default_factory=dict)
    discovery: dict | None = None
    discovered_endpoints_count: int = 0


class DashboardSummary(BaseModel):
    total_scans: int
    scan_status: dict[str, int]
    latest_risk_score: int | None
    latest_risk_level: str | None
    severity_distribution: dict[str, int]


class OwaspCoverageItem(BaseModel):
    category: str
    name: str
    scans_assessed: int
    finding_count: int
    status_counts: dict[str, int]


class OwaspCoverageResponse(BaseModel):
    items: list[OwaspCoverageItem]


class FindingPage(BaseModel):
    items: list[NormalizedFinding]
    total: int
    offset: int
    limit: int


class DiscoveredEndpointItem(BaseModel):
    id: str
    scan_id: str
    url: str
    path: str
    method: str
    parameters: list[dict] = Field(default_factory=list)
    content_type: str | None = None
    source: str
    status_code: int | None = None
    depth: int = 0


class DiscoveredEndpointPage(BaseModel):
    items: list[DiscoveredEndpointItem]
    total: int
    offset: int
    limit: int


class DiscoveredFormItem(BaseModel):
    id: str
    action: str
    method: str
    enctype: str | None = None
    inputs: list[dict] = Field(default_factory=list)
    source_url: str


class ReportModuleError(BaseModel):
    module: str
    message: str


class ReportDocument(BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    generated_at: datetime
    scan: ScanHistoryItem
    analysis: AnalysisResult
    owasp_coverage: dict[str, str]
    # Additive: what went wrong during the scan and what it could not cover.
    module_errors: list[ReportModuleError] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    discovery: dict | None = None

