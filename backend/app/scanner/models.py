"""
Pydantic models for the passive scanner engine.

Every model here is pure data (no I/O), so the entire scan result is
JSON-serializable and safe to return directly from the API or persist
later without modification.
"""

from __future__ import annotations

import enum
from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field

from app.models.finding import Finding


# --------------------------------------------------------------------------
# Shared enums
# --------------------------------------------------------------------------

class Severity(str, enum.Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class DetectionType(str, enum.Enum):
    """
    How reliable a given OWASP finding is, given that CyberLens only
    performs passive analysis (see SRS section 9).
    """
    FULLY_DETECTABLE = "fully_detectable"
    PARTIAL = "partial"
    INFORMATIONAL = "informational"


class TechConfidence(str, enum.Enum):
    DETECTED = "detected"    # explicit evidence (e.g. an X-Powered-By header)
    LIKELY = "likely"        # circumstantial evidence only
    UNKNOWN = "unknown"


class HeaderState(str, enum.Enum):
    MISSING = "missing"
    PRESENT = "present"
    WEAK = "weak"                          # present but misconfigured
    DEPRECATED_INFORMATIONAL = "deprecated_informational"


class ScanStatus(str, enum.Enum):
    COMPLETED = "completed"          # every module ran without error
    PARTIAL = "partial"              # some modules errored; results from the others are kept
    FAILED = "failed"                # no module produced usable data


# --------------------------------------------------------------------------
# Target validation
# --------------------------------------------------------------------------

class ValidatedTarget(BaseModel):
    raw_input: str
    normalized_url: str
    scheme: str
    hostname: str
    port: int
    is_https: bool
    path: str = "/"


# --------------------------------------------------------------------------
# Module-level error record
# --------------------------------------------------------------------------

class ModuleError(BaseModel):
    module: str
    message: str


# --------------------------------------------------------------------------
# Website information
# --------------------------------------------------------------------------

class TechnologyDetection(BaseModel):
    name: str
    category: str  # e.g. "web_server", "framework", "cms"
    confidence: TechConfidence
    evidence: str


class WebsiteInfo(BaseModel):
    domain: str
    ip_addresses: list[str] = Field(default_factory=list)
    hosting_org: Optional[str] = None
    http_status: Optional[int] = None
    server_banner: Optional[str] = None
    final_url: Optional[str] = None
    response_time_ms: Optional[float] = None
    technologies: list[TechnologyDetection] = Field(default_factory=list)


# --------------------------------------------------------------------------
# WHOIS
# --------------------------------------------------------------------------

class WhoisInfo(BaseModel):
    registrar: Optional[str] = None
    created_date: Optional[datetime] = None
    expiry_date: Optional[datetime] = None
    domain_age_days: Optional[int] = None
    domain_status: list[str] = Field(default_factory=list)
    nameservers: list[str] = Field(default_factory=list)
    privacy_protected: Optional[bool] = None
    available: bool = True  # False if lookup failed / TLD unsupported / all-None


# --------------------------------------------------------------------------
# DNS
# --------------------------------------------------------------------------

class DNSInfo(BaseModel):
    a: list[str] = Field(default_factory=list)
    aaaa: list[str] = Field(default_factory=list)
    mx: list[str] = Field(default_factory=list)
    ns: list[str] = Field(default_factory=list)
    txt: list[str] = Field(default_factory=list)
    soa: list[str] = Field(default_factory=list)
    cname: list[str] = Field(default_factory=list)
    lookup_errors: dict[str, str] = Field(default_factory=dict)  # record_type -> reason


# --------------------------------------------------------------------------
# SSL / TLS
# --------------------------------------------------------------------------

class SSLInfo(BaseModel):
    applicable: bool = True  # False for HTTP-only targets
    valid: Optional[bool] = None
    issuer: Optional[str] = None
    subject: Optional[str] = None
    valid_from: Optional[datetime] = None
    valid_to: Optional[datetime] = None
    days_until_expiry: Optional[int] = None
    protocol: Optional[str] = None
    grade: Optional[str] = None  # A / B / C / D / F, heuristic (see ssl_analyzer)
    issues: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------------
# Findings
# --------------------------------------------------------------------------

class HeaderFinding(Finding):
    """
    A Finding produced by the HTTP header analyzer. Extends the existing
    Finding model (id/title/category/severity/confidence/description/
    evidence/recommendation) so it stays compatible with anything already
    consuming Finding, while adding header-specific detail.
    """
    header_name: str
    state: HeaderState
    owasp_category: Optional[str] = None


class OwaspFinding(BaseModel):
    id: str
    module: str
    owasp_category: str
    title: str
    severity: Severity
    confidence: str
    description: str
    evidence: Optional[str] = None
    recommendation: Optional[str] = None
    affected_component: Optional[str] = None
    detection_type: DetectionType


# --------------------------------------------------------------------------
# Feature generation (for the future AI risk predictor — not trained here)
# --------------------------------------------------------------------------

class ScanFeatures(BaseModel):
    missing_security_headers: int = 0
    header_compliance_ratio: float = 0.0  # present / total required headers
    ssl_grade: Optional[str] = None
    ssl_expired: Optional[bool] = None
    domain_age_days: Optional[int] = None
    dns_issue_count: int = 0
    technology_count: int = 0
    vulnerability_count: int = 0
    severity_counts: dict[str, int] = Field(default_factory=dict)


# --------------------------------------------------------------------------
# Top-level scan result
# --------------------------------------------------------------------------

class ScanResult(BaseModel):
    status: ScanStatus
    target: ValidatedTarget
    website_info: Optional[WebsiteInfo] = None
    whois: Optional[WhoisInfo] = None
    dns: Optional[DNSInfo] = None
    ssl: Optional[SSLInfo] = None
    header_findings: list[HeaderFinding] = Field(default_factory=list)
    owasp_findings: list[OwaspFinding] = Field(default_factory=list)
    owasp_coverage: dict[str, str] = Field(default_factory=dict)
    features: Optional[ScanFeatures] = None
    module_errors: list[ModuleError] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)  # plain-language gaps in this scan
    started_at: datetime
    completed_at: datetime
    duration_ms: float
