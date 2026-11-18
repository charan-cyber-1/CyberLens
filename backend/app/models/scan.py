import enum
import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, Enum, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, TimestampMixin


class ScanStatus(str, enum.Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class ScanType(str, enum.Enum):
    HTTP_SECURITY_HEADERS = "http_security_headers"


class Scan(Base, TimestampMixin):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )

    target: Mapped[str] = mapped_column(String(2048), nullable=False)
    scan_type: Mapped[ScanType] = mapped_column(
        Enum(ScanType), default=ScanType.HTTP_SECURITY_HEADERS, nullable=False
    )
    status: Mapped[ScanStatus] = mapped_column(
        Enum(ScanStatus), default=ScanStatus.PENDING, nullable=False, index=True
    )

    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    mode: Mapped[str] = mapped_column(String(20), default="passive", nullable=False)
    progress: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    current_phase: Mapped[str | None] = mapped_column(String(80), nullable=True)
    result_payload: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    analysis_payload: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    coverage_payload: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    discovery_payload: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(80), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    owner: Mapped["User"] = relationship("User", back_populates="scans")
    results: Mapped[list["AnalysisResult"]] = relationship(
        "AnalysisResult", back_populates="scan", cascade="all, delete-orphan"
    )
    discovered_endpoints: Mapped[list["DiscoveredEndpointRow"]] = relationship(
        "DiscoveredEndpointRow", back_populates="scan", cascade="all, delete-orphan"
    )


class DiscoveredEndpointRow(Base, TimestampMixin):
    """
    Stores an internal route or API endpoint discovered by the active crawler.
    """
    __tablename__ = "discovered_endpoints"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )

    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    path: Mapped[str] = mapped_column(String(1024), nullable=False, index=True)
    method: Mapped[str] = mapped_column(String(10), default="GET", nullable=False, index=True)
    parameters: Mapped[list | None] = mapped_column(JSON, nullable=True)
    content_type: Mapped[str | None] = mapped_column(String(100), nullable=True)
    source: Mapped[str] = mapped_column(String(50), default="crawler", nullable=False, index=True)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    depth: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    scan: Mapped["Scan"] = relationship("Scan", back_populates="discovered_endpoints")

