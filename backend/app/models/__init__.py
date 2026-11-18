"""
Import every ORM model here so that:
  1. SQLAlchemy can resolve string-based relationship() references
     between models (e.g. Scan.owner -> "User").
  2. Base.metadata is fully populated for Alembic autogenerate.

app.models.finding.Finding is intentionally NOT imported here — it's a
plain Pydantic model used for in-memory scanner output, not an ORM model.
"""

from app.models.user import User  # noqa: F401
from app.models.scan import DiscoveredEndpointRow, Scan  # noqa: F401
from app.models.analysis import AnalysisResult  # noqa: F401

