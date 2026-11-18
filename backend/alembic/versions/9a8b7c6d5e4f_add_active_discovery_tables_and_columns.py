"""Add active discovery engine tables and columns for Supabase PostgreSQL.

Revision ID: 9a8b7c6d5e4f
Revises: 7c21b60f61ad
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "9a8b7c6d5e4f"
down_revision: Union[str, None] = "7c21b60f61ad"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Add discovery_payload to scans table for PostgreSQL / Supabase
    op.add_column("scans", sa.Column("discovery_payload", sa.JSON(), nullable=True))

    # Create discovered_endpoints table
    op.create_table(
        "discovered_endpoints",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("scan_id", sa.String(length=36), sa.ForeignKey("scans.id", ondelete="CASCADE"), nullable=False),
        sa.Column("url", sa.String(length=2048), nullable=False),
        sa.Column("path", sa.String(length=1024), nullable=False),
        sa.Column("method", sa.String(length=10), server_default="GET", nullable=False),
        sa.Column("parameters", sa.JSON(), nullable=True),
        sa.Column("content_type", sa.String(length=100), nullable=True),
        sa.Column("source", sa.String(length=50), server_default="crawler", nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=True),
        sa.Column("depth", sa.Integer(), server_default="0", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
    )
    op.create_index("ix_discovered_endpoints_scan_id", "discovered_endpoints", ["scan_id"])
    op.create_index("ix_discovered_endpoints_path", "discovered_endpoints", ["path"])
    op.create_index("ix_discovered_endpoints_method", "discovered_endpoints", ["method"])
    op.create_index("ix_discovered_endpoints_source", "discovered_endpoints", ["source"])


def downgrade() -> None:
    op.drop_index("ix_discovered_endpoints_source", table_name="discovered_endpoints")
    op.drop_index("ix_discovered_endpoints_method", table_name="discovered_endpoints")
    op.drop_index("ix_discovered_endpoints_path", table_name="discovered_endpoints")
    op.drop_index("ix_discovered_endpoints_scan_id", table_name="discovered_endpoints")
    op.drop_table("discovered_endpoints")
    op.drop_column("scans", "discovery_payload")
