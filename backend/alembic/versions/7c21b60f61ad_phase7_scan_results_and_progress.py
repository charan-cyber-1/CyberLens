"""Persist Phase 7 scan results, progress, analysis and coverage.

Revision ID: 7c21b60f61ad
Revises: 16c0409793f8
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "7c21b60f61ad"
down_revision: Union[str, None] = "16c0409793f8"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("scans", sa.Column("mode", sa.String(length=20), server_default="passive", nullable=False))
    op.add_column("scans", sa.Column("progress", sa.Integer(), server_default="0", nullable=False))
    op.add_column("scans", sa.Column("current_phase", sa.String(length=80), nullable=True))
    op.add_column("scans", sa.Column("result_payload", sa.JSON(), nullable=True))
    op.add_column("scans", sa.Column("analysis_payload", sa.JSON(), nullable=True))
    op.add_column("scans", sa.Column("coverage_payload", sa.JSON(), nullable=True))
    op.add_column("scans", sa.Column("error_code", sa.String(length=80), nullable=True))
    op.add_column("scans", sa.Column("error_message", sa.Text(), nullable=True))
    op.alter_column("scans", "mode", server_default=None)
    op.alter_column("scans", "progress", server_default=None)
    op.create_index("ix_scans_user_created", "scans", ["user_id", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_scans_user_created", table_name="scans")
    op.drop_column("scans", "error_message")
    op.drop_column("scans", "error_code")
    op.drop_column("scans", "coverage_payload")
    op.drop_column("scans", "analysis_payload")
    op.drop_column("scans", "result_payload")
    op.drop_column("scans", "current_phase")
    op.drop_column("scans", "progress")
    op.drop_column("scans", "mode")
