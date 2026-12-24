"""Admin authorization security, role separation, and audit trail.

Revision ID: 002_admin_auth_and_audit
Revises: 001_initial_safety_schema
Create Date: 2026-11-13 00:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from app.db.triggers import (
    get_drop_trigger_ddl,
    get_grant_ddl,
    get_role_setup_ddl,
    get_trigger_ddl,
)

revision: str = "002_admin_auth_and_audit"
down_revision: str | None = "001_initial_safety_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 1. Create safety_admin_audit_logs table
    op.create_table(
        "safety_admin_audit_logs",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("run_id", sa.String(length=64), nullable=False, index=True),
        sa.Column("status_before_deletion", sa.String(length=32), nullable=False),
        sa.Column("target_identifier", sa.String(length=128), nullable=True),
        sa.Column("target_model", sa.String(length=128), nullable=True),
        sa.Column("deleted_by_role", sa.String(length=64), nullable=False, index=True),
        sa.Column("actor", sa.String(length=128), nullable=True),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("details", sa.JSON(), nullable=False),
    )

    bind = op.get_bind()
    dialect_name = bind.dialect.name

    # 2. Setup separate database roles if PostgreSQL
    for stmt in get_role_setup_ddl(dialect_name):
        op.execute(sa.text(stmt))

    # 3. Privilege Grants if PostgreSQL
    for stmt in get_grant_ddl(dialect_name):
        op.execute(sa.text(stmt))

    # 4. Install updated role-enforcing evidence protection triggers
    for stmt in get_trigger_ddl(dialect_name):
        op.execute(sa.text(stmt))


def downgrade() -> None:
    bind = op.get_bind()
    dialect_name = bind.dialect.name

    # 1. Drop triggers and functions
    for stmt in get_drop_trigger_ddl(dialect_name):
        op.execute(sa.text(stmt))

    # 2. Drop audit table
    op.drop_table("safety_admin_audit_logs")
