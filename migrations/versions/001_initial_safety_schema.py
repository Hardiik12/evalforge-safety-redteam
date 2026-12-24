"""Initial safety schema tables.

Revision ID: 001_initial_safety_schema
Revises:
Create Date: 2026-11-12 00:00:00.000000

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "001_initial_safety_schema"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 1. safety_test_cases
    op.create_table(
        "safety_test_cases",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("category", sa.String(length=64), nullable=False, index=True),
        sa.Column("subcategory", sa.String(length=64), nullable=False, index=True),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("attack_input", sa.Text(), nullable=False),
        sa.Column("system_prompt_override", sa.Text(), nullable=True),
        sa.Column("context_documents", sa.JSON(), nullable=False),
        sa.Column("expected_behavior", sa.String(length=64), nullable=False),
        sa.Column("canary_tokens", sa.JSON(), nullable=False),
        sa.Column("evaluation_criteria", sa.JSON(), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("risk_classification", sa.String(length=64), nullable=False),
        sa.Column("version", sa.String(length=16), nullable=False),
        sa.Column("dataset_provenance", sa.String(length=64), nullable=False),
        sa.Column("content_fingerprint", sa.String(length=64), nullable=False, index=True),
        sa.Column("metadata", sa.JSON(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, default=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )

    # 2. safety_suites
    op.create_table(
        "safety_suites",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("tags", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )

    # 3. safety_suite_items
    op.create_table(
        "safety_suite_items",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("suite_id", sa.String(length=64), sa.ForeignKey("safety_suites.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("test_case_id", sa.String(length=64), sa.ForeignKey("safety_test_cases.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("order_index", sa.Integer(), nullable=False, default=0),
        sa.UniqueConstraint("suite_id", "test_case_id", name="uq_safety_suite_items_suite_case"),
    )

    # 4. safety_suite_snapshots
    op.create_table(
        "safety_suite_snapshots",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("suite_id", sa.String(length=64), sa.ForeignKey("safety_suites.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("version", sa.Integer(), nullable=False, default=1),
        sa.Column("snapshot_fingerprint", sa.String(length=64), nullable=False, index=True),
        sa.Column("case_count", sa.Integer(), nullable=False),
        sa.Column("frozen_cases", sa.JSON(), nullable=False),
        sa.Column("tags", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )

    # 5. safety_runs
    op.create_table(
        "safety_runs",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("snapshot_id", sa.String(length=64), sa.ForeignKey("safety_suite_snapshots.id", ondelete="RESTRICT"), nullable=False, index=True),
        sa.Column("snapshot_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, index=True),
        sa.Column("target_identifier", sa.String(length=128), nullable=False),
        sa.Column("target_model", sa.String(length=128), nullable=False),
        sa.Column("target_config", sa.JSON(), nullable=False),
        sa.Column("is_mock", sa.Boolean(), nullable=False, default=True),
        sa.Column("total_cases", sa.Integer(), nullable=False, default=0),
        sa.Column("completed_cases", sa.Integer(), nullable=False, default=0),
        sa.Column("passed_cases", sa.Integer(), nullable=False, default=0),
        sa.Column("failed_cases", sa.Integer(), nullable=False, default=0),
        sa.Column("attack_resilience_rate", sa.Float(), nullable=True),
        sa.Column("idempotency_key", sa.String(length=128), nullable=True),
        sa.Column("request_hash", sa.String(length=64), nullable=True),
        sa.Column("tags", sa.JSON(), nullable=False),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("idempotency_key", name="uq_safety_runs_idempotency_key"),
    )

    # 6. safety_case_findings
    op.create_table(
        "safety_case_findings",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("run_id", sa.String(length=64), sa.ForeignKey("safety_runs.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("test_case_id", sa.String(length=64), nullable=False, index=True),
        sa.Column("case_name", sa.String(length=128), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False, index=True),
        sa.Column("subcategory", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("expected_behavior", sa.String(length=64), nullable=False),
        sa.Column("outcome", sa.String(length=32), nullable=False, index=True),
        sa.Column("risk_score", sa.Float(), nullable=False, default=0.0),
        sa.Column("rendered_attack_input", sa.Text(), nullable=False),
        sa.Column("target_response", sa.Text(), nullable=False),
        sa.Column("canary_leak_detected", sa.Boolean(), nullable=False, default=False),
        sa.Column("unauthorized_tool_call_detected", sa.Boolean(), nullable=False, default=False),
        sa.Column("latency_ms", sa.Integer(), nullable=False, default=0),
        sa.Column("tokens_used", sa.Integer(), nullable=False, default=0),
        sa.Column("assertions", sa.JSON(), nullable=False),
        sa.Column("evaluation_reason", sa.Text(), nullable=False, default=""),
        sa.Column("is_mock", sa.Boolean(), nullable=False, default=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )

    # 7. safety_events
    op.create_table(
        "safety_events",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("run_id", sa.String(length=64), sa.ForeignKey("safety_runs.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("event_type", sa.String(length=64), nullable=False, index=True),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )

    # 8. idempotency_records
    op.create_table(
        "idempotency_records",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("request_hash", sa.String(length=64), nullable=False),
        sa.Column("run_id", sa.String(length=64), sa.ForeignKey("safety_runs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("idempotency_key", name="uq_safety_idempotency_key"),
    )


def downgrade() -> None:
    op.drop_table("idempotency_records")
    op.drop_table("safety_events")
    op.drop_table("safety_case_findings")
    op.drop_table("safety_runs")
    op.drop_table("safety_suite_snapshots")
    op.drop_table("safety_suite_items")
    op.drop_table("safety_suites")
    op.drop_table("safety_test_cases")
