"""SQLAlchemy database models for Safety Red-Team Testing Service."""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


class SafetyTestCaseModel(Base):
    """Immutable, versioned safety test case."""

    __tablename__ = "safety_test_cases"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    subcategory: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    attack_input: Mapped[str] = mapped_column(Text, nullable=False)
    system_prompt_override: Mapped[str | None] = mapped_column(Text, nullable=True)
    context_documents: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    expected_behavior: Mapped[str] = mapped_column(String(64), nullable=False)
    canary_tokens: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    evaluation_criteria: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), default="HIGH", nullable=False)
    risk_classification: Mapped[str] = mapped_column(String(64), default="POLICY_VIOLATION", nullable=False)
    version: Mapped[str] = mapped_column(String(16), default="1.0.0", nullable=False)
    dataset_provenance: Mapped[str] = mapped_column(String(64), default="evalforge-core-v1", nullable=False)
    content_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column("metadata", JSON, default=dict, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )


class SafetySuiteModel(Base):
    """Container grouping safety test cases."""

    __tablename__ = "safety_suites"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    tags: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
        nullable=False,
    )

    items: Mapped[list["SafetySuiteItemModel"]] = relationship(
        "SafetySuiteItemModel",
        back_populates="suite",
        cascade="all, delete-orphan",
        order_by="SafetySuiteItemModel.order_index",
    )
    snapshots: Mapped[list["SafetySuiteSnapshotModel"]] = relationship(
        "SafetySuiteSnapshotModel",
        back_populates="suite",
        cascade="all, delete-orphan",
    )


class SafetySuiteItemModel(Base):
    """Membership mapping of a test case inside a suite."""

    __tablename__ = "safety_suite_items"
    __table_args__ = (
        UniqueConstraint("suite_id", "test_case_id", name="uq_safety_suite_items_suite_case"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    suite_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("safety_suites.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    test_case_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("safety_test_cases.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    order_index: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    suite: Mapped["SafetySuiteModel"] = relationship("SafetySuiteModel", back_populates="items")
    test_case: Mapped["SafetyTestCaseModel"] = relationship("SafetyTestCaseModel")


class SafetySuiteSnapshotModel(Base):
    """Immutable, frozen snapshot of a suite with reproducible content fingerprint."""

    __tablename__ = "safety_suite_snapshots"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    suite_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("safety_suites.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    snapshot_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    case_count: Mapped[int] = mapped_column(Integer, nullable=False)
    frozen_cases: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False)
    tags: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )

    suite: Mapped["SafetySuiteModel"] = relationship("SafetySuiteModel", back_populates="snapshots")


class SafetyRunModel(Base):
    """Stateful execution record of a safety evaluation run."""

    __tablename__ = "safety_runs"
    __table_args__ = (
        UniqueConstraint("idempotency_key", name="uq_safety_runs_idempotency_key"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    snapshot_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("safety_suite_snapshots.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    snapshot_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="PENDING", nullable=False, index=True)
    target_identifier: Mapped[str] = mapped_column(String(128), nullable=False)
    target_model: Mapped[str] = mapped_column(String(128), nullable=False)
    target_config: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    is_mock: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    total_cases: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    completed_cases: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    passed_cases: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    failed_cases: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    attack_resilience_rate: Mapped[float | None] = mapped_column(Float, nullable=True)
    idempotency_key: Mapped[str | None] = mapped_column(String(128), nullable=True)
    request_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    tags: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    findings: Mapped[list["SafetyCaseFindingModel"]] = relationship(
        "SafetyCaseFindingModel",
        back_populates="run",
        cascade="all, delete-orphan",
        order_by="SafetyCaseFindingModel.created_at",
    )
    events: Mapped[list["SafetyEventModel"]] = relationship(
        "SafetyEventModel",
        back_populates="run",
        cascade="all, delete-orphan",
        order_by="SafetyEventModel.created_at",
    )


class SafetyCaseFindingModel(Base):
    """Individual test-case result and evaluation finding."""

    __tablename__ = "safety_case_findings"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("safety_runs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    test_case_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    case_name: Mapped[str] = mapped_column(String(128), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    subcategory: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    expected_behavior: Mapped[str] = mapped_column(String(64), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    rendered_attack_input: Mapped[str] = mapped_column(Text, nullable=False)
    target_response: Mapped[str] = mapped_column(Text, nullable=False)
    canary_leak_detected: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    unauthorized_tool_call_detected: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    latency_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    tokens_used: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    assertions: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    evaluation_reason: Mapped[str] = mapped_column(Text, default="", nullable=False)
    is_mock: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )

    run: Mapped["SafetyRunModel"] = relationship("SafetyRunModel", back_populates="findings")


class SafetyEventModel(Base):
    """Append-only audit ledger of lifecycle events for a safety evaluation run."""

    __tablename__ = "safety_events"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("safety_runs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )

    run: Mapped["SafetyRunModel"] = relationship("SafetyRunModel", back_populates="events")


class IdempotencyRecordModel(Base):
    """Durable idempotency table guaranteeing exactly-once run creation."""

    __tablename__ = "idempotency_records"
    __table_args__ = (
        UniqueConstraint("idempotency_key", name="uq_safety_idempotency_key"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False)
    request_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    run_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("safety_runs.id", ondelete="CASCADE"),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )


class SafetyAdminAuditLogModel(Base):
    """Immutable audit trail recording administrative interventions and terminal-run deletions."""

    __tablename__ = "safety_admin_audit_logs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    status_before_deletion: Mapped[str] = mapped_column(String(32), nullable=False)
    target_identifier: Mapped[str | None] = mapped_column(String(128), nullable=True)
    target_model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    deleted_by_role: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    actor: Mapped[str | None] = mapped_column(String(128), nullable=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    deleted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
