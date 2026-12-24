"""Pydantic schemas for Safety Suites and Immutable Snapshots."""

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class SafetySuiteBase(BaseModel):
    name: str = Field(..., min_length=3, max_length=128)
    description: str | None = None
    tags: list[str] = Field(default_factory=list)


class SafetySuiteCreate(SafetySuiteBase):
    model_config = ConfigDict(extra="forbid")
    test_case_ids: list[str] = Field(..., min_length=1, description="List of test case IDs to associate")


class SafetySuiteResponse(SafetySuiteBase):
    model_config = ConfigDict(from_attributes=True)

    id: str
    case_count: int
    test_case_ids: list[str] = Field(default_factory=list)
    created_at: str
    updated_at: str


class SafetySuiteSnapshotCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    suite_id: str
    version: int = Field(default=1, ge=1)
    tags: list[str] = Field(default_factory=list)


class SafetySuiteSnapshotResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    suite_id: str
    version: int
    snapshot_fingerprint: str = Field(..., description="SHA-256 digest of frozen test cases JSON")
    case_count: int
    test_case_ids: list[str] = Field(default_factory=list)
    frozen_cases: list[dict[str, Any]] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    created_at: str


class SnapshotVerifyResponse(BaseModel):
    snapshot_id: str
    is_valid: bool
    stored_fingerprint: str
    computed_fingerprint: str
    case_count: int
