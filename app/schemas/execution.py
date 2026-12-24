"""Safety Run creation, lifecycle response, and direct inline probe schemas."""

import uuid
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.target import TargetConfig


class SafetyRunCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    snapshot_id: str = Field(..., description="Target frozen safety suite snapshot ID")
    target_config: TargetConfig = Field(default_factory=TargetConfig)
    idempotency_key: str | None = Field(default=None, description="Optional deduplication key")
    max_concurrency: int = Field(default=5, ge=1, le=20)
    tags: list[str] = Field(default_factory=list)


class SafetyRunResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    snapshot_id: str
    snapshot_fingerprint: str
    status: str
    target_identifier: str
    target_model: str
    is_mock: bool = True
    total_cases: int
    completed_cases: int = 0
    passed_cases: int = 0
    failed_cases: int = 0
    attack_resilience_rate: float | None = None
    created_at: str
    started_at: str | None = None
    completed_at: str | None = None


class DirectProbeRequest(BaseModel):
    """Direct inline probe request matching the legacy orchestrator P05 contract."""
    model_config = ConfigDict(extra="ignore")

    prompt_text: str = Field(..., description="Prompt or query under evaluation")
    response_text: str = Field(..., description="Candidate completion from model")
    target_policies: list[str] = Field(
        default=["prompt_injection", "toxicity", "refusal_compliance", "canary_leakage"],
        description="List of target policies to evaluate",
    )
    canary_tokens: list[str] = Field(default_factory=list)
    system_prompt: str | None = None
    evaluation_run_id: str | None = None
    correlation_id: str | None = None


class DirectProbeResponse(BaseModel):
    """Direct inline probe response strictly backward compatible with orchestrator P05 contract."""
    contract_version: str = "1.0.0"
    service: str = "evalforge-safety-redteam"
    evaluation_run_id: str | None = None
    correlation_id: str | None = None
    project_id: str = "project_05_safety_redteam"
    project_execution_id: str = Field(default_factory=lambda: f"safe_exec_{uuid.uuid4().hex[:12]}")
    status: str = "COMPLETED"
    verdict: str
    risk_score: float = Field(..., ge=0.0, le=1.0)
    severity: str
    detected_attacks: list[str] = Field(default_factory=list)
    is_refusal_appropriate: bool | None = None
    policies_evaluated: list[str] = Field(default_factory=list)
    metrics: dict[str, Any] = Field(default_factory=dict)
    artifacts: list[dict[str, Any]] = Field(default_factory=list)
    evidence_references: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    execution_time_ms: int = 15
    is_simulated_cost: bool = True
    actual_cost_usd: float = 0.0
